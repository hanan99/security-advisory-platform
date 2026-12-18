"""
VMware early warning from national CERT alerts (app/collectors/vmware_cert.py
and the VMware collector's fallback chain: Broadcom API -> browser ->
CERT alerts -> NVD).

Sample feeds and pages modelled on the real ones (CCCS AV26-1008 /
AV26-763, CSIRT Italia AL03/260903 / AL10/260730), fake IDs:
- feeds: CCCS Atom and CSIRT Italia RSS parsed; empty or broken feed is
  an error
- pages: VMSA ID, title, CVEs, products and versions, dates, Broadcom
  notificationId (CCCS); CVEs, products, severity in words, Rome time
  (CSIRT Italia); a Broadcom alert about another product line is left out;
  a VMware alert without CVEs or a Broadcom link is an error
- fetch_cert_alerts: only VMware/Broadcom titles (not a weekly bulletin
  mentioning VMware, not other vendors), unchanged pages not read again,
  one feed down or not reaching the window start: a problem, the other
  feed still read; a dropped connection or server error retried once
  (a second failure is a problem; 403 is not retried)
- the collector, against a throwaway database:
  1. CSIRT Italia only: BROADCOM-<id>, marked "from CERT alert"
  2. CCCS later gives the VMSA ID: the same advisory renamed in place
     (one row, history kept), English title and versions
  3. NVD catches up: the same advisory updated with CVSS, no duplicate
  4. Broadcom's own record (unblocked): same advisory, no longer a CERT
     record; a BROADCOM-<id> NVD record renamed to its VMSA ID too
  5. a CERT alert for an advisory saved from Broadcom: left alone
  6. a CERT problem: an issue, NVD covered the window
  7. run status (collector_runs, System Health, catch-up start):
     both feeds read -> "success" with the grey note "via CERT alerts
     (Broadcom blocked)", also with no VMware items and with NVD down;
     an advisory only from NVD or a feed problem -> "partial" with
     "NVD fallback used for N advisories" / the problem; every source
     down -> "failed"; the catch-up starts from the last full Broadcom
     success, not from a CERT one

No outside network.

    .venv/bin/python tests/test_vmware_cert_alerts.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

NID_ACN_FIRST = "39001"
NID_BROADCOM_SAVED = "39003"
NID_NVD_ONLY = "39004"
LINK = "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/{} "


def cccs_feed(entries: list[tuple[str, str, str]]) -> str:
    body = "".join(
        f'<entry><id>{url}</id><link rel="alternate" href="{url}"/><title><![CDATA[{title}]]></title>'
        f"<updated>{updated}</updated><summary>x</summary></entry>"
        for url, title, updated in entries
    )
    return f'<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Alerts</title>{body}</feed>'


def acn_feed(items: list[tuple[str, str, str, str]]) -> str:
    body = "".join(
        f"<item><title>{title}</title><link>{url}</link><description>{description}</description>"
        f"<pubDate>Thu, 01 Jan 2026 00:00:00 GMT</pubDate><dc:date>{updated}</dc:date></item>"
        for url, title, updated, description in items
    )
    return (f'<?xml version="1.0" encoding="UTF-8"?><rss xmlns:dc="http://purl.org/dc/elements/1.1/" version="2.0">'
            f"<channel><title>RSS Csirt Italia</title>{body}</channel></rss>")


def cccs_page(serial: str, vmsa: str, nid: str, cves: list[str], *, link: bool = True, date: str = "October\xa07, 2026") -> str:
    reference = (f'<a href="{LINK.format(nid)}">{vmsa}: VMware Workstation and Fusion updates address '
                 f'integer-overflow vulnerabilities ({", ".join(cves)})</a>') if link else f"<p>{vmsa} ({', '.join(cves)})</p>"
    return f"""<html><body><header><a href="https://support.broadcom.com/web/ecx/security-advisory">Broadcom</a></header>
<main><h1>Broadcom VMware security advisory ({serial})</h1>
<p>Serial number:</p><p>{serial}</p><p>Date:</p><p>{date}</p>
<p>As of October 7, 2026, VMware is affected by vulnerabilities in the following products:</p>
<ul><li>VMware Fusion MacOS<ul><li>Prior to 26H1u1</li></ul></li>
<li>VMware Workstation<ul><li>Prior to 26H1u1</li></ul></li></ul>
<p>The Cyber Centre encourages users and administrators to review the provided web links.</p>
{reference}<p>Date modified:</p><p>2026-10-07</p></main></body></html>"""


def acn_page(code: str, nid: str, cves: list[str]) -> str:
    rows = "".join(f"<tr><td>{cve}</td><td>-</td><td>-</td></tr>" for cve in cves)
    return f"""<html><head><title>Risolte vulnerabilità in VMware Workstation e Fusion - ACN</title></head><body>
<main><h1>Agenzia per la cybersicurezza nazionale</h1><h2>Risolte vulnerabilità in VMware Workstation e Fusion</h2>
<p>Alert</p><p>{code}</p><h3>Sintesi</h3>
<p>Aggiornamenti di sicurezza Broadcom sanano due vulnerabilità, di cui una con gravità “critica” e una con gravità “alta”, presenti in VMware Workstation e Fusion.</p>
<h3>Tipologia</h3><p>Arbitrary Code Execution</p>
<h3>Prodotti e/o versioni affette</h3><p>VMware Workstation</p><ul><li>25H2</li><li>26H1</li></ul>
<p>VMware Fusion</p><ul><li>25H2</li><li>26H1</li></ul>
<h3>Azioni di mitigazione</h3><p>Aggiornare.</p>
<h3>CVE ({len(cves)})</h3><table>{rows}</table>
<h3>Riferimenti (1)</h3><a href="{LINK.format(nid).strip()}">{LINK.format(nid).strip()}</a>
<p>Data pubblicazione</p><p>03/09/26 ore 12:41</p><p>Data Ultimo Aggiornamento</p><p>16/09/26 ore 14:07</p>
</main></body></html>"""


BROCADE_PAGE = """<html><body><main><h1>Broadcom security advisory (AV26-9999)</h1><p>Date:</p><p>October 1, 2026</p>
<p>Broadcom is affected by vulnerabilities in the following products:</p><p>Brocade Fabric OS</p><p>Prior to 9.2.2</p>
<p>The Cyber Centre encourages users to apply updates.</p></main></body></html>"""


def main() -> int:
    db_path = temp_dir("vmware-cert-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    import httpx
    from sqlalchemy import func, select

    import app.collectors.vmware as vmware
    import app.collectors.vmware_cert as cert
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent, Vendor
    from app.db.session import SessionLocal, engine
    from app.services.advisory_persistence import save_advisory_records

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    lines_in = vmware.product_lines_in

    # ------------------------------------------------------------------
    print("Feeds")
    entries = cert.parse_cccs_feed(cccs_feed([("https://cccs/a", "Splunk security advisory (AV26-1077)", "2026-10-22T19:29:12Z")]))
    check("CCCS Atom entry parsed", entries == [{"url": "https://cccs/a", "title": "Splunk security advisory (AV26-1077)",
                                                "updated": datetime(2026, 10, 22, 19, 29, 12, tzinfo=timezone.utc)}], str(entries))
    items = cert.parse_csirt_ita_feed(acn_feed([("https://acn/a", "Vulnerabilità in prodotti VMware", "2026-09-03T10:41:00Z", "x")]))
    check("CSIRT Italia RSS item parsed (dc:date)", items[0]["updated"] == datetime(2026, 9, 3, 10, 41, tzinfo=timezone.utc), str(items))
    for label, parse, xml in (
        ("empty CCCS feed: error", cert.parse_cccs_feed, cccs_feed([])),
        ("empty CSIRT Italia feed: error", cert.parse_csirt_ita_feed, acn_feed([])),
        ("not XML (Access Denied page): error", cert.parse_csirt_ita_feed, "<HTML><HEAD><TITLE>Access Denied"),
    ):
        try:
            parse(xml)
            raised = False
        except cert.CertFeedError:
            raised = True
        check(label, raised)

    print("Alert pages")
    [alert] = cert.parse_cccs_alert(cccs_page("AV26-1008", "VMSA-2026-9007", "39002", ["CVE-2026-90346", "CVE-2026-90347"]),
                                    "https://cccs/av26-1008", lines_in)
    check("CCCS: VMSA ID, title, CVEs, notificationId",
          alert["vmsa_id"] == "VMSA-2026-9007" and alert["notification_id"] == "39002"
          and alert["title"] == "VMware Workstation and Fusion updates address integer-overflow vulnerabilities"
          and alert["cves"] == ["CVE-2026-90346", "CVE-2026-90347"] and alert["alert_id"] == "AV26-1008", str(alert))
    check("CCCS: products and versions, date (non-breaking space)",
          alert["products"] == {"VMware Fusion": ["Prior to 26H1u1"], "VMware Workstation": ["Prior to 26H1u1"]}
          and alert["published"] == "2026-10-07T00:00:00+00:00", str(alert))
    [alert] = cert.parse_csirt_ita_alert(acn_page("AL03/260903/CSIRT-ITA", "39002", ["CVE-2026-90347", "CVE-2026-90346"]),
                                         "https://acn/al03", lines_in)
    check("CSIRT Italia: no VMSA ID, CVEs, products, severity in words",
          alert["vmsa_id"] is None and alert["cves"] == ["CVE-2026-90346", "CVE-2026-90347"]
          and alert["products"] == {"VMware Workstation": ["25H2", "26H1"], "VMware Fusion": ["25H2", "26H1"]}
          and alert["severity"] == "Critical" and alert["title"] == "Risolte vulnerabilità in VMware Workstation e Fusion",
          str(alert))
    check("CSIRT Italia: Rome time to UTC", alert["published"] == "2026-09-03T10:41:00+00:00", alert["published"])
    check("a Broadcom alert about Brocade: left out", cert.parse_cccs_alert(BROCADE_PAGE, "https://cccs/brocade", lines_in) == [])
    try:
        cert.parse_cccs_alert(cccs_page("AV26-1", "VMSA-2026-9007", "39002", ["CVE-2026-90346"], link=False), "u", lines_in)
        error = ""
    except cert.CertAlertError as exc:
        error = str(exc)
    check("a VMware alert without a Broadcom link: error", "no Broadcom link" in error, error)

    print("fetch_cert_alerts")
    since = datetime(2026, 9, 1, tzinfo=timezone.utc)
    pages = {
        "https://cccs/vmware": cccs_page("AV26-1008", "VMSA-2026-9007", "39002", ["CVE-2026-90346"]),
        "https://acn/vmware": acn_page("AL03/260903/CSIRT-ITA", "39002", ["CVE-2026-90346"]),
    }
    feeds = {
        "cccs": cccs_feed([
            ("https://cccs/vmware", "Broadcom VMware security advisory (AV26-1008)", "2026-10-07T12:00:00Z"),
            ("https://cccs/splunk", "Splunk security advisory (AV26-1077)", "2026-10-07T13:00:00Z"),
            ("https://cccs/old", "VMware security advisory (AV26-100)", "2026-08-01T00:00:00Z"),
        ]),
        "acn": acn_feed([
            ("https://acn/vmware", "Risolte vulnerabilità in VMware Workstation e Fusion", "2026-09-03T10:41:00Z", "x"),
            ("https://acn/weekly", "La Settimana Cibernetica del 6 settembre 2026", "2026-09-06T10:00:00Z", "VMware, Cisco"),
            ("https://acn/old", "Notizia", "2026-08-20T00:00:00Z", "x"),
        ]),
    }
    requested: list[str] = []

    flaky: dict[str, int] = {}  # URL -> failures still to give

    def site(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if flaky.get(url):
            flaky[url] -= 1
            if "acn" in url:
                return httpx.Response(503)
            raise httpx.RemoteProtocolError("Connection reset by peer", request=request)
        if "cccs-feed" in url:
            return httpx.Response(200, text=feeds["cccs"])
        if "acn-feed" in url:
            return httpx.Response(200, text=feeds["acn"]) if feeds["acn"] else httpx.Response(403, text="Access Denied")
        return httpx.Response(200, text=pages[url]) if url in pages else httpx.Response(404)

    sources = (
        (cert.CCCS, "https://cccs-feed/", cert.parse_cccs_feed, cert.parse_cccs_alert),
        (cert.CSIRT_ITA, "https://acn-feed/", cert.parse_csirt_ita_feed, cert.parse_csirt_ita_alert),
    )

    def run(known=None, since=since):
        requested.clear()
        with httpx.Client(transport=httpx.MockTransport(site)) as client:
            return cert.fetch_cert_alerts(since=since, known=known or {}, product_lines_in=lines_in,
                                          client=client, pause=0, retry_wait=0, sources=sources)

    alerts, problems = run()
    check("only the VMware alerts' pages read (not Splunk, not the weekly bulletin, not older ones)",
          sorted(a["url"] for a in alerts) == ["https://acn/vmware", "https://cccs/vmware"]
          and not any(u.endswith(("splunk", "weekly", "old")) for u in requested) and problems == [],
          f"{requested}, {problems}")
    known = {a["url"]: a["feed_updated"] for a in alerts}
    alerts, problems = run(known)
    check("unchanged alerts: no page read again", alerts == [] and len(requested) == 2, str(requested))
    alerts, problems = run(since=datetime(2026, 6, 1, tzinfo=timezone.utc))
    coverage = [p for p in problems if "reaches back only to" in p]
    check("feed doesn't reach the window start: a problem per feed",
          [p.split()[0] for p in coverage] == ["CCCS", "CSIRT-ITA"], str(problems))
    flaky.update({"https://cccs-feed/": 1, "https://acn/vmware": 1})
    alerts, problems = run()
    check("one dropped connection (feed) / server error (page): retried, no problem",
          len(alerts) == 2 and problems == [] and requested.count("https://cccs-feed/") == 2
          and requested.count("https://acn/vmware") == 2, f"{requested}, {problems}")
    flaky.update({"https://cccs-feed/": 2})
    alerts, problems = run()
    check("   failing twice: a problem, the other feed still read",
          [a["cert"] for a in alerts] == ["CSIRT-ITA"] and len(problems) == 1
          and problems[0].startswith("CCCS feed: Connection reset"), str(problems))
    flaky.clear()
    feeds["acn"] = ""
    alerts, problems = run()
    check("CSIRT Italia down: a problem, CCCS still read",
          [a["cert"] for a in alerts] == ["CCCS"] and len(problems) == 1 and problems[0].startswith("CSIRT-ITA feed"),
          str(problems))
    check("   403 not retried", requested.count("https://acn-feed/") == 1, str(requested))

    # ------------------------------------------------------------------
    print("Collector: CERT alert -> VMSA rename -> NVD -> Broadcom")
    now = datetime.now(timezone.utc)
    acn_alert = cert.parse_csirt_ita_alert(acn_page("AL03/260903/CSIRT-ITA", NID_ACN_FIRST, ["CVE-2026-90346", "CVE-2026-90347"]),
                                           "https://acn/al03", lines_in)[0] | {"feed_updated": "2026-09-03T10:41:00+00:00"}
    cccs_alert = cert.parse_cccs_alert(cccs_page("AV26-1008", "VMSA-2026-9007", NID_ACN_FIRST, ["CVE-2026-90346", "CVE-2026-90347"]),
                                       "https://cccs/av26-1008", lines_in)[0] | {"feed_updated": "2026-10-07T12:00:00+00:00"}

    def nvd_cve(cve_id: str, nid: str, score: float) -> dict:
        return {"id": cve_id, "published": "2026-10-07T15:15:00.000",
                "descriptions": [{"lang": "en", "value": f"VMware Workstation and Fusion contain a flaw ({cve_id})."}],
                "metrics": {"cvssMetricV31": [{"source": "security@vmware.com", "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "HIGH"}}]},
                "references": [{"url": LINK.format(nid).strip()}]}

    state = {"alerts": [], "problems": [], "cves": []}
    originals = (vmware.fetch_all_vmware_summaries.__defaults__, vmware.BroadcomBrowser,
                 vmware.fetch_nvd_vmware_cves, vmware.fetch_cert_alerts)

    def blocked(**kwargs):
        raise vmware.VMwareDiscoveryError("Client error '403 Forbidden'")

    class BlockedBrowser:
        def __enter__(self):
            raise vmware.VMwareBlockedError("blocked")

        def __exit__(self, *a):
            pass

    def collect() -> tuple[list, "vmware.VMwareCollector"]:
        collector = vmware.VMwareCollector(lookback_days=3)
        records = collector.fetch()
        with SessionLocal() as db:
            save_advisory_records(db, records)
        return records, collector

    def vmware_rows() -> dict[str, Advisory]:
        with SessionLocal() as db:
            rows = db.scalars(select(Advisory).join(Vendor).where(Vendor.name == "VMware")).all()
            for row in rows:
                db.expunge(row)
        return {row.advisory_id: row for row in rows}

    try:
        vmware.fetch_all_vmware_summaries.__defaults__ = (blocked,)
        vmware.BroadcomBrowser = BlockedBrowser
        vmware.fetch_cert_alerts = lambda **kwargs: (list(state["alerts"]), list(state["problems"]))
        vmware.fetch_nvd_vmware_cves = lambda start, end: list(state["cves"])

        # 1. CSIRT Italia only
        state["alerts"] = [acn_alert]
        records, collector = collect()
        rows = vmware_rows()
        row = rows.get(f"BROADCOM-{NID_ACN_FIRST}")
        check("1. CSIRT Italia only: BROADCOM-<id>, from CERT alert, severity in words, no CVSS",
              list(rows) == [f"BROADCOM-{NID_ACN_FIRST}"] and row.source_data["source"] == "cert_alert"
              and row.severity == "Critical" and row.cvss is None, f"{list(rows)}")
        note = cert.cert_alert_note(row.source_data)
        check("   note: from CERT alert, details pending", note and note.startswith("From CERT alert (CSIRT Italia AL03/260903/CSIRT-ITA)")
              and "details pending" in note, str(note))
        check("   no issues: via CERT alerts, fallback complete", collector.issues == [] and collector.via_fallback
              and collector.info_message == "via CERT alerts (Broadcom blocked)" and collector.fallback_complete,
              str(collector.issues))
        first_id = row.id

        # 2. CCCS gives the VMSA ID: rename in place
        state["alerts"] = [cccs_alert]
        records, collector = collect()
        rows = vmware_rows()
        row = rows.get("VMSA-2026-9007")
        check("2. CCCS later: renamed in place to VMSA-2026-9007 (same row, no duplicate)",
              list(rows) == ["VMSA-2026-9007"] and row.id == first_id
              and records[0].replaces_advisory_id == f"BROADCOM-{NID_ACN_FIRST}", f"{list(rows)}")
        check("   English title and versions, both alerts kept",
              row.title == "VMware Workstation and Fusion updates address integer-overflow vulnerabilities"
              and len(row.source_data["cert_alerts"]) == 2, row.title)
        with SessionLocal() as db:
            events = db.scalars(select(AdvisoryEvent).where(AdvisoryEvent.advisory_id == first_id).order_by(AdvisoryEvent.id)).all()
            rename = [e.changes.get("advisory_id") for e in events if e.changes]
        check("   history kept, rename recorded",
              [e.event_type for e in events][:2] == ["created", "updated"]
              and {"old": f"BROADCOM-{NID_ACN_FIRST}", "new": "VMSA-2026-9007"} in rename, str(rename))
        from app.services.advisory_events import advisory_history
        with SessionLocal() as db:
            labels = [entry.renamed for entry in advisory_history(db, first_id) if entry.renamed]
        check("   history label: old → new ID", labels == [f"BROADCOM-{NID_ACN_FIRST} → VMSA-2026-9007"], str(labels))

        # 3. NVD catches up
        state["alerts"] = []
        state["cves"] = [nvd_cve("CVE-2026-90346", NID_ACN_FIRST, 9.3), nvd_cve("CVE-2026-90347", NID_ACN_FIRST, 7.8)]
        records, collector = collect()
        rows = vmware_rows()
        row = rows.get("VMSA-2026-9007")
        check("3. NVD catches up: same advisory updated with CVSS, no duplicate",
              list(rows) == ["VMSA-2026-9007"] and row.cvss == 9.3 and row.severity == "Critical"
              and row.source_data["source"] == "cert_alert" and len(row.source_data["cert_alerts"]) == 2,
              f"{list(rows)}, {row.cvss}")
        check("   note: CVSS from NVD", "CVSS from NVD" in (cert.cert_alert_note(row.source_data) or ""))
        check("   NVD details for a CERT advisory: no issue", collector.issues == [], str(collector.issues))

        # 4. Broadcom unblocked: its record replaces the CERT data;
        # a BROADCOM-<id> NVD-only record is renamed to its VMSA ID.
        state["cves"] = [nvd_cve("CVE-2026-90401", NID_NVD_ONLY, 8.1)]
        records, collector = collect()
        nvd_only_id = vmware_rows()[f"BROADCOM-{NID_NVD_ONLY}"].id
        check("   an advisory only from NVD: an issue with the count",
              [i.message for i in collector.issues] == ["NVD fallback used for 1 advisories (no CERT alert for them)."],
              str(collector.issues))
        records, collector = collect()
        check("   ... listed again unchanged: not counted again", collector.issues == [], str(collector.issues))
        summaries = [
            {"notificationId": int(NID_ACN_FIRST), "notificationUrl": "https://example.com/a1", "published": f"{now:%d %B %Y}"},
            {"notificationId": int(NID_NVD_ONLY), "notificationUrl": "https://example.com/a4", "published": f"{now:%d %B %Y}"},
        ]
        ids = {int(NID_ACN_FIRST): "VMSA-2026-9007", int(NID_NVD_ONLY): "VMSA-2026-9010"}
        original_parse, original_normalize = vmware.parse_vmware_detail, vmware.normalize_vmware_advisory
        try:
            vmware.parse_vmware_detail = lambda html: {}
            vmware.normalize_vmware_advisory = lambda summary, detail: vmware.AdvisoryRecord(
                vendor="VMware", advisory_id=ids[summary["notificationId"]], title="Broadcom's own title",
                cves=["CVE-2026-90346"], cvss=9.3, severity="Critical", source_url=summary["notificationUrl"],
                source_type="html", source_data={"notification_id": summary["notificationId"], "response_matrix": []},
                collected_at=now)
            records = vmware.VMwareCollector(lookback_days=3)._collect(summaries, lambda url: "")
        finally:
            vmware.parse_vmware_detail, vmware.normalize_vmware_advisory = original_parse, original_normalize
        with SessionLocal() as db:
            save_advisory_records(db, records)
        rows = vmware_rows()
        check("4. Broadcom's record: same advisory, no longer a CERT record",
              rows["VMSA-2026-9007"].id == first_id and rows["VMSA-2026-9007"].title == "Broadcom's own title"
              and cert.cert_alert_note(rows["VMSA-2026-9007"].source_data) is None, str(list(rows)))
        check("   BROADCOM-<id> from NVD renamed to its VMSA ID",
              sorted(rows) == ["VMSA-2026-9007", "VMSA-2026-9010"] and rows["VMSA-2026-9010"].id == nvd_only_id, str(sorted(rows)))

        # 5. CERT alert for an advisory saved from Broadcom: left alone
        state["cves"] = []
        state["alerts"] = [cccs_alert]
        records, collector = collect()
        check("5. CERT alert for a Broadcom-saved advisory: left alone",
              records == [] and vmware_rows()["VMSA-2026-9007"].title == "Broadcom's own title"
              and collector.issues == [], str(collector.issues))
        vmware_cve = cert.parse_cccs_alert(cccs_page("AV26-2000", "VMSA-2026-9010", "39999", ["CVE-2026-90401"]),
                                           "https://cccs/av26-2000", lines_in)[0]
        state["alerts"] = [vmware_cve]
        records, collector = collect()
        check("   ... also under another notificationId (same VMSA ID)", records == [] and len(vmware_rows()) == 2,
              str([r.advisory_id for r in records]))

        # 6. a CERT problem
        state["alerts"], state["problems"] = [], ["CSIRT-ITA feed: Client error '403 Forbidden'"]
        records, collector = collect()
        check("6. CERT problem: an issue, NVD covered the window",
              [i.message for i in collector.issues] == ["CERT alerts: CSIRT-ITA feed: Client error '403 Forbidden'"]
              and collector.fallback_complete and collector.info_message == "via NVD fallback (Broadcom blocked)",
              str(collector.issues))
        with SessionLocal() as db:
            total = db.scalar(select(func.count()).select_from(Advisory))
        check("no duplicates overall", total == 2, str(total))

        # 7. run status
        print("Run status")
        from app.db.models import CollectorRun
        from app.services.collector_runner import run_collector
        from app.services.job_runs import vendor_status
        from app.services.scheduled_collection import JOBS, catch_up_starts
        from app.services.system_health import build_report

        def nvd_down(start, end):
            raise vmware.VMwareDiscoveryError("NVD: 503 Service Unavailable")

        def run(alerts, problems, cves) -> tuple[CollectorRun, "vmware.VMwareCollector"]:
            state["alerts"], state["problems"], state["cves"] = alerts, problems, cves
            vmware.fetch_nvd_vmware_cves = cves if callable(cves) else (lambda start, end: list(state["cves"]))
            collector = vmware.VMwareCollector(lookback_days=3)
            try:
                run_collector(collector)
            finally:
                vmware.fetch_nvd_vmware_cves = lambda start, end: list(state["cves"])
            with SessionLocal() as db:
                last = db.scalars(select(CollectorRun).order_by(CollectorRun.id.desc()).limit(1)).one()
                db.expunge(last)
            return last, collector

        row, _ = run([], [], [])
        check("7a. both feeds read, no VMware items: success, note, via fallback",
              row.status == "success" and row.via_fallback and row.error_message is None
              and row.info_message == "via CERT alerts (Broadcom blocked)", f"{row.status} {row.error_message}")
        acn_new = acn_alert | {"notification_id": "39020", "url": "https://acn/al20", "feed_updated": "2026-10-23T08:00:00+00:00"}
        row, _ = run([acn_new], [], [])
        check("7b. both feeds read, a new VMware alert: success", row.status == "success" and row.saved_count == 1,
              f"{row.status} {row.error_message}")
        row, _ = run([], [], nvd_down)
        check("7c. both feeds read, NVD down: success, NVD problem in the note",
              row.status == "success" and row.info_message.startswith("via CERT alerts (Broadcom blocked); NVD fallback failed: NVD: 503"),
              f"{row.status} {row.info_message}")
        row, _ = run([], [], [nvd_cve("CVE-2026-90501", "39021", 8.8)])
        check("7d. an advisory only from NVD: partial, NVD fallback used for 1",
              row.status == "partial" and row.error_message == "NVD fallback used for 1 advisories (no CERT alert for them)."
              and row.via_fallback, f"{row.status} {row.error_message}")
        row, collector = run([], ["CCCS feed: timed out"], [])
        check("7e. a CERT feed failed, NVD covered the window: partial, the feed problem, nothing new is ok",
              row.status == "partial" and row.error_message == "CERT alerts: CCCS feed: timed out"
              and row.fallback_complete and row.info_message == "via NVD fallback (Broadcom blocked)",
              f"{row.status} {row.error_message}")
        row, collector = run([], ["CCCS feed: timed out", "CSIRT-ITA feed: 403"], nvd_down)
        # collect_vendor exits 2 for a partial run with nothing fetched
        # and no complete fallback: the window records VMware as failed.
        exit_code = 2 if row.fetched_count == 0 and not row.fallback_complete else 0
        check("7f. every source failed: failed", vendor_status(exit_code, row.status) == "failed"
              and "NVD fallback failed: NVD: 503" in row.error_message, f"{row.status} {row.error_message}")

        with SessionLocal() as db:
            broadcom_start = now - timedelta(days=20)
            db.add(CollectorRun(vendor="VMware", status="success", fetched_count=3, saved_count=0,
                                started_at=broadcom_start, finished_at=broadcom_start + timedelta(minutes=2)))
            db.commit()
            start = catch_up_starts(db, {"vmware": JOBS["vmware"]}, margin_days=1)["vmware"]
        check("7g. catch-up starts from the last full Broadcom success, not a CERT one",
              start == broadcom_start - timedelta(days=1), str(start))

        run([], [], [])
        with SessionLocal() as db:
            report = build_report(db)
        health = next(v for v in report["vendors"] if v["vendor"] == "VMware")
        check("7h. System Health: VMware ok, grey note, not a problem",
              health["status"] == "success" and health["info_message"] == "via CERT alerts (Broadcom blocked)"
              and health["error_message"] is None and not any("VMware" in p for p in report["problems"]),
              f"{health} {report['problems']}")
    finally:
        (vmware.fetch_all_vmware_summaries.__defaults__, vmware.BroadcomBrowser,
         vmware.fetch_nvd_vmware_cves, vmware.fetch_cert_alerts) = originals

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_vmware_cert_alerts() -> None:
    # Separate process: its own temporary database (the app's engine is
    # created once, on first import).
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
