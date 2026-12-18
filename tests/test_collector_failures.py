"""
Collector failures are never a silent success (docs/collectors.md,
problems 1, 3, 8, 9, 10).

- Nutanix: portal down, portal listing nothing, a PDF that can't be read:
  an issue each (the row is still saved from the portal)
- empty source lists are issues: Commvault index, QNAP list, Nutanix
  portal, OpenCVE (Ivanti, Rubrik, Trend Micro, Ruckus), and the archives
  touched here anyway (Cisco, Palo Alto, Veeam, Ruckus bulletins); an
  in-window filter leaving nothing is still success
- shared retries (http_retry.get_with_retry: 429 with Retry-After, 5xx,
  dropped connections, timeouts) in Palo Alto, Commvault, Nutanix, Veeam,
  Citrix articles, Cisco, Microsoft, Ruckus
- paging that stops early sets "incomplete" (Cisco, Palo Alto)
- fallbacks are reported: Palo Alto JSON record (issue), QNAP detail
  page (issue) and CVE record -> cve.org (grey note), Citrix cve.org
  (grey note)

Fake HTTP (httpx.MockTransport), no network, no database writes.

    .venv/bin/python tests/test_collector_failures.py
"""

import os
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]


def main() -> int:
    os.environ["DATABASE_URL"] = f"sqlite:///{temp_dir('collector-failures-') / 'unused.db'}"
    sys.path.insert(0, str(REPO))

    import httpx

    from app.collectors import (
        cisco, citrix, commvault, ivanti, microsoft, nutanix, paloalto,
        qnap, rubrik, ruckus, trendmicro, veeam,
    )
    from app.collectors.base import BaseCollector

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    slept: list[float] = []
    BaseCollector.retry_sleep = staticmethod(slept.append)
    for module in (qnap, trendmicro, ruckus, microsoft):
        module.time.sleep = lambda seconds: None  # pacing gaps

    real_client = httpx.Client

    @contextmanager
    def fake_http(handler):
        """Every httpx.Client the collectors create answers from handler."""
        httpx.Client = lambda **kw: real_client(transport=httpx.MockTransport(handler), **{
            k: v for k, v in kw.items() if k != "transport"})
        try:
            yield
        finally:
            httpx.Client = real_client

    def flaky(responses):
        """Answers in turn (a callable raises / builds the response)."""
        answers = iter(responses)

        def handler(request):
            answer = next(answers)
            return answer(request) if callable(answer) else answer
        return handler

    def drop(request):
        raise httpx.RemoteProtocolError("Server disconnected without sending a response", request=request)

    def issues(collector) -> str:
        return " | ".join(f"{i.item_id}: {i.message}" for i in collector.issues)

    today = datetime.now(timezone.utc)
    day = today.strftime("%Y-%m-%d")

    # ------------------------------------------------------------ Nutanix
    print("Nutanix")
    collector = nutanix.NutanixCollector(lookback_days=30)

    def portal_down():
        raise TimeoutError("Timeout 30000ms exceeded")
    collector._portal_html = portal_down
    with fake_http(lambda r: httpx.Response(404)):
        records = collector.fetch()
    check("portal down: an issue, not success", records == [] and "portal failed to load" in issues(collector), issues(collector))

    collector._portal_html = lambda: "<html><table></table></html>"
    with fake_http(lambda r: httpx.Response(404)):
        collector.fetch()
    check("portal listing nothing: an issue", "Nutanix portal listed nothing" in issues(collector), issues(collector))

    def portal_row(number: int, date: str) -> str:
        return (f'<tr><td><a href="https://download.test/SA_{number:04d}.pdf">Security Advisory #{number}</a></td>'
                f"<td>High</td><td>{date}</td><td>AOS 6.x</td><td>Issue in AOS (CVE-2026-9{number:04d})</td></tr>")

    old = (today - timedelta(days=400)).strftime("%b %d, %Y")
    collector._portal_html = lambda: f"<table>{portal_row(50, old)}</table>"
    with fake_http(lambda r: httpx.Response(404)):
        records = collector.fetch()
    check("only old advisories: success, nothing fetched", records == [] and not collector.issues, issues(collector))

    collector._portal_html = lambda: f"<table>{portal_row(57, today.strftime('%b %d, %Y'))}</table>"
    slept.clear()
    with fake_http(lambda r: httpx.Response(503)):
        records = collector.fetch()
    check("PDF 503: retried (3 waits), then an issue", slept == list(BaseCollector.RETRY_WAITS)
          and "PDF not read" in issues(collector), f"{slept} {issues(collector)}")
    check("... the row is still saved from the portal", [r.advisory_id for r in records] == ["Nutanix-0057"]
          and records[0].cves == ["CVE-2026-90057"], str(records))

    # ----------------------------------------------------------- Commvault
    print("Commvault")

    def commvault_index(*rows: str) -> str:
        head = "<tr><th>ID</th><th>Impact</th><th>Synopsis</th><th>CVE</th><th>Updated</th><th>Issued</th></tr>"
        return f"<table>{head}{''.join(rows)}</table>"

    def commvault_row(advisory_id: str, date: str) -> str:
        return (f'<tr><td><a href="/{advisory_id}.html">{advisory_id}</a></td><td>High</td><td>Fake</td>'
                f"<td>CVE-2026-91000</td><td>{date}</td><td>{date}</td></tr>")

    collector = commvault.CommvaultCollector(lookback_days=30)
    with fake_http(lambda r: httpx.Response(200, text=commvault_index())):
        collector.fetch()
    check("empty index: an issue", "Commvault advisory index listed nothing" in issues(collector), issues(collector))

    slept.clear()
    with fake_http(flaky([httpx.Response(502), drop,
                          httpx.Response(200, text=commvault_index(commvault_row("CV_2025_01_1", "2025-01-10")))])):
        records = collector.fetch()
    check("index 502 + dropped connection: retried, then success (nothing in window)",
          slept == [5.0, 15.0] and records == [] and not collector.issues, f"{slept} {issues(collector)}")

    # ---------------------------------------------------------------- QNAP
    print("QNAP")
    collector = qnap.QnapCollector(lookback_days=30)
    with fake_http(lambda r: httpx.Response(200, json={"items": []})):
        collector.fetch()
    check("empty list: an issue", "QNAP advisory list listed nothing" in issues(collector), issues(collector))

    item = {"bulletin_id": "QSA-26-90", "cve_list": "CVE-2026-92000", "title": "Fake", "severity": "High",
            "publication_date": day, "last_update_date": day}

    def qnap_site(request):
        if request.url.params.get("no_paginate"):
            return httpx.Response(200, json={"items": [item]})
        if "cveawg" in request.url.host:
            return httpx.Response(200, json={"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 7.5}}]}}})
        return httpx.Response(503)

    with fake_http(lambda r: qnap_site(r) if "cveawg" in r.url.host or r.url.params.get("no_paginate")
                   else httpx.Response(503)):
        records = collector.fetch()
    check("detail page down: an issue, saved from the list", "Detail page not read" in issues(collector)
          and [r.advisory_id for r in records] == ["QNAP-QSA-26-90"], issues(collector))
    check("... CVSS still from cve.org", records and records[0].cvss == 7.5, str(records and records[0].cvss))

    page = '<html><a href="/files/CVE-2026-92000.json">record</a>Release date ... Severity</html>'

    def qnap_attachment_down(request):
        if request.url.params.get("no_paginate"):
            return httpx.Response(200, json={"items": [item]})
        if "cveawg" in request.url.host:
            return httpx.Response(200, json={"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 7.5}}]}}})
        if request.url.path.endswith(".json"):
            return httpx.Response(500)
        return httpx.Response(200, text=page)

    with fake_http(qnap_attachment_down):
        records = collector.fetch()
    check("QNAP's CVE record down, cve.org answers: grey note, score kept",
          "CVSS from cve.org" in (collector.info_message or "") and records and records[0].cvss == 7.5,
          f"{collector.info_message} {issues(collector)}")

    # ----------------------------------------------------------- Palo Alto
    print("Palo Alto")

    def pa_row(cve_id: str, date: str) -> str:
        return (f'<tr><td><b class="high">7.5</b></td><td><a href="/{cve_id}">{cve_id}\nFake {cve_id}</a></td>'
                '<td><div class="vflx"><div>PAN-OS 11.2</div></div></td>'
                '<td><div class="vflx"><div>&lt; 11.2.5</div></div></td>'
                '<td><div class="vflx"><div>&gt;= 11.2.5</div></div></td>'
                f"<td>{date}</td><td>{date}</td></tr>")

    def pa_json(request):
        return httpx.Response(200, json={"containers": {"cna": {
            "descriptions": [{"lang": "en", "value": "Fake."}],
            "metrics": [{"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}})

    collector = paloalto.PaloAltoCollector(lookback_days=30)
    with fake_http(lambda r: httpx.Response(200, text="<table></table>")):
        collector.fetch()
    check("empty table: an issue", "Palo Alto advisory table listed nothing" in issues(collector), issues(collector))

    def pa_page2_down(request):
        if request.url.path == "/":
            if request.url.params.get("page") == "1":
                return httpx.Response(200, text=f"<table>{pa_row('CVE-2026-93001', day)}</table>")
            return httpx.Response(503)
        return pa_json(request)

    slept.clear()
    with fake_http(pa_page2_down):
        records = collector.fetch()
    check("page 2 down: retried, then incomplete + issue", collector.incomplete
          and slept == list(BaseCollector.RETRY_WAITS) and "page 2 failed" in issues(collector), issues(collector))
    check("... page 1's advisory kept", [r.advisory_id for r in records] == ["CVE-2026-93001"])

    def pa_json_down(request):
        if request.url.path == "/":
            if request.url.params.get("page") == "1":
                return httpx.Response(200, text=f"<table>{pa_row('CVE-2026-93002', day)}</table>")
            return httpx.Response(200, text="<table></table>")
        return httpx.Response(500)

    with fake_http(pa_json_down):
        records = collector.fetch()
    check("JSON record down: an issue, table score used", not collector.incomplete
          and "JSON record not read" in issues(collector) and records[0].cvss == 7.5, issues(collector))

    slept.clear()
    answers = iter([httpx.Response(429, headers={"Retry-After": "30"})])

    def pa_rate_limited(request):
        if request.url.path == "/" and request.url.params.get("page") == "1":
            nxt = next(answers, None)
            if nxt is not None:
                return nxt
            return httpx.Response(200, text=f"<table>{pa_row('CVE-2026-93003', day)}</table>")
        if request.url.path == "/":
            return httpx.Response(200, text="<table></table>")
        return pa_json(request)

    with fake_http(pa_rate_limited):
        records = collector.fetch()
    check("429 Retry-After 30: waited 30 s, then success", slept == [30.0] and not collector.issues
          and len(records) == 1, f"{slept} {issues(collector)}")

    # --------------------------------------------------------------- Cisco
    print("Cisco")
    stamp = today.strftime("%Y-%m-%dT%H:%M:%S")

    def cisco_item(n: int, total: int) -> dict:
        return {"identifier": f"cisco-sa-fake-{n}", "title": "Fake", "severity": "High", "cve": f"CVE-2026-94{n:03d}",
                "firstPublished": stamp, "lastPublished": stamp, "totalCount": total}

    csaf = {"vulnerabilities": [], "product_tree": {}}

    collector = cisco.CiscoCollector(lookback_days=30)
    with fake_http(lambda r: httpx.Response(200, json=[])):
        collector.fetch()
    check("empty listing: an issue", "Cisco advisory listing listed nothing" in issues(collector), issues(collector))

    def cisco_short(request):
        if "csaf" in request.url.path:
            return httpx.Response(200, json=csaf)
        offset = int(request.url.params.get("offset"))
        return httpx.Response(200, json=[cisco_item(n, 250) for n in range(100)] if offset == 0 else [])

    with fake_http(cisco_short):
        records = collector.fetch()
    check("listing ends early (100 of 250): incomplete + issue", collector.incomplete
          and "ended early" in issues(collector) and len(records) == 100, issues(collector)[:200])

    def cisco_page_down(request):
        if "csaf" in request.url.path:
            return httpx.Response(200, json=csaf)
        offset = int(request.url.params.get("offset"))
        return httpx.Response(200, json=[cisco_item(n, 250) for n in range(100)]) if offset == 0 else httpx.Response(502)

    with fake_http(cisco_page_down):
        collector.fetch()
    check("page 2 fails after retries: incomplete + issue", collector.incomplete
          and "listing failed" in issues(collector), issues(collector)[:200])

    slept.clear()
    csaf_answers = iter([httpx.Response(504), httpx.Response(429, headers={"Retry-After": "20"})])

    def cisco_csaf_flaky(request):
        if "csaf" in request.url.path:
            return next(csaf_answers, None) or httpx.Response(200, json=csaf)
        return httpx.Response(200, json=[cisco_item(1, 1)])

    with fake_http(cisco_csaf_flaky):
        records = collector.fetch()
    check("CSAF 504 then 429 (Retry-After 20): retried, success", slept == [5.0, 20.0]
          and not collector.issues and not collector.incomplete, f"{slept} {issues(collector)}")

    # ----------------------------------------------------------- Microsoft
    print("Microsoft")
    collector = microsoft.MicrosoftCollector(since=today - timedelta(days=2))
    slept.clear()
    with fake_http(flaky([httpx.Response(500), lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow", request=r)),
                          httpx.Response(200, json={"value": []})])):
        records = collector.fetch()
    check("500, then a timeout: retried (10, 20 s), then success", slept == [10.0, 20.0]
          and records == [] and not collector.issues, f"{slept} {issues(collector)}")

    # -------------------------------------------------------------- Ruckus
    print("Ruckus")
    collector = ruckus.RuckusCollector(since=today - timedelta(days=2))
    slept.clear()
    with fake_http(flaky([httpx.Response(502), drop, httpx.Response(200, text="ok")])) as _:
        response = collector._get(httpx.Client(), "https://support.test/x", interval=0)
    check("502, dropped connection: retried (10, 20 s)", response.status_code == 200 and slept == [10.0, 20.0], str(slept))
    with fake_http(lambda r: httpx.Response(404)):
        response = collector._get(httpx.Client(), "https://opencve.test/cve/", interval=0)
    check("404 returned to the caller (end of OpenCVE paging), not retried", response.status_code == 404)

    with fake_http(lambda r: httpx.Response(200, text="<table></table>")):
        collector.fetch()
    check("empty bulletin list and empty OpenCVE tags: issues",
          "RUCKUS bulletin list listed nothing" in issues(collector)
          and "OpenCVE (RUCKUS vendor tags) listed nothing" in issues(collector), issues(collector))

    # --------------------------------------------------------------- Veeam
    print("Veeam")
    collector = veeam.VeeamCollector(lookback_days=30)
    with fake_http(lambda r: httpx.Response(200, json={"articles": []})):
        collector.fetch()
    check("empty article list: an issue", "Veeam KB security article list listed nothing" in issues(collector),
          issues(collector))

    article_html = ("<html>CVE-2026-95000 Fake issue. <b>Severity:</b> High <b>CVSS v3.1 Score:</b> 8.1"
                    f'<script type="application/ld+json">{{"datePublished": "{day}T10:00:00Z",'
                    f' "dateModified": "{day}T10:00:00Z"}}</script></html>')
    page_answers = iter([httpx.Response(503)])

    def veeam_site(request):
        if request.url.path == "/services/kb-articles":
            return httpx.Response(200, json={"articles": [
                {"id": "KB9000", "url": "/kb9000", "title": "Fake", "date": day, "product": []}]})
        return next(page_answers, None) or httpx.Response(200, text=article_html)

    slept.clear()
    with fake_http(veeam_site):
        records = collector.fetch()
    check("article page 503: retried, then saved", slept == [5.0] and not collector.issues
          and [r.advisory_id for r in records] == ["CVE-2026-95000"], f"{slept} {issues(collector)}")

    # -------------------------------------------------------------- Citrix
    print("Citrix")
    real_get = citrix.httpx.get
    citrix._CVEORG_CVSS_CACHE.clear()
    failures_seen: list[str] = []

    def cveorg_down(url, **kw):
        raise httpx.ConnectError("connection refused")
    citrix.httpx.get = cveorg_down
    score = citrix._cveorg_cvss("CVE-2026-96000", failures_seen)
    citrix.httpx.get = lambda url, **kw: httpx.Response(404, request=httpx.Request("GET", url))
    score_404 = citrix._cveorg_cvss("CVE-2026-96001", failures_seen)
    citrix.httpx.get = real_get
    check("cve.org down: no score, reported, not cached", score is None and failures_seen == ["CVE-2026-96000"]
          and "CVE-2026-96000" not in citrix._CVEORG_CVSS_CACHE, str(failures_seen))
    check("cve.org 404 (not published yet): no score, not a failure", score_404 is None
          and "CVE-2026-96001" in citrix._CVEORG_CVSS_CACHE)

    real_discover, real_normalize = citrix.discover_citrix_bulletins, citrix.normalize_citrix_article
    citrix.discover_citrix_bulletins = lambda: [{"article_number": "CTX900001"}]
    from app.models.advisory import AdvisoryRecord

    def fake_normalize(article_number, article, cveorg_failures=None):
        cveorg_failures.append("CVE-2026-96002")
        return AdvisoryRecord(vendor="CITRIX", advisory_id=article_number, title="Fake", cves=["CVE-2026-96002"],
                              published_at=today, updated_at=today, source_url="https://support.test/ctx",
                              source_type="api", collected_at=today)
    citrix.normalize_citrix_article = fake_normalize
    article = {"status": "success", "data": {"articledetails": {"firstPublishedDateVal": today.strftime("%m-%d-%Y %H:%M")}}}
    slept.clear()
    collector = citrix.CitrixCollector(lookback_days=30)
    try:
        with fake_http(flaky([httpx.Response(503), httpx.Response(200, json=article)])):
            records = collector.fetch()
    finally:
        citrix.discover_citrix_bulletins, citrix.normalize_citrix_article = real_discover, real_normalize
    check("article API 503: retried, then saved", slept == [5.0] and len(records) == 1 and not collector.issues,
          f"{slept} {issues(collector)}")
    check("cve.org failure: grey note, run not partial", "No CVSS for (cve.org didn't answer): CVE-2026-96002"
          in (collector.info_message or ""), str(collector.info_message))

    # ------------------------------------------------- OpenCVE collectors
    print("OpenCVE (Ivanti, Rubrik, Trend Micro)")
    collector = ivanti.IvantiCollector(lookback_days=2)
    collector._discover_cve_ids = lambda page: []
    collector._discover_nvd_cve_ids = lambda start, end: []
    collector.fetch()
    check("Ivanti: empty OpenCVE list: an issue", "OpenCVE (vendor ivanti) listed nothing" in issues(collector),
          issues(collector))

    collector = rubrik.RubrikCollector(lookback_days=2)
    collector._scrape_opencve_page = lambda page: []
    collector.fetch()
    check("Rubrik: empty OpenCVE list: an issue", "OpenCVE (vendor rubrik) listed nothing" in issues(collector),
          issues(collector))

    collector = trendmicro.TrendMicroCollector(lookback_days=2)
    with fake_http(lambda r: httpx.Response(200, text="<table></table>")):
        collector.fetch()
    check("Trend Micro: empty OpenCVE list: an issue", "OpenCVE (vendor trendmicro) listed nothing" in issues(collector),
          issues(collector))
    collector = trendmicro.TrendMicroCollector(lookback_days=2)
    with fake_http(lambda r: httpx.Response(403)):
        collector.fetch()
    check("Trend Micro: OpenCVE 403 on page 1: an issue (was a silent stop)", "returned HTTP 403" in issues(collector),
          issues(collector))
    old_row = ('<tr><td><a href="/cve/CVE-2020-0001">CVE-2020-0001</a></td><td>x</td><td>Apex One</td>'
               '<td>2020-01-01</td><td>7.5 High</td></tr>')
    collector = trendmicro.TrendMicroCollector(lookback_days=2)
    collector._build_record = lambda client, candidate, collected_at: None
    with fake_http(lambda r: httpx.Response(200, text=f"<table>{old_row}</table>") if r.url.params.get("page") == "1"
                   else httpx.Response(404)):
        collector.fetch()
    check("Trend Micro: list ends with a 404: success", not collector.issues, issues(collector))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
