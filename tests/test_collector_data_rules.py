"""
Collector data rules (docs/collectors.md, problems 2, 4, 5, 7).

- CVSS (7): app/collectors/cvss.py picks the newest version across ALL
  score entries (v4.0 > 3.1 > 3.0 > 2.0), cve.org and NVD shapes; used by
  Ivanti, ManageEngine, QNAP, Ruckus, Trend Micro (and Citrix's cve.org)
- per-CVE severity (5): Critical / High / Medium / Low / None everywhere
  ("Important" -> High, "Moderate" -> Medium, raw words); Citrix CVEs get
  their score's band
- Ivanti / ManageEngine (2): a CVE published before the window whose CNA
  record was revised in it is collected; one revised before isn't;
  ManageEngine's Secure Gateway CVEs use the CNA's date, not CISA's edits
- Trend Micro (4): a bulletin in the window keeps every CVE it lists, also
  ones published long before: those NVD maps to it and those only its own
  page lists; its dates stay those of its recent CVEs; page down: issue
- script cve-severity (app/scripts/cve_severity_normalize.py): stored
  words normalised, Citrix's empty ones from the score, others' empty
  ones kept; dry run; no events; --undo
- saving: the first save under the new rules is NOT a visible "Updated"
  (scores / severities / CVEs changed by the rules alone); a vendor
  revision (updated date later) still is; after it, the normal rules

Fake data, temporary SQLite database, no network.

    .venv/bin/python tests/test_collector_data_rules.py
"""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]


def main() -> int:
    db_path = temp_dir("collector-rules-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    import httpx
    from sqlalchemy import select

    from app.collectors import citrix, ivanti, manageengine, qnap, ruckus, trendmicro
    from app.collectors.cvss import best_cveorg_cvss, best_nvd_cvss, normalize_severity
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent
    from app.db.session import SessionLocal, engine
    from app.models.advisory import AdvisoryRecord, CVEImpact
    from app.services.advisory_persistence import RULES_KEY, save_advisory_record

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    now = datetime.now(timezone.utc).replace(microsecond=0)

    # ------------------------------------------------------------------ CVSS
    print("CVSS: newest version across all entries")
    cna = [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
           {"cvssV4_0": {"baseScore": 6.9, "baseSeverity": "MEDIUM"}}]
    check("cve.org: v3.1 in entry 1, v4.0 in entry 2 -> v4.0", best_cveorg_cvss(cna) == (6.9, "Medium", "4.0"),
          str(best_cveorg_cvss(cna)))
    check("cve.org: v2 only, no rating -> band", best_cveorg_cvss([{"cvssV2_0": {"baseScore": 7.5}}])
          == (7.5, "High", "2.0"))
    nvd = {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}],
           "cvssMetricV31": [{"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}},
                             {"cvssData": {"baseScore": 7.0, "baseSeverity": "HIGH"}}]}
    check("NVD: v3.1 over v2, first v3.1 entry", best_nvd_cvss(nvd) == (8.1, "High", "3.1"), str(best_nvd_cvss(nvd)))
    check("NVD: v2 rating on the entry", best_nvd_cvss({"cvssMetricV2": nvd["cvssMetricV2"]}) == (5.0, "Medium", "2.0"))
    check("nothing -> None", best_cveorg_cvss([]) == (None, None, None) and best_nvd_cvss(None) == (None, None, None))

    check("Ivanti uses it", ivanti.IvantiCollector._extract_cvss({"metrics": cna}) == (6.9, "Medium"))
    me = manageengine._cna_cvss({"containers": {"cna": {"metrics": [
        {"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/X"}},
        {"cvssV4_0": {"baseScore": 6.9, "baseSeverity": "MEDIUM", "vectorString": "CVSS:4.0/Y"}}]}}})
    check("ManageEngine uses it (with that version's vector)", me == (6.9, "Medium", "CVSS:4.0/Y"), str(me))
    check("QNAP uses it", qnap._metric_cvss(cna) == 6.9)
    check("Ruckus uses it", ruckus.RuckusCollector._nvd_score({"metrics": nvd}) == (8.1, "High"))
    tm = trendmicro.TrendMicroCollector()._record_from_nvd_json(
        "CVE-2026-98000", {"published": now.isoformat(), "metrics": nvd, "descriptions": [{"lang": "en", "value": "x"}]},
        now)
    check("Trend Micro uses it", (tm.cvss, tm.severity) == (8.1, "High"), f"{tm.cvss} {tm.severity}")
    citrix._CVEORG_CVSS_CACHE.clear()

    # -------------------------------------------------------------- Severity
    print("Per-CVE severity: five words")
    for raw, cvss, expected in [("Important", None, "High"), ("Moderate", 5.0, "Medium"), ("HIGH", None, "High"),
                                ("critical", None, "Critical"), ("Informational", None, "None"),
                                ("Being Analyzed", 5.0, "Medium"), ("weird", None, None)]:
        got = CVEImpact(cve_id="CVE-2026-1", cvss=cvss, severity=raw).severity
        check(f"{raw!r} (score {cvss}) -> {expected!r}", got == expected, str(got))
    check("normalize_severity without a word uses the score", normalize_severity(None, 9.5) == "Critical")

    citrix._CVEORG_CVSS_CACHE["CVE-2026-97001"] = 9.1
    html = ("<p>Severity: High</p><table><tr><th>CVE-ID</th><th>Description</th><th>CWE</th><th>Affected Products</th>"
            "<th>CVSS</th></tr><tr><td>CVE-2026-97000</td><td>x</td><td>CWE-1</td><td>NetScaler ADC</td>"
            "<td>CVSS v4.0 Base Score: 6.9</td></tr></table><p>Also CVE-2026-97001.</p>")
    record = citrix.normalize_citrix_article("CTX999", {
        "title": "Fake bulletin CVE-2026-97000", "description": html, "articleOtherInfoVO": {},
        "firstPublishedDateVal": "11-10-2026 10:00", "publishedDateVal": "11-10-2026 10:00"})
    check("Citrix: each CVE gets its score's band; the bulletin keeps Citrix's word",
          [(d.cvss, d.severity) for d in record.cve_details] == [(6.9, "Medium"), (9.1, "Critical")]
          and record.severity == "High", str(record.cve_details))

    # ----------------------------------------------------- Ivanti revisions
    print("Ivanti: CVEs revised in the window")
    old = now - timedelta(days=400)

    def cveorg(cve_id: str, published: datetime, updated: datetime) -> dict:
        return {"cveMetadata": {"state": "PUBLISHED", "datePublished": published.isoformat()},
                "containers": {"cna": {"providerMetadata": {"dateUpdated": updated.isoformat()},
                                       "descriptions": [{"lang": "en", "value": f"Fake {cve_id}"}],
                                       "affected": [{"vendor": "Ivanti", "product": "Connect Secure"}],
                                       "metrics": [{"cvssV3_1": {"baseScore": 7.5}}]}}}

    records = {"CVE-2024-90001": cveorg("CVE-2024-90001", old, now - timedelta(hours=5)),   # revised now
               "CVE-2024-90002": cveorg("CVE-2024-90002", old, old + timedelta(days=3)),    # revised long ago
               "CVE-2026-90003": cveorg("CVE-2026-90003", now - timedelta(hours=3), now - timedelta(hours=3))}
    collector = ivanti.IvantiCollector(lookback_days=2)
    collector._discover_cve_ids = lambda page: list(records) if page == 1 else []
    collector._discover_nvd_cve_ids = lambda start, end: []
    collector._fetch_cveorg_record = lambda cve_id: collector._record_from_cveorg_json(cve_id, records[cve_id])
    got = sorted(r.advisory_id for r in collector.fetch())
    check("published long ago + revised now: collected; revised long ago: not",
          got == ["CVE-2024-90001", "CVE-2026-90003"], str(got))

    # ----------------------------------------------- ManageEngine revisions
    print("ManageEngine: CVEs revised in the window")
    item = lambda cve_id, released: {"CVE_ID": cve_id, "Fixed": released.strftime("%d-%b-%Y"), "ADVISORY": "Fake",
                                     "Product": {"display_value": "ADManager Plus"}, "Version": "8.1"}
    me_records = {"CVE-2025-91001": cveorg("CVE-2025-91001", old, now - timedelta(hours=2)),
                  "CVE-2025-91002": cveorg("CVE-2025-91002", old, old),
                  "CVE-2026-91003": cveorg("CVE-2026-91003", now - timedelta(hours=1), now - timedelta(hours=1))}
    for data in me_records.values():
        data["containers"]["cna"]["affected"] = [{"product": "ADManager Plus", "versions": []}]
    collector = manageengine.ManageEngineCollector(lookback_days=2)

    def fake_list(cutoff):
        collector._listed_items = {"CVE-2025-91001": [item("CVE-2025-91001", old)],
                                   "CVE-2025-91002": [item("CVE-2025-91002", old)]}
        return {}, set(collector._listed_items)
    collector._fetch_advisories = fake_list
    collector._discover_nvd_cve_ids = lambda start, end, modified=False: (
        ["CVE-2025-91001", "CVE-2025-91002", "CVE-2026-91003"] if modified else [])
    collector._fetch_cveorg = lambda client, cve_id: me_records[cve_id]
    collector._fetch_sgs_records = lambda client, cutoff: []
    got = {r.advisory_id: r for r in collector.fetch()}
    check("listed CVE released long ago, CNA revised now: collected (updated = the revision)",
          "CVE-2025-91001" in got and got["CVE-2025-91001"].updated_at >= now - timedelta(hours=3), str(sorted(got)))
    check("listed CVE whose NVD entry changed but the CNA didn't: not collected", "CVE-2025-91002" not in got)
    check("unlisted CVE from NVD's last-modified list: collected", "CVE-2026-91003" in got, str(sorted(got)))
    check("no issues", not collector.issues, str(collector.issues))

    # ------------------------------------------------------ Trend Micro
    print("Trend Micro: bulletins keep all their CVEs")

    def tm_record(cve_id: str, advisory_id: str, published: datetime, score: float) -> AdvisoryRecord:
        return AdvisoryRecord(vendor="Trend Micro", advisory_id=advisory_id, title=cve_id, cves=[cve_id],
                              cve_details=[CVEImpact(cve_id=cve_id, cvss=score)], cvss=score,
                              published_at=published, updated_at=published,
                              source_url="https://success.trendmicro.com/solution/KA-0099999", source_type="html",
                              collected_at=now)
    recent, long_ago = now - timedelta(days=10), now - timedelta(days=500)
    fake = {"CVE-2026-92001": tm_record("CVE-2026-92001", "KA-0099999", recent, 7.8),
            "CVE-2025-92002": tm_record("CVE-2025-92002", "KA-0099999", long_ago, 8.8),
            "CVE-2025-92003": tm_record("CVE-2025-92003", "KA-0099999", long_ago, 5.0),
            "CVE-2024-92004": tm_record("CVE-2024-92004", "KA-0088888", long_ago, 6.0),
            "CVE-2024-92005": tm_record("CVE-2024-92005", "CVE-2024-92005", long_ago, 6.0)}
    # Its page also lists CVE-2024-92004 (NVD maps it to KA-0088888) and
    # CVE-2024-92006 (not on OpenCVE's list), as KA-0022458 lists 2025 CVEs.
    fake["CVE-2024-92006"] = tm_record("CVE-2024-92006", "CVE-2024-92006", long_ago, 4.0)
    page = "<html>Fixed: CVE-2026-92001, CVE-2025-92002, cve-2025-92003, CVE-2024-92004, CVE-2024-92006</html>"
    pages: list[str] = []

    def tm_site(request):
        pages.append(str(request.url))
        return httpx.Response(200, text=page)

    collector = trendmicro.TrendMicroCollector()
    collector.retry_sleep = lambda seconds: None
    collector._discover_candidates = lambda client: [{"cve_id": c} for c in fake if c != "CVE-2024-92006"]
    collector._build_record = lambda client, candidate, collected_at: fake[candidate["cve_id"]]
    trendmicro.time.sleep = lambda s: None
    real_client = httpx.Client
    httpx.Client = lambda **kw: real_client(transport=httpx.MockTransport(tm_site), **kw)
    try:
        got = {r.advisory_id: r for r in collector.fetch()}
    finally:
        httpx.Client = real_client
    ka = got.get("KA-0099999")
    check("bulletin with one recent CVE keeps all it lists: NVD-mapped (2 published 500 days ago) + page-only",
          ka is not None and ka.cves == ["CVE-2024-92004", "CVE-2024-92006", "CVE-2025-92002", "CVE-2025-92003",
                                         "CVE-2026-92001"], str(ka and ka.cves))
    check("... one page request, the bulletin's own URL kept",
          pages == ["https://success.trendmicro.com/solution/KA-0099999"]
          and str(ka.source_url) == "https://success.trendmicro.com/solution/KA-0099999", str(pages))
    check("... its dates are its recent CVE's; its score the highest of all",
          ka is not None and ka.published_at == recent and ka.updated_at == recent and ka.cvss == 8.8)
    check("bulletin / CVE with only old CVEs: not collected", set(got) == {"KA-0099999"}, str(sorted(got)))

    collector = trendmicro.TrendMicroCollector()
    collector.retry_sleep = lambda seconds: None
    collector._discover_candidates = lambda client: [{"cve_id": "CVE-2026-92001"}, {"cve_id": "CVE-2025-92002"}]
    collector._build_record = lambda client, candidate, collected_at: fake[candidate["cve_id"]]
    httpx.Client = lambda **kw: real_client(transport=httpx.MockTransport(lambda r: httpx.Response(503)), **kw)
    try:
        got = {r.advisory_id: r for r in collector.fetch()}
    finally:
        httpx.Client = real_client
    check("bulletin page down: an issue, saved with the CVEs NVD maps to it",
          got["KA-0099999"].cves == ["CVE-2025-92002", "CVE-2026-92001"]
          and "Bulletin page not read" in " ".join(i.message for i in collector.issues), str(collector.issues))

    # ----------------------------------------------------------- Saving
    print("Saving: rule-made changes aren't a visible 'Updated'")

    def vmware(cvss: float, severity: str, updated: datetime, cves=("CVE-2026-93001",)) -> AdvisoryRecord:
        return AdvisoryRecord(vendor="VMware", advisory_id="VMSA-2026-9001", title="Fake VMSA", cves=list(cves),
                              cve_details=[CVEImpact(cve_id=c, cvss=cvss, severity=severity) for c in cves],
                              cvss=cvss, severity="High", published_at=now - timedelta(days=5), updated_at=updated,
                              source_url="https://support.broadcom.com/fake", source_type="html",
                              source_data={"x": 1}, collected_at=now)

    def save(record) -> None:
        with SessionLocal() as db:
            save_advisory_record(db, record)
            db.commit()

    def last_event():
        with SessionLocal() as db:
            event = db.scalars(select(AdvisoryEvent).order_by(AdvisoryEvent.id.desc())).first()
            return event.event_type, event.visible_change, sorted(event.changes or {})

    def as_saved_before_the_fix() -> None:
        """What production holds today: the raw word, no rules stamp."""
        with SessionLocal() as db:
            advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "VMSA-2026-9001"))
            advisory.source_data = {k: v for k, v in advisory.source_data.items() if k != RULES_KEY}
            for link in advisory.cve_links:
                link.severity = "Important"
            db.commit()

    first_updated = now - timedelta(days=5)
    save(vmware(7.5, "Important", first_updated))
    as_saved_before_the_fix()
    save(vmware(7.5, "Important", first_updated))
    check("first save under the new rules: 'Important' -> 'High' recorded, not visible",
          last_event()[:2] == ("updated", False) and "cves" in last_event()[2], str(last_event()))
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "VMSA-2026-9001"))
        check("... stored as High, stamped", [l.severity for l in advisory.cve_links] == ["High"]
              and advisory.source_data.get(RULES_KEY), str(advisory.source_data))

    save(vmware(9.1, "Critical", first_updated))
    check("next change (score, same updated date): visible as usual", last_event()[:2] == ("updated", True),
          str(last_event()))

    as_saved_before_the_fix()
    save(vmware(9.1, "Critical", first_updated + timedelta(days=2), cves=("CVE-2026-93001", "CVE-2026-93002")))
    check("first save under new rules but the vendor revised it (updated later): visible",
          last_event()[:2] == ("updated", True), str(last_event()))

    with SessionLocal() as db:
        before = db.scalar(select(AdvisoryEvent.id).order_by(AdvisoryEvent.id.desc()))
    save(vmware(9.1, "Critical", first_updated + timedelta(days=2), cves=("CVE-2026-93001", "CVE-2026-93002")))
    with SessionLocal() as db:
        after = db.scalar(select(AdvisoryEvent.id).order_by(AdvisoryEvent.id.desc()))
    check("same record again: no event", before == after)

    cisco = AdvisoryRecord(vendor="Cisco", advisory_id="cisco-sa-fake", title="Fake", cves=["CVE-2026-94001"],
                           cvss=5.0, published_at=first_updated, updated_at=first_updated,
                           source_url="https://example.com/cisco", source_type="csaf", collected_at=now)
    save(cisco)
    save(cisco.model_copy(update={"cvss": 6.0}))
    check("other vendors: unchanged rules (visible), no stamp", last_event()[:2] == ("updated", True))

    # ------------------------------------------------- one-off script
    print("Script: cve-severity (stored per-CVE severities)")
    from app.scripts.cve_severity_normalize import BEFORE_KEY, recompute

    def stored(vendor: str, advisory_id: str, cves: dict[str, float | None], raw: dict[str, str | None]) -> None:
        """An advisory as saved before the fix: raw per-CVE words."""
        record = AdvisoryRecord(vendor=vendor, advisory_id=advisory_id, title="Fake", cves=list(cves),
                                cve_details=[CVEImpact(cve_id=c, cvss=v) for c, v in cves.items()],
                                published_at=first_updated, updated_at=first_updated,
                                source_url="https://example.com/x", source_type="html", collected_at=now)
        save(record)
        with SessionLocal() as db:
            advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == advisory_id))
            for link in advisory.cve_links:
                link.severity = raw[link.cve.cve_id]
            db.commit()

    stored("VMware", "VMSA-2026-9100", {"CVE-2026-95001": 8.1, "CVE-2026-95002": 5.3},
           {"CVE-2026-95001": "Important", "CVE-2026-95002": "Moderate"})
    stored("CITRIX", "CTX-9100", {"CVE-2026-95003": 9.4, "CVE-2026-95004": None},
           {"CVE-2026-95003": None, "CVE-2026-95004": None})
    stored("Rubrik", "CVE-2026-95005", {"CVE-2026-95005": 5.0}, {"CVE-2026-95005": "MEDIUMish"})
    stored("Cisco", "cisco-sa-9100", {"CVE-2026-95006": 7.0}, {"CVE-2026-95006": None})

    def severities() -> dict:
        with SessionLocal() as db:
            return {(a.advisory_id, l.cve.cve_id): l.severity
                    for a in db.scalars(select(Advisory)) for l in a.cve_links}

    def event_count() -> int:
        with SessionLocal() as db:
            return len(db.scalars(select(AdvisoryEvent)).all())

    def dates() -> dict:
        with SessionLocal() as db:
            return {a.advisory_id: (a.updated_at, a.published_at) for a in db.scalars(select(Advisory))}

    before, events, dates_before = severities(), event_count(), dates()
    with SessionLocal() as db:
        recompute(db, dry_run=True, undo=False)
    check("dry run changes nothing", severities() == before)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)
    after = severities()
    check("Important -> High, Moderate -> Medium", after[("VMSA-2026-9100", "CVE-2026-95001")] == "High"
          and after[("VMSA-2026-9100", "CVE-2026-95002")] == "Medium", str(after))
    check("Citrix empty -> from the score (9.4 Critical); no score stays empty",
          after[("CTX-9100", "CVE-2026-95003")] == "Critical" and after[("CTX-9100", "CVE-2026-95004")] is None)
    check("unknown word -> from the score", after[("CVE-2026-95005", "CVE-2026-95005")] == "Medium")
    check("other vendors' empty ones stay empty (Cisco)", after[("cisco-sa-9100", "CVE-2026-95006")] is None)
    check("already normalised rows untouched",
          all(after[k] == v for k, v in before.items() if v in ("Critical", "High", "Medium", "Low", "None")))
    check("no events, dates unchanged", event_count() == events and dates() == dates_before)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)
    check("second run changes nothing", severities() == after)

    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=True)
    check("--undo puts the old values back, no events", severities() == before and event_count() == events,
          str(severities()))
    with SessionLocal() as db:
        left = [a.advisory_id for a in db.scalars(select(Advisory)) if BEFORE_KEY in (a.source_data or {})]
    check("... and drops the kept values", left == [], str(left))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
