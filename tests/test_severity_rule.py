"""
One severity rule for every vendor (docs/collectors.md, problem 6) and the
rolling 365-day default window (problem 12).

- rule: band of the stored score (0.1-3.9 Low, 4.0-6.9 Medium, 7.0-8.9
  High, 9.0-10 Critical); no score / 0.0 -> the vendor's word, else empty
- save: Cisco's SIR "Critical" with CVSS 8.1 -> High, per CVE the band;
  the vendor's word kept and shown ("Cisco: Critical", "Citrix: High");
  no score -> the vendor's word; Palo Alto (score = its page) and
  Microsoft unchanged
- manual severity still wins; CVSS N/A -> the vendor's word
- recompute script: --dry-run changes nothing; real run: no events, dates
  kept; second run nothing; next collection: nothing shown as Updated;
  --undo puts the old values back
- an advisory stored under the old rules, collected again: new severity,
  not shown as Updated
- default windows: 365 days back, no "1 January" left

Fake data in a temporary SQLite database, no network.

    .venv/bin/python tests/test_severity_rule.py
"""

import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def main() -> int:
    db_path = temp_dir("severity-rule-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from sqlalchemy import func, select

    from app.api.advisories import _effective_severity, _vendor_severity
    from app.collectors.base import default_window_start
    from app.collectors.cvss import severity_rule
    from app.collectors.microsoft import MicrosoftCollector
    from app.collectors.ruckus import RuckusCollector
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent
    from app.db.session import SessionLocal, engine
    from app.models.advisory import AdvisoryRecord, CVEImpact
    from app.scripts.severity_rule_recompute import recompute
    from app.services.advisory_persistence import RULES_KEY, save_advisory_record
    from app.services.advisory_tracking import set_manual_severity, vendor_rating
    from app.services.scheduled_collection import catch_up_default_start

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Rule")
    for score, word, expected in [
        (0.1, None, "Low"), (3.9, "Critical", "Low"), (4.0, None, "Medium"), (6.9, None, "Medium"),
        (7.0, "Low", "High"), (8.9, None, "High"), (9.0, None, "Critical"), (10.0, None, "Critical"),
        (0.0, "High", "High"), (0.0, None, None), (None, "Important", "High"), (None, None, None),
        (None, "Being Analyzed", None),
    ]:
        check(f"{score} / {word!r} -> {expected}", severity_rule(score, word) == expected,
              str(severity_rule(score, word)))

    def rec(vendor, advisory_id, cvss, severity, cves, data=None, updated=NOW - timedelta(days=1)):
        return AdvisoryRecord(
            vendor=vendor, advisory_id=advisory_id, title=f"Fake {advisory_id}",
            cves=[c for c, _, _ in cves],
            cve_details=[CVEImpact(cve_id=c, cvss=s, severity=w) for c, s, w in cves],
            cvss=cvss, severity=severity, published_at=NOW - timedelta(days=2), updated_at=updated,
            source_url=f"https://example.invalid/{advisory_id}", source_type="api",
            source_data=data or {}, collected_at=NOW)

    def save(*records) -> None:
        with SessionLocal() as db:
            for record in records:
                save_advisory_record(db, record)
            db.commit()

    def stored(advisory_id):
        db = SessionLocal()
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == advisory_id))
        return db, advisory

    def links(advisory):
        return sorted((l.cve.cve_id, l.cvss, l.severity) for l in advisory.cve_links)

    def visible_updates() -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(AdvisoryEvent).where(
                AdvisoryEvent.visible_change.is_(True), AdvisoryEvent.event_type == "updated"))

    print("Save")
    cisco = rec("Cisco", "cisco-sa-fake-1", 8.1, "Critical",
                [("CVE-2026-91001", 8.1, "Critical"), ("CVE-2026-91002", 5.3, "Critical")],
                {"vendor_severity": "Critical"})
    citrix = rec("CITRIX", "CTX900001", None, "High", [("CVE-2026-91003", None, None)],
                 {"vendor_severity": "High"})
    paloalto = rec("Palo Alto Networks", "CVE-2026-91004", 4.6, "Medium",
                   [("CVE-2026-91004", 4.6, "Medium")], {"cvss_base": 8.2, "severity_base": "High"})
    pa_info = rec("Palo Alto Networks", "CVE-2026-91005", 0.0, "None", [("CVE-2026-91005", 0.0, "None")])
    microsoft = rec("Microsoft", "CVE-2026-91006", 7.8, "High", [("CVE-2026-91006", 7.8, "High")],
                    {"msrc_severity": "Important"})
    rubrik = rec("Rubrik", "CVE-2026-91007", None, "Medium", [("CVE-2026-91007", None, "Medium")])
    save(cisco, citrix, paloalto, pa_info, microsoft, rubrik)

    db, a = stored("cisco-sa-fake-1")
    check("Cisco SIR Critical, CVSS 8.1 -> High", a.severity == "High", a.severity)
    check("per CVE: the band of its own score", links(a) == [("CVE-2026-91001", 8.1, "High"),
                                                           ("CVE-2026-91002", 5.3, "Medium")], str(links(a)))
    check("advisory page: 'Cisco: Critical'", _vendor_severity(a) == "Cisco: Critical", str(_vendor_severity(a)))
    set_manual_severity(db, advisory_id=a.id, severity="Low", set_by="Fake Analyst")
    db.commit()
    check("manual severity still wins", _effective_severity(a) == "Low", str(_effective_severity(a)))
    db.close()

    db, a = stored("CTX900001")
    check("Citrix without a score: its word (High), shown 'Citrix: High'",
          a.severity == "High" and _vendor_severity(a) == "Citrix: High", f"{a.severity} {_vendor_severity(a)}")
    db.close()
    for advisory_id, expected in [("CVE-2026-91004", ("Medium", 4.6)), ("CVE-2026-91005", ("None", 0.0))]:
        db, a = stored(advisory_id)
        check(f"Palo Alto {advisory_id}: unchanged {expected}", (a.severity, a.cvss) == expected,
              f"{a.severity} {a.cvss}")
        db.close()
    db, a = stored("CVE-2026-91006")
    check("Microsoft: High, 'Microsoft: Important'",
          a.severity == "High" and _vendor_severity(a) == "Microsoft: Important", str(_vendor_severity(a)))
    db.close()
    db, a = stored("CVE-2026-91007")
    check("Rubrik without a score: the collector's word, no vendor label",
          a.severity == "Medium" and _vendor_severity(a) is None, f"{a.severity} {_vendor_severity(a)}")
    db.close()

    print("CVSS N/A")
    db, a = stored("cisco-sa-fake-1")
    check("vendor_rating = the vendor's word (Critical), not ours (High)", vendor_rating(a) == "Critical",
          str(vendor_rating(a)))
    db.close()

    print("Recompute script")
    old_cisco = rec("Cisco", "cisco-sa-fake-2", 6.5, "High", [("CVE-2026-91008", 6.5, "High")])
    old_qnap = rec("QNAP", "QNAP-SA-26-99", 9.8, "High", [("CVE-2026-91009", 9.8, "Critical")])
    save(old_cisco, old_qnap)
    with SessionLocal() as db:  # as the old collectors stored them
        for advisory_id, severity in (("cisco-sa-fake-2", "High"), ("QNAP-SA-26-99", "High")):
            a = db.scalar(select(Advisory).where(Advisory.advisory_id == advisory_id))
            a.severity = severity
            a.source_data = {k: v for k, v in a.source_data.items() if k not in (RULES_KEY, "vendor_severity")}
            for link in a.cve_links:
                link.severity = "High"
        db.commit()

    def state():
        with SessionLocal() as db:
            rows = db.scalars(select(Advisory).order_by(Advisory.advisory_id)).all()
            return ({a.advisory_id: (a.severity, tuple(links(a)), (a.source_data or {}).get("vendor_severity"))
                     for a in rows},
                    db.scalar(select(func.count()).select_from(AdvisoryEvent)),
                    {a.advisory_id: (a.updated_at, a.published_at) for a in rows})

    before, events_before, dates_before = state()
    with SessionLocal() as db:
        recompute(db, dry_run=True, undo=False)
    check("dry run changes nothing", state()[0] == before)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)
    after, events_after, dates_after = state()
    check("Cisco 6.5 'High' -> Medium, word High kept",
          after["cisco-sa-fake-2"] == ("Medium", (("CVE-2026-91008", 6.5, "Medium"),), "High"),
          str(after["cisco-sa-fake-2"]))
    check("QNAP 9.8 'High' -> Critical, CVE link -> Critical",
          after["QNAP-SA-26-99"] == ("Critical", (("CVE-2026-91009", 9.8, "Critical"),), "High"),
          str(after["QNAP-SA-26-99"]))
    check("already under the new rules: untouched",
          all(after[k] == before[k] for k in before if k not in ("cisco-sa-fake-2", "QNAP-SA-26-99")))
    check("no advisory events", events_after == events_before, f"{events_before} -> {events_after}")
    check("dates unchanged", dates_after == dates_before)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)
    check("second run changes nothing", state()[0] == after)

    with SessionLocal() as db:
        recompute(db, dry_run=True, undo=True)
    check("--undo --dry-run changes nothing", state()[0] == after)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=True)
    undone, events_undo, _ = state()
    check("--undo puts the old values back", undone == before, str(undone))
    check("--undo writes no events", events_undo == events_before)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)

    fresh = rec("Cisco", "cisco-sa-fake-2", 6.5, "High", [("CVE-2026-91008", 6.5, "High")],
                {"vendor_severity": "High"})
    save(fresh)
    check("next collection: same values, nothing shown as Updated",
          state()[0]["cisco-sa-fake-2"] == after["cisco-sa-fake-2"] and visible_updates() == 0,
          f"{state()[0]['cisco-sa-fake-2']} {visible_updates()}")

    print("Old rules -> new rules on collection")
    save(rec("Nutanix", "NXSA-FAKE-1", 5.0, "Critical", [("CVE-2026-91010", 5.0, "Critical")]))
    with SessionLocal() as db:
        a = db.scalar(select(Advisory).where(Advisory.advisory_id == "NXSA-FAKE-1"))
        a.severity = "Critical"
        a.source_data = {}
        db.commit()
    save(rec("Nutanix", "NXSA-FAKE-1", 5.0, "Critical", [("CVE-2026-91010", 5.0, "Critical")],
             {"vendor_severity": "Critical"}))
    db, a = stored("NXSA-FAKE-1")
    check("Critical -> Medium, not shown as Updated", a.severity == "Medium" and visible_updates() == 0,
          f"{a.severity} {visible_updates()}")
    db.close()
    save(rec("Nutanix", "NXSA-FAKE-1", 9.1, "Critical", [("CVE-2026-91010", 9.1, "Critical")],
             {"vendor_severity": "Critical"}, updated=NOW))
    check("a real revision later: shown as Updated", visible_updates() == 1, str(visible_updates()))

    print("Default window: 365 days, rolling")
    year_ago = NOW - timedelta(days=365)
    close = lambda value: abs(value - year_ago) < timedelta(minutes=5)
    check("default_window_start = 365 days back", close(default_window_start()))
    check("catch-up default = 365 days back", close(catch_up_default_start()))
    check("Ruckus / Microsoft default since = 365 days back",
          close(RuckusCollector().since) and close(MicrosoftCollector().since))
    jan1 = re.compile(r"now\.year,\s*1,\s*1|datetime\(20\d\d,\s*1,\s*1")
    left = [p.name for p in (REPO / "app/collectors").glob("*.py") if jan1.search(p.read_text())]
    left += ["scheduled_collection.py"] if jan1.search((REPO / "app/services/scheduled_collection.py").read_text()) else []
    check("no '1 January' window left in the collectors / catch-up", not left, str(left))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
