"""
Microsoft severity follows the CVSS base score, not MSRC's rating.

CVE-2026-32181 (DoS, CVSS 5.5) showed "High" because MSRC rates it
"Important". Now:
- 5.5 -> Medium, 7.8 -> High, 9.8 -> Critical, whatever MSRC says
- no CVSS (or 0.0, below the Low band): MSRC's rating (Critical/Important/Moderate/Low ->
  Critical/High/Medium/Low)
- MSRC's rating is kept (source_data) and shown: "Microsoft: Important"
- an analyst's CVSS override still wins
- the one-time recompute script (--dry-run changes nothing; real run
  fixes advisory + CVE link) writes no advisory events and keeps dates,
  and --undo puts the old values back

Fake data in a temporary SQLite database.

    .venv/bin/python tests/test_microsoft_severity.py
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]


def main() -> int:
    db_path = temp_dir("microsoft-severity-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from sqlalchemy import func, select

    from app.api.advisories import _effective_severity, _vendor_severity
    from app.collectors.microsoft import MicrosoftCollector, microsoft_severity
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent
    from app.db.session import SessionLocal, engine
    from app.scripts.microsoft_severity_recompute import recompute
    from app.services.advisory_persistence import save_advisory_record
    from app.services.advisory_tracking import set_cvss_override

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
    for cvss, msrc, expected in [
        (5.5, "Important", "Medium"), (7.8, "Important", "High"), (9.8, "Important", "Critical"),
        (7.5, "Critical", "High"), (None, "Critical", "Critical"), (None, "Important", "High"),
        (None, "Moderate", "Medium"), (None, "Low", "Low"), (None, None, None),
        (0.0, "Low", "Low"), (0.1, "Important", "Low"),
    ]:
        got = microsoft_severity(cvss, msrc)
        check(f"{cvss} / {msrc} -> {expected}", got == expected, str(got))

    print("Collector record")
    now = datetime(2026, 10, 14, 17, 0, tzinfo=timezone.utc)

    def entry(cve_id: str, score: str | None, msrc: str) -> dict:
        return {"cveNumber": cve_id, "cveTitle": f"Fake {cve_id}", "severity": msrc, "impact": "Denial of Service",
                "baseScore": score, "releaseDate": "2026-10-14T07:00:00Z", "tag": "Microsoft Windows"}

    collector = MicrosoftCollector()
    record = collector._build_record("CVE-2026-99201", entry("CVE-2026-99201", "5.5", "Important"), [], now)
    check("5.5 Important -> Medium (advisory and CVE)",
          record.severity == "Medium" and record.cve_details[0].severity == "Medium",
          f"{record.severity} {record.cve_details[0].severity}")
    check("MSRC rating kept in source_data", record.source_data["msrc_severity"] == "Important")

    with SessionLocal() as db:
        save_advisory_record(db, record)
        db.commit()
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "CVE-2026-99201"))
        check("shown as 'Microsoft: Important'", _vendor_severity(advisory) == "Microsoft: Important",
              str(_vendor_severity(advisory)))
        set_cvss_override(db, advisory_id=advisory.id, cvss=9.1, set_by="Fake Analyst")
        db.commit()
        check("CVSS override wins (Critical)", _effective_severity(advisory) == "Critical",
              str(_effective_severity(advisory)))

    print("Recompute script")
    # Two advisories saved as the old rule had them: severity from MSRC.
    for cve_id, score, msrc, old in [("CVE-2026-99202", "5.5", "Important", "High"),
                                     ("CVE-2026-99203", "7.5", "Critical", "Critical")]:
        old_record = collector._build_record(cve_id, entry(cve_id, score, msrc), [], now)
        old_record.severity = old
        old_record.cve_details[0].severity = old
        with SessionLocal() as db:
            save_advisory_record(db, old_record)
            db.commit()
    # The overridden one: also stored with the old severity.
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "CVE-2026-99201"))
        advisory.severity = "High"
        db.commit()

    def state() -> tuple[dict, int, dict]:
        with SessionLocal() as db:
            rows = db.scalars(select(Advisory)).all()
            severities = {a.advisory_id: (a.severity, a.cve_links[0].severity) for a in rows}
            dates = {a.advisory_id: (a.updated_at, a.published_at) for a in rows}
            events = db.scalar(select(func.count()).select_from(AdvisoryEvent))
            return severities, events, dates

    before, events_before, dates_before = state()
    with SessionLocal() as db:
        recompute(db, dry_run=True, undo=False)
    check("dry run changes nothing", state()[0] == before, str(state()[0]))

    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)
    after, events_after, dates_after = state()
    check("real run: 5.5 -> Medium, 7.5 -> High (advisory and CVE link)",
          after["CVE-2026-99202"] == ("Medium", "Medium") and after["CVE-2026-99203"] == ("High", "High"),
          str(after))
    check("no advisory events written", events_after == events_before, f"{events_before} -> {events_after}")
    check("dates unchanged", dates_after == dates_before)
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "CVE-2026-99201"))
        check("override untouched, still wins",
              advisory.tracking.cvss_override == 9.1 and _effective_severity(advisory) == "Critical",
              f"{advisory.tracking.cvss_override} {_effective_severity(advisory)}")

    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=True)
    undone = state()[0]
    check("--undo puts the old values back",
          undone["CVE-2026-99202"] == ("High", "High") and undone["CVE-2026-99203"] == ("Critical", "Critical"),
          str(undone))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
