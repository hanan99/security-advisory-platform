"""
Vendor dates are stored as UTC-aware timestamps.

- each collector turns a sample date, in the format its vendor really
  sends, into the right UTC instant (time zones checked in October 2026,
  see alembic/versions/a4d9e2c7b1f3_event_dates_utc.py)
- Citrix: its "MM-DD-YYYY HH:MM" times are UTC; only updateddatetime is
  7 hours behind (UTC-07:00, no daylight saving)
- AdvisoryRecord refuses a date without a zone and keeps others as UTC
- an "updated" event keeps the dates with their zone ("+00:00"); saving
  the same advisory again, even with the same instant in another zone,
  writes no event

No network; the persistence part uses a throwaway SQLite database.

    .venv/bin/python tests/test_collector_timestamps.py
"""

import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]


def utc(*args) -> datetime:
    return datetime(*args, tzinfo=timezone.utc)


def main() -> int:
    db_path = temp_dir("timestamps-") / "test.db"
    # Must be set before the app (and its engine) is imported.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from app.collectors import (
        cisco, citrix, commvault, hpe, manageengine, microsoft, paloalto,
        qnap, ruckus, trendmicro, ubuntu, veeam, vmware,
    )
    from app.collectors.fortinet import FortinetCollector
    from app.collectors.ivanti import IvantiCollector
    from app.collectors.nutanix import NutanixCollector
    from app.collectors.rubrik import RubrikCollector

    failures: list[str] = []

    def check(label: str, got, expected) -> None:
        ok = (
            got == expected
            and (got is None or got.utcoffset() is not None and got.utcoffset().total_seconds() == 0)
        )
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + ("" if ok else f"  (got {got!r}, expected {expected!r})"))
        if not ok:
            failures.append(label)

    print("Collectors: a sample date each, as UTC")
    # Cisco: the listing API sends an explicit +0000 (CSAF agrees).
    check("Cisco firstPublished", cisco._parse_cisco_datetime("2026-10-07T16:00:00.000+0000"), utc(2026, 10, 7, 16))
    # Citrix: CTX697096, edited 12.10.2026 13:26 UTC (15:26 in Italy).
    check("Citrix updatedTime (UTC)", citrix._parse_citrix_datetime("10-12-2026 13:26"), utc(2026, 10, 12, 13, 26))
    check("Citrix firstPublishedDateVal (UTC)", citrix._parse_citrix_datetime("09-27-2026 15:22"), utc(2026, 9, 27, 15, 22))
    check("Citrix updateddatetime (UTC-07:00)",
          citrix._parse_citrix_datetime("10-12-2026 06:26", citrix.CITRIX_UPDATEDDATETIME_TZ), utc(2026, 10, 12, 13, 26))
    check("Citrix updateddatetime in winter, also UTC-07:00",
          citrix._parse_citrix_datetime("01-27-2026 05:00", citrix.CITRIX_UPDATEDDATETIME_TZ), utc(2026, 1, 27, 12))
    check("Citrix activity: updateddatetime only",
          citrix._citrix_article_activity_at({"updateddatetime": "10-12-2026 06:26"}), utc(2026, 10, 12, 13, 26))
    check("Commvault date (date only)", commvault._parse_date("2026-09-08"), utc(2026, 9, 8))
    check("Fortinet CSAF with offset", FortinetCollector._parse_csaf_datetime("2026-08-12T09:00:00+02:00"), utc(2026, 8, 12, 7))
    check("Fortinet RSS (feedparser's UTC struct_time)",
          FortinetCollector._parse_date(time.strptime("2026-08-12 09:00:00", "%Y-%m-%d %H:%M:%S")), utc(2026, 8, 12, 9))
    check("HPE date (date only)", hpe._parse_hpe_date("2026-10-05"), utc(2026, 10, 5))
    check("HPE epoch ms", hpe._from_epoch_ms(1791158400000), utc(2026, 10, 5))
    check("Ivanti cve.org (no zone = UTC by the CVE schema)",
          IvantiCollector._parse_cveorg_datetime("2026-09-08T14:43:54.531"), utc(2026, 9, 8, 14, 43, 54, 531000))
    check("ManageEngine cve.org Z", manageengine._parse_iso("2026-09-28T12:22:02.936Z"), utc(2026, 9, 28, 12, 22, 2, 936000))
    check("Microsoft revision date -07:00", microsoft._parse_iso_datetime("2026-10-05T07:00:00-07:00"), utc(2026, 10, 5, 14))
    check("Nutanix date (date only)", NutanixCollector._parse_date("Aug 28, 2026"), utc(2026, 8, 28))
    check("Palo Alto date (date only)", paloalto._parse_table_date("2026-10-02"), utc(2026, 10, 2))
    check("QNAP date (date only)", qnap._parse_date("2026-10-08"), utc(2026, 10, 8))
    check("Rubrik NVD (UTC, no zone)", RubrikCollector._parse_nvd_datetime("2024-01-15T10:15:00.000"), utc(2024, 1, 15, 10, 15))
    check("Ruckus NVD lastModified", ruckus._parse_iso_datetime("2026-06-17T06:52:33.497"), utc(2026, 6, 17, 6, 52, 33, 497000))
    check("Ruckus bulletin date (date only)", ruckus._parse_list_date("March 13, 2026"), utc(2026, 3, 13))
    check("Trend Micro NVD published", trendmicro._parse_iso_datetime("2026-05-21T14:16:45.213"), utc(2026, 5, 21, 14, 16, 45, 213000))
    # Ubuntu: notices API "published" = RSS pubDate (+0000) to the second.
    check("Ubuntu notice published (UTC, no zone)",
          ubuntu._parse_datetime("2026-10-12T23:14:33.720827"), utc(2026, 10, 12, 23, 14, 33, 720827))
    check("Ubuntu CVE updated_at +00:00",
          ubuntu._parse_ubuntu_api_datetime("2026-10-13T04:16:21.157061+00:00"), utc(2026, 10, 13, 4, 16, 21, 157061))
    check("Ubuntu page date (date only)", ubuntu._parse_ubuntu_page_date("6 October 2026"), utc(2026, 10, 6))
    veeam_html = ('<script type="application/ld+json">{"@type": "Article", '
                  '"datePublished": "2026-06-09T00:00:00Z", "dateModified": "2026-10-05T17:42:43Z"}</script>')
    check("Veeam JSON-LD dateModified Z", veeam._parse_json_ld_dates(veeam_html)[1], utc(2026, 10, 5, 17, 42, 43))
    check("VMware issue date (date only)", vmware._parse_iso_date("2026-09-03"), utc(2026, 9, 3))

    print("AdvisoryRecord")
    from pydantic import ValidationError

    from app.models.advisory import AdvisoryRecord

    base = dict(vendor="CITRIX", advisory_id="CTX-TZ-1", title="Sample", source_url="https://example.com/a",
                source_type="api", collected_at=utc(2026, 10, 13, 7, 32))
    try:
        AdvisoryRecord(**base, updated_at=datetime(2026, 10, 12, 13, 26))
        refused = False
    except ValidationError:
        refused = True
    print(f"  {'PASS' if refused else 'FAIL'}  a date without a zone is refused")
    if not refused:
        failures.append("naive refused")
    record = AdvisoryRecord(**base, updated_at=datetime.fromisoformat("2026-10-12T15:26:00+02:00"))
    check("an offset is kept as UTC", record.updated_at, utc(2026, 10, 12, 13, 26))

    print("Persistence: events keep the zone, no event for the same instant")
    from sqlalchemy import func, select

    from app.db.base import Base
    from app.db.models import AdvisoryEvent
    from app.db.session import SessionLocal, engine
    from app.services.advisory_persistence import save_advisory_records

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    def save(updated_at: datetime) -> int:
        with SessionLocal() as db:
            save_advisory_records(db, [AdvisoryRecord(**base, published_at=utc(2026, 9, 27, 15, 22), updated_at=updated_at)])
            return db.scalar(select(func.count()).select_from(AdvisoryEvent))

    def expect(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + ("" if ok else f"  ({detail})"))
        if not ok:
            failures.append(label)

    expect("first save: created", save(utc(2026, 10, 12, 6, 10)) == 1)
    expect("same again: no event", save(utc(2026, 10, 12, 6, 10)) == 1)
    expect("same instant in +02:00: no event",
           save(datetime.fromisoformat("2026-10-12T08:10:00+02:00")) == 1)
    expect("vendor edit: updated", save(utc(2026, 10, 12, 13, 26)) == 2)
    with SessionLocal() as db:
        event = db.scalars(select(AdvisoryEvent).order_by(AdvisoryEvent.id.desc())).first()
        change = (event.changes or {}).get("updated_at")
    expect("the change is UTC with its zone", change == {"old": "2026-10-12T06:10:00+00:00", "new": "2026-10-12T13:26:00+00:00"},
           repr(change))

    print()
    print("All checks passed." if not failures else f"{len(failures)} check(s) failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
