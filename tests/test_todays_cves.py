"""
Today's CVEs (dashboard) and the Advisories page's "Detected today"
filter.

- "today" is the Europe/Rome calendar day (23 or 25 hours on the
  daylight-saving days); it's when our system detected a change
  (advisory_events), not the vendor's dates
- an advisory created or updated several times today appears once:
  "New" if created today, otherwise "Updated"; latest change first
- limit only shortens the list; total counts them all
- busy days are complete: more advisories than any page size
- GET /api/advisories/?detected_today=true gives exactly the same
  advisories and total, across all pages, and combines with other filters
- a saved search keeps the filter

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_todays_cves.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402

USERNAME = "Today Tester"
PASSWORD = "correct horse battery staple 42"
BUSY = 260  # more than the API's largest page (200)
# What an "updated" event holds: the fields that changed (never empty).
TITLE_CHANGE = {"title": {"old": "Old title", "new": "New title"}}


def main() -> int:
    tmp = temp_dir("today-")
    url, stop = start_postgres(tmp)
    try:
        return run(url)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str) -> int:
    os.environ["DATABASE_URL"] = url
    sys.path.insert(0, str(REPO))
    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2

    from fastapi.testclient import TestClient

    from app.db.models import (
        Advisory, AdvisoryCVE, AdvisoryEvent, AdvisoryTracking, CVE, Vendor,
    )
    from app.db.session import SessionLocal
    from app.main import app
    from app.services.advisory_events import LOCAL_TZ, local_day_bounds
    from app.services.auth import create_user

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Day bounds (Europe/Rome)")
    start, end = local_day_bounds(datetime(2026, 7, 1, 10, tzinfo=timezone.utc))
    check("summer day starts 22:00 UTC the day before",
          start == datetime(2026, 6, 30, 22, tzinfo=timezone.utc) and end - start == timedelta(hours=24))
    start, end = local_day_bounds(datetime(2026, 10, 25, 12, tzinfo=timezone.utc))
    check("25 October (clocks back) is 25 hours", end - start == timedelta(hours=25))
    start, end = local_day_bounds(datetime(2026, 3, 29, 12, tzinfo=timezone.utc))
    check("29 March (clocks forward) is 23 hours", end - start == timedelta(hours=23))
    start, end = local_day_bounds(datetime(2026, 10, 6, 22, 30, tzinfo=timezone.utc))
    check("00:30 Rome time already counts as the next day",
          start == datetime(2026, 10, 6, 22, tzinfo=timezone.utc))

    # Today's real bounds: what the API uses.
    start, end = local_day_bounds()
    second = timedelta(seconds=1)

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendor = Vendor(name="TestVendor")
        other_vendor = Vendor(name="OtherVendor")
        db.add_all([vendor, other_vendor])
        db.flush()

        def advisory(advisory_id: str, *, vendor=vendor, cvss=5.0, severity="Medium", cves=()):
            a = Advisory(
                vendor_id=vendor.id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                cvss=cvss, severity=severity, published_at=start - timedelta(days=30),
                updated_at=start - timedelta(days=30), source_url=f"https://example.com/{advisory_id}",
                source_type="html", collected_at=start,
            )
            db.add(a)
            db.flush()
            for cve_id in cves:
                cve = CVE(cve_id=cve_id)
                db.add(cve)
                db.flush()
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cve.id, cvss=cvss, severity=severity))
            return a

        def event(a, event_type: str, at: datetime):
            db.add(AdvisoryEvent(advisory_id=a.id, event_type=event_type, detected_at=at,
                                 changes=None if event_type == "created" else TITLE_CHANGE))

        ids = {}
        # New today, then updated twice more today: once, "New".
        a = advisory("NEW-1", cvss=9.8, severity="Critical", cves=("CVE-2026-1001", "CVE-2026-1002"))
        event(a, "created", start + 10 * second)
        event(a, "updated", start + 20 * second)
        event(a, "updated", start + 30 * second)
        ids["NEW-1"] = a.id
        # Created yesterday, updated twice today: once, "Updated".
        a = advisory("UPD-1")
        event(a, "created", start - timedelta(days=1))
        event(a, "updated", start + 40 * second)
        event(a, "updated", start + 50 * second)
        ids["UPD-1"] = a.id
        # Updated at the very first moment of today: counts.
        a = advisory("EDGE-START", vendor=other_vendor)
        event(a, "created", start - timedelta(days=3))
        event(a, "updated", start)
        ids["EDGE-START"] = a.id
        # Last second of yesterday / first moment of tomorrow: not today.
        a = advisory("YESTERDAY")
        event(a, "created", start - second)
        a = advisory("TOMORROW")
        event(a, "created", end)
        # Analyst CVSS override: shown instead of the collector's.
        a = advisory("OVERRIDE", cvss=4.0, severity="Medium")
        event(a, "updated", start + 60 * second)
        db.flush()
        db.add(AdvisoryTracking(advisory_id=a.id, status="NEW",
                                cvss_override=8.1, severity_override="High"))
        ids["OVERRIDE"] = a.id
        db.commit()

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    def today(**params):
        response = client.get("/api/advisory-events/today", params=params)
        response.raise_for_status()
        return response.json()

    def advisories(**params):
        response = client.get("/api/advisories/", params={"detected_today": True, "limit": 200, **params})
        response.raise_for_status()
        return response.json()

    print("Today's CVEs")
    data = today()
    by_id = {item["vendor_advisory_id"]: item for item in data["items"]}
    expected = {"NEW-1", "UPD-1", "EDGE-START", "OVERRIDE"}
    check("exactly today's advisories, each once", set(by_id) == expected and len(data["items"]) == 4,
          str(sorted(by_id)))
    check("total counts them", data["total"] == 4)
    check("New / Updated labels",
          by_id["NEW-1"]["label"] == "New" and by_id["UPD-1"]["label"] == "Updated")
    check("newest change first",
          [i["vendor_advisory_id"] for i in data["items"]] == ["OVERRIDE", "UPD-1", "NEW-1", "EDGE-START"],
          str([i["vendor_advisory_id"] for i in data["items"]]))
    check("row has vendor, title, CVEs, severity, CVSS",
          by_id["NEW-1"]["vendor"] == "TestVendor" and by_id["NEW-1"]["title"] == "Title NEW-1"
          and by_id["NEW-1"]["cves"] == ["CVE-2026-1001", "CVE-2026-1002"]
          and by_id["NEW-1"]["severity"] == "Critical" and by_id["NEW-1"]["cvss"] == 9.8)
    check("analyst override shown", by_id["OVERRIDE"]["cvss"] == 8.1 and by_id["OVERRIDE"]["severity"] == "High")
    check("row links to its detail page (database id)", by_id["UPD-1"]["advisory_id"] == ids["UPD-1"])
    limited = today(limit=3)
    check("limit=3: three rows, full total", len(limited["items"]) == 3 and limited["total"] == 4)
    check("today's date is the Rome date",
          data["day"] == datetime.now(LOCAL_TZ).date().isoformat(), data["day"])

    print("Advisories page: Detected today")
    listed = advisories()
    check("same advisories and total as the dashboard",
          {i["advisory_id"] for i in listed["items"]} == expected and listed["total"] == 4)
    check("combines with other filters (vendor)",
          {i["advisory_id"] for i in advisories(vendor="OtherVendor")["items"]} == {"EDGE-START"})
    without = client.get("/api/advisories/", params={"limit": 200}).json()
    check("without the filter: all advisories", without["total"] == 6)

    print(f"Busy day: {BUSY} more advisories updated today")
    with SessionLocal() as db:
        busy_vendor = db.query(Vendor).filter_by(name="TestVendor").one()
        for n in range(BUSY):
            a = Advisory(vendor_id=busy_vendor.id, advisory_id=f"BUSY-{n:03d}", title=f"Busy {n}",
                         cvss=None, severity=None, published_at=None, updated_at=None,
                         source_url=f"https://example.com/busy/{n}", source_type="html", collected_at=start)
            db.add(a)
            db.flush()
            db.add(AdvisoryEvent(advisory_id=a.id, event_type="updated",
                                 detected_at=start + timedelta(minutes=5, seconds=n),
                                 changes=TITLE_CHANGE))
        db.commit()
    total = 4 + BUSY
    data = today()
    check(f"Today's CVEs complete: {total}", data["total"] == total and len(data["items"]) == total,
          f"total {data['total']}, items {len(data['items'])}")
    check("dashboard request (limit 3): full count", today(limit=3)["total"] == total)
    pages, totals = [], set()
    for offset in range(0, total + 200, 200):
        page = advisories(offset=offset)
        pages.extend(i["advisory_id"] for i in page["items"])
        totals.add(page["total"])
    dashboard_ids = {i["vendor_advisory_id"] for i in data["items"]}
    check("Advisories filter: same total on every page", totals == {total}, str(totals))
    check("Advisories filter: pages give exactly the dashboard's advisories, once each",
          len(pages) == total and set(pages) == dashboard_ids)

    print("Saved search keeps the filter")
    response = client.post("/api/saved-searches/", json={
        "name": "Today", "created_by": USERNAME, "filters": {"detected_today": True}})
    saved = client.get(f"/api/saved-searches/{response.json()['id']}").json()
    check("detected_today saved and returned", saved["filters"].get("detected_today") is True)

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
