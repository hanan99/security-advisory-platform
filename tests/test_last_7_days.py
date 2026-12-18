"""
The dashboard's "Last 7 days" card and the Advisories page's "Detected in
the last 7 days" filter.

- the last 7 calendar days in Europe/Rome, today included (168 hours,
  169 / 167 across the daylight-saving changes)
- Today's CVEs' rules: by when our system detected a change; raw-data-only
  updates don't count; each advisory once, latest change first; "New" if
  created in the 7 days, else "Updated"; monitored products only with
  relevant_only
- GET /api/advisories/?detected_days=7&relevant_only=true: exactly the
  card's advisories and total, each with its detected_at
- a saved search keeps the filter

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_last_7_days.py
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

USERNAME = "Week Tester"
PASSWORD = "correct horse battery staple 42"
TITLE_CHANGE = {"title": {"old": "Old title", "new": "New title"}}
RAW_CHANGE = {"source_data": {"old": {"a": 1}, "new": {"a": 2}}}


def main() -> int:
    tmp = temp_dir("week-")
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
        Advisory, AdvisoryEvent, AdvisoryProduct, MonitoredProduct, Product, Vendor,
    )
    from app.db.session import SessionLocal
    from app.main import app
    from app.services.advisory_events import local_day_bounds, local_days_bounds
    from app.services.auth import create_user

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Bounds (Europe/Rome)")
    start, end = local_days_bounds(7, datetime(2026, 7, 8, 10, tzinfo=timezone.utc))
    check("7 summer days: 2 July 00:00 Rome to 9 July 00:00",
          start == datetime(2026, 7, 1, 22, tzinfo=timezone.utc)
          and end == datetime(2026, 7, 8, 22, tzinfo=timezone.utc))
    start, end = local_days_bounds(7, datetime(2026, 10, 27, 10, tzinfo=timezone.utc))
    check("across 25 October (clocks back): 169 hours", end - start == timedelta(hours=169))
    start, end = local_days_bounds(7, datetime(2026, 3, 31, 10, tzinfo=timezone.utc))
    check("across 29 March (clocks forward): 167 hours", end - start == timedelta(hours=167))
    check("1 day is today", local_days_bounds(1, datetime(2026, 7, 8, 10, tzinfo=timezone.utc))
          == local_day_bounds(datetime(2026, 7, 8, 10, tzinfo=timezone.utc)))

    # The real window: what the API uses.
    start, end = local_days_bounds(7)
    today_start, _ = local_day_bounds()
    second = timedelta(seconds=1)

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        watched = Product(vendor_id=vendor.id, name="Watched")
        other = Product(vendor_id=vendor.id, name="Other")
        db.add_all([watched, other])
        db.flush()
        db.add(MonitoredProduct(product_id=watched.id, enabled=True))

        def advisory(advisory_id: str, product=watched):
            a = Advisory(vendor_id=vendor.id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                         cvss=7.5, severity="High", published_at=start - timedelta(days=30),
                         updated_at=start - timedelta(days=30), source_url=f"https://example.com/{advisory_id}",
                         source_type="html", collected_at=start)
            db.add(a)
            db.flush()
            db.add(AdvisoryProduct(advisory_id=a.id, product_id=product.id, status="affected"))
            return a

        def event(a, event_type: str, at: datetime, changes=TITLE_CHANGE, visible=True):
            db.add(AdvisoryEvent(advisory_id=a.id, event_type=event_type, detected_at=at,
                                 changes=None if event_type == "created" else changes,
                                 visible_change=visible))

        ids = {}
        # A Saturday-like day 5 days ago: created, then updated twice -> once, "New".
        a = advisory("WEEKEND-NEW")
        event(a, "created", start + timedelta(days=1, hours=9))
        event(a, "updated", start + timedelta(days=1, hours=10))
        event(a, "updated", start + timedelta(days=2, hours=9))
        ids["WEEKEND-NEW"] = a.id
        # Created long ago, updated today -> "Updated", newest.
        a = advisory("UPD-TODAY")
        event(a, "created", start - timedelta(days=40))
        event(a, "updated", today_start + 5 * second)
        ids["UPD-TODAY"] = a.id
        # First moment of the window: counts.
        a = advisory("EDGE-START")
        event(a, "created", start - timedelta(days=40))
        event(a, "updated", start)
        ids["EDGE-START"] = a.id
        # Last second before the window: not in it.
        a = advisory("TOO-OLD")
        event(a, "created", start - second)
        # Only the vendor's raw data changed: not counted.
        a = advisory("RAW-ONLY")
        event(a, "created", start - timedelta(days=40))
        event(a, "updated", start + timedelta(days=3), changes=RAW_CHANGE, visible=False)
        # Not a monitored product: only without relevant_only.
        a = advisory("UNMONITORED", product=other)
        event(a, "created", start + timedelta(days=4))
        ids["UNMONITORED"] = a.id
        db.commit()

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    print("GET /api/advisory-events/recent")
    data = client.get("/api/advisory-events/recent", params={"days": 7, "relevant_only": True}).json()
    got = [item["vendor_advisory_id"] for item in data["items"]]
    check("monitored, in the window, each once, latest first",
          got == ["UPD-TODAY", "WEEKEND-NEW", "EDGE-START"], repr(got))
    labels = {item["vendor_advisory_id"]: item["label"] for item in data["items"]}
    check("New if created in the window, else Updated",
          labels == {"UPD-TODAY": "Updated", "WEEKEND-NEW": "New", "EDGE-START": "Updated"}, repr(labels))
    check("total", data["total"] == 3, repr(data["total"]))
    detected = {item["vendor_advisory_id"]: item["detected_at"] for item in data["items"]}
    check("detected_at: the latest change",
          datetime.fromisoformat(detected["WEEKEND-NEW"]) == start + timedelta(days=2, hours=9),
          detected["WEEKEND-NEW"])
    short = client.get("/api/advisory-events/recent", params={"days": 7, "relevant_only": True, "limit": 2}).json()
    check("limit shortens the list, total counts all", len(short["items"]) == 2 and short["total"] == 3)
    everything = client.get("/api/advisory-events/recent", params={"days": 7}).json()
    check("without relevant_only: unmonitored too", everything["total"] == 4, repr(everything["total"]))
    check("days limited to 1..31",
          client.get("/api/advisory-events/recent", params={"days": 0}).status_code == 422
          and client.get("/api/advisory-events/recent", params={"days": 32}).status_code == 422)

    print("GET /api/advisories/?detected_days=7 (the card's Show all)")
    listing = client.get("/api/advisories/", params={"detected_days": 7, "relevant_only": True}).json()
    check("same total as the card", listing["total"] == data["total"], repr(listing["total"]))
    check("same advisories", sorted(item["id"] for item in listing["items"])
          == sorted(item["advisory_id"] for item in data["items"]))
    check("each with its detected_at", all(
        item["detected_at"] and datetime.fromisoformat(item["detected_at"])
        == datetime.fromisoformat(detected[item["advisory_id"]]) for item in listing["items"]))
    paged = client.get("/api/advisories/", params={"detected_days": 7, "relevant_only": True, "limit": 1, "offset": 2}).json()
    check("paged: same total", paged["total"] == 3 and len(paged["items"]) == 1)

    print("Saved search")
    response = client.post("/api/saved-searches/", json={
        "name": "Week", "filters": {"detected_days": 7, "relevant_only": True}})
    saved = response.json() if response.status_code in (200, 201) else {}
    check("keeps detected_days", (saved.get("filters") or {}).get("detected_days") == 7, response.text[:200])

    print()
    print("All checks passed." if not failures else f"{len(failures)} check(s) failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
