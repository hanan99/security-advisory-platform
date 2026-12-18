"""
The dashboard's Today's CVEs and Priority Queue cards, and the Advisories
page filters their "Show all" links open.

- Today's CVEs counts only advisories for monitored products (enabled,
  not marked not_affected); GET /api/advisories/?detected_today=true&
  relevant_only=true gives exactly the same advisories and total
- Priority Queue = monitored products with an effective CVSS >= 7.0
  (analyst overrides count, both ways); GET /api/advisories/?priority=true
  gives the 3 dashboard rows first and the same total, and the same set as
  relevant_only + min_cvss=7
- "Monitoring products" (relevant_only) still matches the same advisories
  after moving to the shared definition, each once
- today's rows carry the review status
- a saved search keeps the priority filter
- only real changes count as "updated today": an update of source_data
  alone doesn't; changes of affected / not-affected versions, remediation,
  product status, dates or CVSS do. The collector save path stores that on
  each event (visible_change), and the migration sets it for old events

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_dashboard_cards.py
"""

import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402

USERNAME = "Cards Tester"
PASSWORD = "correct horse battery staple 42"
# What an "updated" event holds: the fields that changed (never empty).
TITLE_CHANGE = {"title": {"old": "Old title", "new": "New title"}}


def main() -> int:
    tmp = temp_dir("cards-")
    url, stop = start_postgres(tmp)
    try:
        return run(url)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str) -> int:
    os.environ["DATABASE_URL"] = url
    sys.path.insert(0, str(REPO))
    def alembic(*args: str) -> bool:
        result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                                cwd=REPO, env=os.environ, capture_output=True, text=True)
        if result.returncode != 0:
            print(result.stderr[-2000:])
        return result.returncode == 0

    # Up to the revision before visible_change, with old-style events, so
    # the migration's backfill is checked too.
    if not alembic("upgrade", "c5d8e2f1a9b4"):
        return 2
    from sqlalchemy import create_engine, text
    engine = create_engine(url)
    old_events = {
        "created": ("created", None),
        "source_data only": ("updated", '{"source_data": {"old": 1, "new": 2}}'),
        "products": ("updated", '{"products": {"old": {}, "new": {"p": {}}}, "source_data": {"old": 1, "new": 2}}'),
        "updated_at": ("updated", '{"updated_at": {"old": "a", "new": "b"}}'),
    }
    with engine.begin() as connection:
        vendor_id = connection.execute(text(
            "INSERT INTO vendors (name) VALUES ('MigrationVendor') RETURNING id")).scalar()
        advisory_id = connection.execute(text(
            "INSERT INTO advisories (vendor_id, advisory_id, title, source_url, source_type,"
            " collected_at, created_at)"
            " VALUES (:v, 'MIG-1', 'Migration', 'https://example.com/m', 'html', now(), now())"
            " RETURNING id"),
            {"v": vendor_id}).scalar()
        old_ids = {
            name: connection.execute(text(
                "INSERT INTO advisory_events (advisory_id, event_type, detected_at, changes)"
                " VALUES (:a, :t, now() - interval '30 days', CAST(:c AS json)) RETURNING id"),
                {"a": advisory_id, "t": event_type, "c": changes}).scalar()
            for name, (event_type, changes) in old_events.items()
        }
    if not alembic("upgrade", "head"):
        return 2
    with engine.connect() as connection:
        flags = {name: connection.execute(text(
            "SELECT visible_change FROM advisory_events WHERE id = :i"), {"i": i}).scalar()
            for name, i in old_ids.items()}
    engine.dispose()

    from fastapi.testclient import TestClient

    from app.db.models import (
        Advisory, AdvisoryEvent, AdvisoryProduct, AdvisoryTracking, MonitoredProduct,
        Product, Vendor,
    )
    from app.db.session import SessionLocal
    from app.main import app
    from app.models.advisory import AdvisoryRecord, ProductImpact
    from app.services.advisory_events import local_day_bounds
    from app.services.advisory_persistence import is_visible_change, save_advisory_record
    from app.services.auth import create_user

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Migration: visible_change for existing events")
    check("created and real updates stay visible; source_data-only ones don't",
          flags == {"created": True, "source_data only": False, "products": True, "updated_at": True},
          str(flags))

    start, _ = local_day_bounds()
    second = timedelta(seconds=1)

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()

        def product(name: str, monitored: bool | None):
            p = Product(vendor_id=vendor.id, name=name)
            db.add(p)
            db.flush()
            if monitored is not None:
                db.add(MonitoredProduct(product_id=p.id, enabled=monitored))
            return p

        watched = product("Watched", monitored=True)
        second_watched = product("Also watched", monitored=True)
        paused = product("Paused", monitored=False)
        unwatched = product("Unwatched", monitored=None)

        moment = [0]

        def advisory(advisory_id: str, *, cvss, products=(), today=None, status=None,
                     cvss_override=None):
            a = Advisory(
                vendor_id=vendor.id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                cvss=cvss, severity="High" if cvss and cvss >= 7 else "Medium",
                published_at=start - timedelta(days=30), updated_at=start - timedelta(days=30),
                source_url=f"https://example.com/{advisory_id}", source_type="html",
                collected_at=start,
            )
            db.add(a)
            db.flush()
            for p, link_status in products:
                db.add(AdvisoryProduct(advisory_id=a.id, product_id=p.id, status=link_status))
            if today is not None:
                moment[0] += 1
                db.add(AdvisoryEvent(advisory_id=a.id, event_type=today,
                                     detected_at=start + moment[0] * second,
                                     changes=None if today == "created" else TITLE_CHANGE))
            if status is not None or cvss_override is not None:
                db.add(AdvisoryTracking(advisory_id=a.id, status=status or "NEW",
                                        cvss_override=cvss_override))
            return a

        affected = "affected"
        # Monitored (counted in Today's CVEs if detected today)
        advisory("T-WATCHED", cvss=5.0, products=[(watched, affected)], today="created")
        # Two monitored products: still once
        advisory("T-TWO", cvss=9.1, products=[(watched, affected), (second_watched, affected)],
                 today="updated", status="REVIEWING")
        advisory("T-MIXED", cvss=7.5, products=[(watched, affected), (unwatched, affected)],
                 today="updated")
        # Not monitored: no product, unmonitored, paused, or marked not_affected
        advisory("T-NOPRODUCT", cvss=9.8, today="created")
        advisory("T-UNWATCHED", cvss=9.8, products=[(unwatched, affected)], today="created")
        advisory("T-PAUSED", cvss=9.8, products=[(paused, affected)], today="created")
        advisory("T-NOTAFFECTED", cvss=9.8, products=[(watched, "not_affected")], today="created")
        # Monitored but not detected today
        advisory("OLD-HIGH", cvss=8.0, products=[(watched, affected)])
        advisory("OLD-EDGE", cvss=7.0, products=[(second_watched, affected)])
        advisory("OLD-LOW", cvss=6.9, products=[(watched, affected)])
        advisory("OLD-NOCVSS", cvss=None, products=[(watched, affected)])
        # Analyst override wins, both ways
        advisory("OLD-RAISED", cvss=5.0, products=[(watched, affected)], cvss_override=8.2)
        advisory("OLD-LOWERED", cvss=9.0, products=[(watched, affected)], cvss_override=4.0)
        db.commit()

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    def get(path: str, **params):
        response = client.get(path, params=params)
        response.raise_for_status()
        return response.json()

    def advisory_ids(**params) -> tuple[set[str], int, int]:
        data = get("/api/advisories/", limit=200, **params)
        ids = [i["advisory_id"] for i in data["items"]]
        return set(ids), data["total"], len(ids)

    print("Monitoring products filter (shared definition)")
    monitored = {"T-WATCHED", "T-TWO", "T-MIXED", "OLD-HIGH", "OLD-EDGE", "OLD-LOW",
                 "OLD-NOCVSS", "OLD-RAISED", "OLD-LOWERED"}
    ids, total, rows = advisory_ids(relevant_only=True)
    check("exactly the monitored advisories", ids == monitored, str(sorted(ids ^ monitored)))
    check("each once, total matches", total == len(monitored) and rows == len(monitored),
          f"total {total}, rows {rows}")

    print("Today's CVEs: monitored products only")
    today_monitored = {"T-WATCHED", "T-TWO", "T-MIXED"}
    card = get("/api/advisory-events/today", relevant_only=True, limit=3)
    card_ids = {i["vendor_advisory_id"] for i in card["items"]}
    check("card: monitored advisories detected today", card_ids == today_monitored,
          str(sorted(card_ids)))
    check("card: total counts only those", card["total"] == 3, str(card["total"]))
    everything = get("/api/advisory-events/today")
    check("without relevant_only: all of today's (unchanged)", everything["total"] == 7,
          str(everything["total"]))
    ids, total, _ = advisory_ids(detected_today=True, relevant_only=True)
    check("Show all (Detected today + Monitoring products): same advisories and total",
          ids == today_monitored and total == card["total"], f"{sorted(ids)} total {total}")
    status = {i["vendor_advisory_id"]: i["workflow_status"] for i in card["items"]}
    check("rows carry the review status",
          status.get("T-TWO") == "REVIEWING" and status.get("T-WATCHED") == "NEW",
          str(status))

    print("Priority Queue: monitored, effective CVSS >= 7.0")
    priority = {"T-TWO", "T-MIXED", "OLD-HIGH", "OLD-EDGE", "OLD-RAISED"}
    ids, total, rows = advisory_ids(priority=True)
    check("exactly the priority advisories", ids == priority, str(sorted(ids ^ priority)))
    check("total matches, each once", total == len(priority) and rows == len(priority),
          f"total {total}, rows {rows}")
    ids_old, total_old, _ = advisory_ids(relevant_only=True, min_cvss=7.0)
    check("same set as Monitoring products + CVSS >= 7", ids_old == ids and total_old == total)
    card = get("/api/advisories/", priority=True, limit=3)
    check("card (limit 3): 3 rows, full count",
          len(card["items"]) == 3 and card["total"] == len(priority),
          f"{len(card['items'])} rows, total {card['total']}")
    first_page = get("/api/advisories/", priority=True, limit=20)
    check("Show all: card rows are the first rows of the list",
          [i["id"] for i in first_page["items"][:3]] == [i["id"] for i in card["items"]])
    ids, total, _ = advisory_ids(priority=True, detected_today=True)
    check("combines with other filters (Detected today)",
          ids == {"T-TWO", "T-MIXED"} and total == 2, str(sorted(ids)))

    print("Saved search keeps the priority filter")
    response = client.post("/api/saved-searches/", json={
        "name": "Priority", "created_by": USERNAME, "filters": {"priority": True}})
    response.raise_for_status()
    saved = get(f"/api/saved-searches/{response.json()['id']}")
    check("priority saved and returned", saved["filters"].get("priority") is True)

    print("Real changes only: source_data alone doesn't make it 'updated today'")

    def product_change(**fields):
        before = {"affected_versions": ["jammy", "noble"], "not_affected_versions": [],
                  "remediation": None, "status": "affected"}
        return {"products": {"old": {"pkg": before}, "new": {"pkg": {**before, **fields}}}}

    raw = {"source_data": {"old": {"package_release_statuses": {"pkg": [{"status": "needed"}]}},
                           "new": {"package_release_statuses": {"pkg": [{"status": "pending"}]}}}}
    cases = {
        "R-SOURCEDATA": (raw, False),
        "R-SOURCEDATA-TWICE": (raw, False),
        "R-AFFECTED": (product_change(affected_versions=["jammy"]), True),
        "R-NOTAFFECTED": (product_change(not_affected_versions=["noble"]), True),
        "R-FIX": ({**raw, **product_change(remediation="Fixed in noble: 1.2-0ubuntu1")}, True),
        "R-STATUS": (product_change(status="not_affected"), True),
        "R-DATE": ({"updated_at": {"old": "2026-10-01T00:00:00", "new": "2026-10-08T06:00:00"},
                    **raw}, True),
        "R-CVSS": ({"cvss": {"old": None, "new": 8.8}}, True),
    }
    with SessionLocal() as db:
        real_vendor = Vendor(name="RealVendor")
        db.add(real_vendor)
        db.flush()
        for advisory_id, (changes, _) in cases.items():
            a = Advisory(vendor_id=real_vendor.id, advisory_id=advisory_id, title=advisory_id,
                         cvss=5.0, severity="Medium", published_at=start - timedelta(days=9),
                         updated_at=start - timedelta(days=9), source_url="https://example.com/r",
                         source_type="html", collected_at=start)
            db.add(a)
            db.flush()
            db.add(AdvisoryEvent(advisory_id=a.id, event_type="created",
                                 detected_at=start - timedelta(days=9), changes=None))
            # visible_change as advisory_persistence writes it.
            db.add(AdvisoryEvent(advisory_id=a.id, event_type="updated",
                                 detected_at=start + timedelta(minutes=30), changes=changes,
                                 visible_change=is_visible_change(changes)))
            if advisory_id == "R-SOURCEDATA-TWICE":
                db.add(AdvisoryEvent(advisory_id=a.id, event_type="updated",
                                     detected_at=start + timedelta(minutes=40), changes=changes,
                                     visible_change=is_visible_change(changes)))
        db.commit()

    expected_real = {advisory_id for advisory_id, (_, real) in cases.items() if real}
    ids, total, _ = advisory_ids(detected_today=True, vendor="RealVendor")
    check("Detected today: version, remediation, status, date, CVSS changes count",
          expected_real <= ids, str(sorted(expected_real - ids)))
    check("Detected today: source_data-only updates don't",
          not ids & {"R-SOURCEDATA", "R-SOURCEDATA-TWICE"} and total == len(expected_real),
          str(sorted(ids)))
    everything = get("/api/advisory-events/today")
    today_ids = {i["vendor_advisory_id"] for i in everything["items"]}
    check("Today's CVEs: the same rule",
          expected_real <= today_ids and not today_ids & {"R-SOURCEDATA", "R-SOURCEDATA-TWICE"}
          and everything["total"] == 7 + len(expected_real), str(everything["total"]))
    labels = {i["vendor_advisory_id"]: i["label"] for i in everything["items"]}
    check("created on an earlier day: labelled Updated", labels.get("R-FIX") == "Updated")

    print("Collector save: visible_change on the events it writes")

    def record(**fields):
        values = dict(
            vendor="SaveVendor", advisory_id="SAVE-1", title="Save test", cves=[],
            products=[ProductImpact(name="pkg", affected_versions=["jammy", "noble"])],
            source_url="https://example.com/save", source_type="html",
            source_data={"package_release_statuses": {"pkg": [{"status": "needed"}]}},
            collected_at=start,
        )
        values.update(fields)
        return AdvisoryRecord(**values)

    def last_event(db):
        return db.query(AdvisoryEvent).join(Advisory).filter(
            Advisory.advisory_id == "SAVE-1").order_by(AdvisoryEvent.id.desc()).first()

    with SessionLocal() as db:
        save_advisory_record(db, record())
        db.commit()
        created = last_event(db)
        save_advisory_record(db, record(source_data={
            "package_release_statuses": {"pkg": [{"status": "pending"}]}}))
        db.commit()
        raw_only = last_event(db)
        save_advisory_record(db, record(
            source_data={"package_release_statuses": {"pkg": [{"status": "released"}]}},
            products=[ProductImpact(name="pkg", affected_versions=["jammy", "noble"],
                                    remediation="Fixed in noble: 1.2-0ubuntu1")]))
        db.commit()
        fix = last_event(db)
        check("created: visible", created.event_type == "created" and created.visible_change is True)
        check("source_data-only update: recorded, not visible",
              raw_only.event_type == "updated" and set(raw_only.changes) == {"source_data"}
              and raw_only.visible_change is False, str(raw_only.changes))
        check("fix available (remediation): visible",
              fix.event_type == "updated" and "products" in fix.changes and fix.visible_change is True)

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
