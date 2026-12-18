"""
Migration a4d9e2c7b1f3 (vendor dates in advisory events marked as UTC)
and the advisory page's detection time and change history.

- upgrade adds "+00:00" to the old / new published_at and updated_at of
  events of checked vendors, and nothing else: other fields, the
  vendor's raw data, events of a vendor not checked, dates that already
  have a zone stay as they are
- no event is added, detected_at and visible_change don't change, the
  advisories' own dates don't change, Today's CVEs is the same (checked
  with today's code at head: the app's models need the latest schema, so
  the events' changes are put back as before the migration for a moment)
- prints counts only; downgrade restores the events exactly
- GET /api/advisories/{id}: last_detected_at is the latest change that
  counts, change_history lists every event (latest first) with its
  fields, a raw-data-only change marked as not counted
- GET /api/advisories/?detected_today=true gives each item's detected_at

Runs against a throwaway PostgreSQL instance (started and stopped by the
test, in a temporary folder), with fake data only.

    .venv/bin/python tests/test_event_dates_migration.py
"""

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402

PREVIOUS = "f1c8a3d5b7e9"
REVISION = "a4d9e2c7b1f3"
USERNAME = "History Tester"
PASSWORD = "correct horse battery staple 42"


def main() -> int:
    tmp = temp_dir("eventdates-")
    url, stop = start_postgres(tmp)
    try:
        return run(url)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str) -> int:
    env = {**os.environ, "DATABASE_URL": url}

    def alembic(*args: str) -> str:
        result = subprocess.run(
            [sys.executable, "-W", "ignore", "-m", "alembic", *args],
            cwd=REPO, env=env, capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise SystemExit(f"alembic {' '.join(args)} failed:\n{result.stderr[-3000:]}")
        return result.stdout + result.stderr

    os.environ["DATABASE_URL"] = url
    sys.path.insert(0, str(REPO))
    from sqlalchemy import create_engine, text

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    alembic("upgrade", PREVIOUS)
    engine = create_engine(url)
    now = datetime.now(timezone.utc)

    raw_change = {"source_data": {"old": {"updated_at": "2026-10-01T10:00:00"},
                                  "new": {"updated_at": "2026-10-02T10:00:00"}}}
    # (vendor, event_type, changes, visible_change, detected_at)
    events = [
        ("CITRIX", "created", None, True, now - timedelta(days=20)),
        ("CITRIX", "updated", {"updated_at": {"old": "2026-09-27T17:10:00", "new": "2026-10-12T06:10:00"},
                               "title": {"old": "A", "new": "B"}}, True, now - timedelta(days=1)),
        ("CITRIX", "updated", {"published_at": {"old": None, "new": "2026-09-27T15:22:00"},
                               "updated_at": {"old": "2026-10-12T06:10:00", "new": "2026-10-12T13:26:00.500000"}},
         True, now - timedelta(minutes=5)),
        ("CITRIX", "updated", raw_change, False, now - timedelta(minutes=1)),
        ("CITRIX", "updated", {"updated_at": {"old": "2026-10-01T00:00:00+00:00", "new": "2026-10-02T00:00:00+00:00"}},
         True, now - timedelta(days=2)),
        ("Acme Unchecked", "updated", {"updated_at": {"old": "2026-10-01T08:00:00", "new": "2026-10-02T08:00:00"}},
         True, now - timedelta(minutes=3)),
    ]

    with engine.begin() as conn:
        ids = {}
        for name in ("CITRIX", "Acme Unchecked"):
            vendor_id = conn.execute(text("INSERT INTO vendors (name) VALUES (:n) RETURNING id"), {"n": name}).scalar()
            ids[name] = conn.execute(text(
                "INSERT INTO advisories (vendor_id, advisory_id, title, published_at, updated_at, source_url,"
                " source_type, collected_at, created_at)"
                " VALUES (:v, :a, 'Fake advisory', '2026-09-27T15:22:00Z', '2026-10-12T13:26:00Z',"
                " 'https://example.com/x', 'api', now(), now()) RETURNING id"),
                {"v": vendor_id, "a": f"FAKE-{name[:4]}"}).scalar()
        event_ids = []
        for vendor, kind, changes, visible, detected in events:
            event_ids.append(conn.execute(text(
                "INSERT INTO advisory_events (advisory_id, event_type, detected_at, changes, visible_change)"
                " VALUES (:a, :t, :d, CAST(:c AS json), :v) RETURNING id"),
                {"a": ids[vendor], "t": kind, "d": detected,
                 "c": json.dumps(changes) if changes is not None else None, "v": visible}).scalar())

    def state() -> tuple[list, list]:
        with engine.connect() as conn:
            evs = conn.execute(text(
                "SELECT id, event_type, detected_at, visible_change, CAST(changes AS TEXT)"
                " FROM advisory_events ORDER BY id")).all()
            advs = conn.execute(text("SELECT id, published_at, updated_at FROM advisories ORDER BY id")).all()
        return [(r[0], r[1], r[2], r[3], json.loads(r[4]) if r[4] else None) for r in evs], list(advs)

    def todays() -> tuple[int, list]:
        from app.db.session import SessionLocal
        from app.services.advisory_events import list_todays_advisories
        with SessionLocal() as db:
            total, items = list_todays_advisories(db, now=now)
            return total, [(item.advisory.id, item.label, item.detected_at) for item in items]

    before_events, before_advisories = state()

    print("Upgrade")
    output = alembic("upgrade", REVISION)
    after_events, after_advisories = state()
    changes = {row[0]: row[4] for row in after_events}
    check("prints the counts", "2 events had their vendor dates marked as UTC" in output
          and "1 events of vendors not checked left unchanged" in output, output.strip())
    check("no values printed", "06:10" not in output and "Fake advisory" not in output)
    check("same events, same detected_at / visible_change / type",
          [r[:4] for r in after_events] == [r[:4] for r in before_events])
    check("advisories' own dates unchanged", after_advisories == before_advisories)
    check("dates marked UTC", changes[event_ids[1]]["updated_at"] ==
          {"old": "2026-09-27T17:10:00+00:00", "new": "2026-10-12T06:10:00+00:00"}, repr(changes[event_ids[1]]))
    check("other fields untouched", changes[event_ids[1]]["title"] == {"old": "A", "new": "B"})
    check("None stays None, microseconds kept", changes[event_ids[2]] == {
        "published_at": {"old": None, "new": "2026-09-27T15:22:00+00:00"},
        "updated_at": {"old": "2026-10-12T06:10:00+00:00", "new": "2026-10-12T13:26:00.500000+00:00"}},
        repr(changes[event_ids[2]]))
    check("raw data untouched", changes[event_ids[3]] == raw_change)
    check("already with a zone: untouched", changes[event_ids[4]] == events[4][2])
    check("vendor not checked: untouched", changes[event_ids[5]] == events[5][2])

    print("Downgrade and upgrade again")
    output = alembic("downgrade", PREVIOUS)
    down_events, down_advisories = state()
    # The old code never wrote a zone: downgrade gives every event its
    # format, so the events it wrote come back exactly; the one made up
    # here with a zone loses it too.
    zoned = event_ids[4]
    check("downgrade restores the old code's events exactly",
          [r for r in down_events if r[0] != zoned] == [r for r in before_events if r[0] != zoned]
          and down_advisories == before_advisories)
    check("downgrade: no zone left", {r[0]: r[4] for r in down_events}[zoned]["updated_at"] ==
          {"old": "2026-10-01T00:00:00", "new": "2026-10-02T00:00:00"})
    check("downgrade prints a count", "3 events had" in output, output.strip())
    alembic("upgrade", REVISION)
    alembic("downgrade", PREVIOUS)
    # Back to the data as it was, for "upgrade again".
    with engine.begin() as conn:
        conn.execute(text("UPDATE advisory_events SET changes = CAST(:c AS json) WHERE id = :id"),
                     {"id": zoned, "c": json.dumps(events[4][2])})
    alembic("upgrade", "head")
    check("upgrade again gives the same", state() == (after_events, after_advisories))

    def set_changes(rows: list) -> None:
        with engine.begin() as conn:
            for row in rows:
                conn.execute(text("UPDATE advisory_events SET changes = CAST(:c AS json) WHERE id = :id"),
                             {"id": row[0], "c": json.dumps(row[4]) if row[4] is not None else None})

    after_today = todays()
    set_changes(before_events)
    before_today = todays()
    set_changes(after_events)
    check("Today's CVEs unchanged (today's code, events as before vs after the migration)",
          before_today == after_today, f"{before_today} vs {after_today}")
    check("... events back as after the upgrade", state() == (after_events, after_advisories))

    print("API: detection time and change history")
    from fastapi.testclient import TestClient

    from app.db.session import SessionLocal
    from app.main import app
    from app.services.auth import create_user

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        db.commit()
    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    check("login", response.status_code in (200, 303), str(response.status_code))

    detail = client.get(f"/api/advisories/{ids['CITRIX']}").json()
    history = detail.get("change_history") or []
    check("every event, latest first", [h["detected_at"] for h in history] == sorted(
        (h["detected_at"] for h in history), reverse=True) and len(history) == 5, repr(history))
    check("latest is the raw-data change, not counted",
          history[0]["fields"] == ["source_data"] and history[0]["counted"] is False, repr(history[0]))
    check("fields in a fixed order", history[1]["fields"] == ["published_at", "updated_at"], repr(history[1]))
    check("created listed", history[-1]["event_type"] == "created" and history[-1]["fields"] == [])
    detected = datetime.fromisoformat(detail["last_detected_at"])
    check("last_detected_at: latest change that counts (not the raw-data one)",
          abs((detected - events[2][4]).total_seconds()) < 1, detail["last_detected_at"])

    listing = client.get("/api/advisories/", params={"detected_today": True}).json()
    by_id = {item["id"]: item for item in listing["items"]}
    citrix = by_id.get(ids["CITRIX"])
    check("Detected today: detected_at given", citrix is not None and citrix["detected_at"] is not None
          and abs((datetime.fromisoformat(citrix["detected_at"]) - events[2][4]).total_seconds()) < 1,
          repr(citrix))
    plain = client.get("/api/advisories/").json()
    check("without the filter: no detected_at", all(item["detected_at"] is None for item in plain["items"]))

    print()
    print("All checks passed." if not failures else f"{len(failures)} check(s) failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
