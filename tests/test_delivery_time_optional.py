"""
Updated without a time when Delivery is on the Scheduled stage
(app/services/item_time.py, 2026-11-19; no migration).

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), fake data only:

- Delivery user on the Scheduled stage: the first request still gets
  409 time_spent_required (the popup opens) with "time_optional": true;
  sent again with time_spent empty, or 0s, it saves with no time; a
  time entered is saved; per item (Workflow / My Workspace / Calendar /
  "set all to Updated") and per CVE (advisory / client page); Scheduled
  -> Updated too. Delivery users themselves stay read-only (403)
- CVE user on the Scheduled stage, or nobody: unchanged, at least one
  time (empty and 0s get 409 again, time_optional false)
- Reports: remediation time 0 for the item saved with no time
- the popup: the note, Save with every field empty only when optional

    .venv/bin/python tests/test_delivery_time_optional.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
MARK = "ZZ-DELIVERY-TIME-MARK-6610"
C1, C2, C3 = "CVE-2026-81001", "CVE-2026-81002", "CVE-2026-81003"


def main() -> int:
    tmp = temp_dir("delivery-time-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    os.environ.pop("PATCH_CALENDAR_ENABLED", None)
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(REPO / "dashboard"))

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, select, text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientAssignment, ClientVendor, User, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services import reports
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2
    raw = create_engine(url)

    def times_of(client_id: int, advisory_id: int) -> list[int]:
        with raw.begin() as connection:
            return [r[0] for r in connection.execute(text(
                "SELECT minutes FROM client_item_times WHERE client_id = :c AND advisory_id = :a ORDER BY id"),
                {"c": client_id, "a": advisory_id})]

    def status_of(client_id: int, advisory_id: int) -> set:
        with raw.begin() as connection:
            return {r[0] for r in connection.execute(text(
                "SELECT status FROM client_cve_tracking WHERE client_id = :c AND advisory_id = :a"),
                {"c": client_id, "a": advisory_id})}

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username="Fake Analyst", password=PASSWORD)
        create_user(db, username="Fake Patcher", password=PASSWORD)                      # CVE user
        create_user(db, username="Fake Delivery", password=PASSWORD, role="delivery")
        vendor = Vendor(name="DeliveryVendor")
        db.add(vendor)
        db.flush()
        cves = [CVE(cve_id=c) for c in (C1, C2, C3)]
        common = dict(vendor_id=vendor.id, cvss=7.0, severity="High", published_at=now - timedelta(days=2),
                      updated_at=now, source_type="html", collected_at=now)
        # A1: C1 + C2 (item changes); A2: C3 (per CVE).
        a1 = Advisory(advisory_id="DL-1", title="Advisory one", source_url="https://example.invalid/1", **common)
        a2 = Advisory(advisory_id="DL-2", title="Advisory two", source_url="https://example.invalid/2", **common)
        clients = [Client(name=f"Fake Client {n} {MARK}") for n in "DCNO"]
        db.add_all([*cves, a1, a2, *clients])
        db.flush()
        db.add_all([AdvisoryCVE(advisory_id=a1.id, cve_id=cves[0].id), AdvisoryCVE(advisory_id=a1.id, cve_id=cves[1].id),
                    AdvisoryCVE(advisory_id=a2.id, cve_id=cves[2].id),
                    *[AdvisoryTracking(advisory_id=a.id, status="APPLICABLE") for a in (a1, a2)],
                    *[ClientVendor(client_id=c.id, vendor_id=vendor.id) for c in clients]])
        users = {u.username: u.id for u in db.scalars(select(User))}
        d, c, n, o = (cl.id for cl in clients)
        # D and O: Delivery on the Scheduled stage (both advisories); C: a
        # CVE user; N: nobody.
        for client_id, who in ((d, "Fake Delivery"), (o, "Fake Delivery"), (c, "Fake Patcher")):
            for advisory in (a1, a2):
                db.add(ClientAssignment(advisory_id=advisory.id, client_id=client_id, stage="update",
                                        assignee_id=users[who], assigned_at=now))
        db.commit()
        A1, A2 = a1.id, a2.id

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, deliverer = login("Fake Analyst"), login("Fake Delivery")

    def item(client_id, session=None, **body):
        return (session or analyst).put(f"/api/workflow/{A1}/{client_id}/status", json={"status": "UPDATED", **body})

    def per_cve(client_id, **body):
        return analyst.put(f"/api/clients/{client_id}/cves/{C3}/tracking",
                           json={"advisory_id": A2, "status": "UPDATED", "is_affected": True, **body})

    def detail(response) -> dict:
        try:
            return response.json().get("detail") or {}
        except ValueError:
            return {}

    # ------------------------------------------------------------------
    print("Delivery on the Scheduled stage: time optional")
    first = item(d)
    check("first request: 409, the popup opens, time_optional true", first.status_code == 409
          and detail(first).get("code") == "time_spent_required" and detail(first).get("time_optional") is True
          and status_of(d, A1) == set(), first.text[:200])
    saved = item(d, time_spent={})
    check("Save with every field empty: Updated, no time saved", saved.status_code == 200
          and status_of(d, A1) == {"UPDATED"} and times_of(d, A1) == [], saved.text[:200])
    first = per_cve(d)
    zeros = per_cve(d, time_spent={C3: 0})
    check("per CVE too: 409 optional, then 0 = no time, Updated", first.status_code == 409
          and detail(first).get("time_optional") is True and zeros.status_code == 200
          and status_of(d, A2) == {"UPDATED"} and times_of(d, A2) == [], zeros.text[:200])
    with_time = item(o, time_spent={C1: 25, C2: None})
    check("a time entered anyway is saved as usual", with_time.status_code == 200 and times_of(o, A1) == [25],
          with_time.text[:200])
    # Delivery users still can't change statuses themselves (roles.py):
    # a CVE user sets the item Updated; the rule looks at the assignee.
    analyst.put(f"/api/workflow/{A2}/{o}/status", json={"status": "SCHEDULED"})
    own = deliverer.put(f"/api/workflow/{A2}/{o}/status", json={"status": "UPDATED", "time_spent": {}})
    check("Delivery users stay read-only (403, nothing changed)", own.status_code == 403
          and status_of(o, A2) == {"SCHEDULED"}, own.text[:200])
    scheduled = analyst.put(f"/api/workflow/{A2}/{o}/status", json={"status": "UPDATED", "time_spent": {}})
    check("Scheduled -> Updated by a CVE user, Delivery assigned: no time needed", scheduled.status_code == 200
          and status_of(o, A2) == {"UPDATED"} and times_of(o, A2) == [], scheduled.text[:200])

    print("CVE user on the Scheduled stage, or nobody: unchanged")
    for label, client_id in (("CVE user", c), ("nobody", n)):
        first = item(client_id)
        empty = item(client_id, time_spent={})
        zeros = item(client_id, time_spent={C1: 0, C2: 0})
        check(f"{label}: 409 with time_optional false; empty and 0s refused again (nothing saved)",
              first.status_code == 409 and detail(first).get("time_optional") is False
              and empty.status_code == 409 and zeros.status_code == 409 and status_of(client_id, A1) == set(),
              f"{first.status_code} {empty.status_code} {zeros.status_code}")
        timed = item(client_id, time_spent={C1: 30})
        check(f"{label}: with one time, saved", timed.status_code == 200 and times_of(client_id, A1) == [30])
    first = per_cve(n)
    check("per CVE, nobody assigned: still required", first.status_code == 409
          and detail(first).get("time_optional") is False and per_cve(n, time_spent={}).status_code == 409)

    # ------------------------------------------------------------------
    print("Reports (the service): remediation 0 for the item without time")
    with SessionLocal() as db:
        me = db.scalar(select(User).where(User.username == "Fake Analyst"))
        today = datetime.now(ZoneInfo("Europe/Rome")).date()
        request = reports.parse_request("client", [d, c], (today - timedelta(days=7)).isoformat(), today.isoformat(),
                                        "work", ["remediation"], [])
        built = reports.build(db, request, user=me, detail_limit=None)
    summary = built["tables"][0]
    labels = [col["label"] for col in summary["columns"]]
    values = {row[0]: dict(zip(labels, row)) for row in summary["rows"]}
    check("Delivery item: 0; the CVE user's: 30 min",
          values[f"Fake Client D {MARK}"]["Remediation time"] == 0
          and values[f"Fake Client C {MARK}"]["Remediation time"] == 30, str(values))

    # ------------------------------------------------------------------
    print("Dashboard: the popup")
    from dashboard.components.time_dialog import time_dialog
    from dashboard.states.item_time import TimeSpentDialogState

    check("the note in the popup", "Assigned to Delivery: time optional" in str(time_dialog().render()))
    popup = TimeSpentDialogState(_reflex_internal_init=True)
    # One entry for the client + advisory (one remediation time).
    items = [{"client_id": d, "advisory_id": A1, "cve_ids": [C1, C2], "client_name": "Fake", "minutes": None}]
    popup.open_status_change(f"/api/workflow/{A1}/{d}/status", {"status": "UPDATED"}, "workflow",
                             {"items": items, "time_optional": True})
    check("optional: starts at 0h 0m, Save enabled, no hint; the explanation says so",
          (popup.rows[0]["hours"], popup.rows[0]["minutes"]) == ("0", "0") and popup.can_save
          and popup.time_hint == "" and popup.time_optional
          and popup.explanation.startswith("Assigned to Delivery: time optional"))
    popup.set_hours(0, "")
    popup.set_minutes(0, "")
    check("...and with the field emptied", popup.can_save)
    popup.open_status_change(f"/api/workflow/{A1}/{c}/status", {"status": "UPDATED"}, "workflow",
                             {"items": items, "time_optional": False})
    check("required (CVE user / nobody): 0h 0m, Save disabled, hint shown", not popup.can_save
          and not popup.time_optional and popup.time_hint == "Enter the remediation time")
    popup.set_minutes(0, "20")
    check("...enabled with a time", popup.can_save and popup.time_hint == "")
    popup.open_edit(A1, d, C1, "Fake", 30)
    check("the pencil: unchanged (a time needed)", not popup.time_optional)

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
