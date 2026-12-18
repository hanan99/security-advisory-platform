"""
Patch scheduling (TRIAL): the planned date belongs to the whole item
(advisory + client) from its FIRST Scheduled CVE on
(app/services/patch_schedule.apply_status_change / schedule_states).

The bug this guards against: on an advisory with several CVEs, setting
ONE CVE to Scheduled left the item status (the lowest among its CVEs) at
Reviewing, so no date was asked and the dialog never opened -- a
Scheduled CVE without a planned date.

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), fake data only, switch ON:

- per-CVE route (advisory / client page): one CVE to Scheduled without a
  date -> 409 planned_date_required, nothing saved; with the date ->
  every CVE of the item Scheduled (2026-11-20: a status reaches the whole
  advisory for the client), one date, shown (Calendar, page rows)
- Scheduled again from another CVE: no 409, the date kept (no new
  schedule audit entry)
- Not affected CVEs stay Not affected; one Recent Changes line for the
  item; an older page's all_affected is accepted and ignored
- My Workspace route (whole item) without a date: 409
- per advisory: a CVE shared with another advisory, Scheduled there,
  needs that advisory's own date (409), and the first advisory's CVE
  status and date are untouched
- a Scheduled CVE from before the trial (no date): another CVE set to
  Scheduled asks for the date
- back to Reviewing: every CVE together, the date removed
- switch OFF: Scheduled without a date works as before

    .venv/bin/python tests/test_patch_schedule_per_cve.py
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
ANALYST = "Fake Analyst"
ROME = ZoneInfo("Europe/Rome")
C1, C2, C3, C4 = "CVE-2026-20001", "CVE-2026-20002", "CVE-2026-20003", "CVE-2026-20004"


def main() -> int:
    tmp = temp_dir("patch-schedule-per-cve-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    os.environ["PATCH_CALENDAR_ENABLED"] = "true"
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])
    if result.returncode != 0:
        return 1

    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, AuditLog, Client, ClientCVETracking,
        ClientVendor, PatchSchedule, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user
    from app.services.patch_schedule import item_statuses

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username=ANALYST, password=PASSWORD)
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        cves = {name: CVE(cve_id=name) for name in (C1, C2, C3, C4)}
        adv = dict(vendor_id=vendor.id, cvss=7.5, severity="High", published_at=now, updated_at=now,
                   source_type="html", collected_at=now)
        # TV-1: three CVEs; TV-2 shares CVE 2 with it; TV-3: legacy item.
        a1 = Advisory(advisory_id="TV-1", title="Advisory one", source_url="https://example.com/1", **adv)
        a2 = Advisory(advisory_id="TV-2", title="Advisory two", source_url="https://example.com/2", **adv)
        a3 = Advisory(advisory_id="TV-3", title="Advisory three", source_url="https://example.com/3", **adv)
        clients = [Client(name=f"Fake Client {n}") for n in ("X", "Y", "Z", "W")]
        db.add_all([*cves.values(), a1, a2, a3, *clients])
        db.flush()
        links = [(a1, C1), (a1, C2), (a1, C3), (a2, C2), (a3, C1), (a3, C4)]
        db.add_all([AdvisoryCVE(advisory_id=a.id, cve_id=cves[c].id, cvss=7.5, severity="High") for a, c in links])
        db.add_all([AdvisoryTracking(advisory_id=a.id, status="REVIEWING") for a in (a1, a2, a3)])
        db.add_all([ClientVendor(client_id=c.id, vendor_id=vendor.id, analysis_enabled=True,
                                 remediation_enabled=True) for c in clients])
        db.commit()
        A1, A2, A3 = a1.id, a2.id, a3.id
        X, Y, Z, W = (c.id for c in clients)
        cve_db_ids = {name: cve.id for name, cve in cves.items()}

    analyst = TestClient(app)
    response = analyst.post("/api/auth/login", data={"username": ANALYST, "password": PASSWORD},
                            follow_redirects=False)
    assert response.status_code == 303, response.status_code

    tomorrow = (datetime.now(ROME) + timedelta(days=1)).date()
    planned = {"date": tomorrow.isoformat(), "slots": ["08:30"]}
    later = {"date": (tomorrow + timedelta(days=1)).isoformat(), "slots": ["14:00"]}

    def count(model, *where) -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(model).where(*where))

    def schedule(advisory_id: int, client_id: int):
        with SessionLocal() as db:
            return db.scalar(select(PatchSchedule).where(PatchSchedule.advisory_id == advisory_id,
                                                         PatchSchedule.client_id == client_id))

    def statuses(client_id: int, advisory_id: int) -> dict:
        with SessionLocal() as db:
            rows = db.execute(select(CVE.cve_id, ClientCVETracking.is_affected, ClientCVETracking.status)
                              .join(CVE, CVE.id == ClientCVETracking.cve_id)
                              .where(ClientCVETracking.client_id == client_id,
                                     ClientCVETracking.advisory_id == advisory_id)).all()
            return {cve: (status if affected else None) for cve, affected, status in rows}

    def item_status(client_id: int, advisory_id: int) -> str:
        with SessionLocal() as db:
            return item_statuses(db, [(advisory_id, client_id)])[(advisory_id, client_id)]

    def per_cve(client_id, advisory_id, cve, status=None, planned=None, all_affected=None, **extra):
        body = {"advisory_id": advisory_id, "is_affected": True, **extra}
        if status is not None:
            body["status"] = status
        if planned is not None:
            body["planned"] = planned
        if all_affected is not None:
            body["all_affected"] = all_affected
        return analyst.put(f"/api/clients/{client_id}/cves/{cve}/tracking", json=body)

    def workspace(advisory_id, client_id, status, planned=None):
        body = {"status": status, **({"planned": planned} if planned else {})}
        return analyst.put(f"/api/workflow/{advisory_id}/{client_id}/status", json=body)

    def refused(response, advisory_id) -> bool:
        if response.status_code != 409:
            return False
        detail = response.json().get("detail") or {}
        return detail.get("code") == "planned_date_required" and detail.get("advisory_ids") == [advisory_id]

    def events(**params) -> set:
        return {(e["advisory_id"], e["client_id"])
                for e in analyst.get("/api/patch-schedule/events", params=params).json()}

    # ------------------------------------------------------------------
    print("First CVE of an item to Scheduled opens the dialog (per-CVE route)")
    for cve in (C1, C2, C3):
        check(f"X: {cve} affected (Reviewing)", per_cve(X, A1, cve).status_code == 200)
    audit_before = count(AuditLog)
    response = per_cve(X, A1, C1, "SCHEDULED")
    check("one CVE of three to Scheduled, no date -> 409 planned_date_required", refused(response, A1),
          f"-> {response.status_code} {response.text[:200]}")
    check("...nothing saved", statuses(X, A1) == {C1: "REVIEWING", C2: "REVIEWING", C3: "REVIEWING"}
          and count(AuditLog) == audit_before and schedule(A1, X) is None)
    response = per_cve(X, A1, C1, "SCHEDULED", planned=planned)
    check("with the date -> 200", response.status_code == 200, response.text[:200])
    check("...every CVE of the item Scheduled at once (a status reaches the whole advisory)",
          statuses(X, A1) == {C1: "SCHEDULED", C2: "SCHEDULED", C3: "SCHEDULED"}, str(statuses(X, A1)))
    row = schedule(A1, X)
    check("...the item has its one date", row is not None)
    first_start = row.starts_at if row else None
    check("...item status Scheduled, the date shown",
          item_status(X, A1) == "SCHEDULED" and (A1, X) in events()
          and [d["advisory_id"] for d in analyst.get("/api/patch-schedule/dates",
                                                     params=[("item", f"{A1}:{X}")]).json()] == [A1])

    print("Scheduled again from another CVE: no dialog, the date kept")
    schedule_audits = count(AuditLog, AuditLog.entity_type == "CLIENT_PATCH_SCHEDULE")
    response = per_cve(X, A1, C2, "SCHEDULED")
    check("another CVE to Scheduled (already, with the item) without a date -> 200", response.status_code == 200,
          response.text[:200])
    check("...date unchanged, no new schedule audit entry",
          schedule(A1, X).starts_at == first_start
          and count(AuditLog, AuditLog.entity_type == "CLIENT_PATCH_SCHEDULE") == schedule_audits)
    response = per_cve(X, A1, C3, "SCHEDULED", planned=later)
    check("last CVE (a date sent anyway) -> 200, the item's date kept",
          response.status_code == 200 and schedule(A1, X).starts_at == first_start, response.text[:200])
    check("...item Scheduled now", item_status(X, A1) == "SCHEDULED")

    print("Back to Reviewing: every CVE together, the date removed")
    check("C1 back to Reviewing: all three Reviewing, the date removed",
          per_cve(X, A1, C1, "REVIEWING").status_code == 200 and schedule(A1, X) is None
          and set(statuses(X, A1).values()) == {"REVIEWING"}, str(statuses(X, A1)))
    response = per_cve(X, A1, C2, "SCHEDULED")
    check("...and the next first Scheduled CVE asks again (409)", refused(response, A1)
          and statuses(X, A1)[C2] == "REVIEWING")

    print("Not affected stays (all_affected from an older page: accepted, ignored)")
    check("Y: C1, C2 affected; C3 Not affected",
          per_cve(Y, A1, C1).status_code == 200 and per_cve(Y, A1, C2).status_code == 200
          and per_cve(Y, A1, C3, is_affected=None, not_affected=True).status_code == 200)
    audit_before = count(AuditLog)
    response = per_cve(Y, A1, C1, "SCHEDULED", all_affected=True)
    check("all_affected without a date -> 409, nothing saved", refused(response, A1)
          and statuses(Y, A1) == {C1: "REVIEWING", C2: "REVIEWING", C3: None}
          and count(AuditLog) == audit_before)
    response = per_cve(Y, A1, C1, "SCHEDULED", planned=planned, all_affected=True)
    check("all_affected with the date -> 200", response.status_code == 200, response.text[:200])
    check("...every affected CVE Scheduled; the Not affected one untouched",
          statuses(Y, A1) == {C1: "SCHEDULED", C2: "SCHEDULED", C3: None}, str(statuses(Y, A1)))
    check("...one date for the item", count(PatchSchedule, PatchSchedule.advisory_id == A1,
                                            PatchSchedule.client_id == Y) == 1)
    check("...ONE Recent Changes line for the item (ids and statuses only)", count(
        AuditLog, AuditLog.entity_type == "CLIENT_ITEM_STATUS", AuditLog.entity_id == f"{A1}:{Y}") == 1)
    check("...item status Scheduled", item_status(Y, A1) == "SCHEDULED")
    check("...not this advisory: Y has nothing in TV-2", statuses(Y, A2) == {} and schedule(A2, Y) is None)

    print("My Workspace route (the whole item)")
    response = workspace(A1, Z, "SCHEDULED")
    check("Scheduled without a date -> 409", refused(response, A1), f"-> {response.status_code}")
    check("...nothing saved", statuses(Z, A1) == {} and schedule(A1, Z) is None)
    response = workspace(A1, Z, "SCHEDULED", planned)
    check("with the date -> 200, every CVE Scheduled with the date", response.status_code == 200
          and set(statuses(Z, A1).values()) == {"SCHEDULED"} and schedule(A1, Z) is not None)

    print("Per advisory: a shared CVE in another advisory needs its own date")
    check("Y's TV-1 date there", schedule(A1, Y) is not None)
    response = per_cve(Y, A2, C2, "SCHEDULED")
    check("Y: C2 in TV-2 to Scheduled, no date -> 409 for TV-2 (TV-1's date doesn't count)",
          refused(response, A2), f"-> {response.status_code} {response.text[:200]}")
    check("...nothing saved in TV-2; TV-1 untouched", statuses(Y, A2) == {} and schedule(A2, Y) is None
          and statuses(Y, A1) == {C1: "SCHEDULED", C2: "SCHEDULED", C3: None})
    response = per_cve(Y, A2, C2, "SCHEDULED", planned=later)
    check("with TV-2's own date -> 200", response.status_code == 200 and schedule(A2, Y) is not None
          and schedule(A2, Y).starts_at != schedule(A1, Y).starts_at)
    check("Y: C2 back to Reviewing in TV-2 -> TV-2's date removed, TV-1 keeps its status and date",
          per_cve(Y, A2, C2, "REVIEWING").status_code == 200 and schedule(A2, Y) is None
          and schedule(A1, Y) is not None and statuses(Y, A1)[C2] == "SCHEDULED")

    print("A Scheduled CVE from before the trial (no date)")
    with SessionLocal() as db:
        db.add_all([
            ClientCVETracking(client_id=W, advisory_id=A3, cve_id=cve_db_ids[C1], is_affected=True,
                              status="SCHEDULED"),
            ClientCVETracking(client_id=W, advisory_id=A3, cve_id=cve_db_ids[C4], is_affected=True,
                              status="REVIEWING"),
        ])
        db.commit()
    response = per_cve(W, A3, C4, "SCHEDULED")
    check("another CVE to Scheduled -> 409 (the item has no date)", refused(response, A3)
          and statuses(W, A3)[C4] == "REVIEWING", f"-> {response.status_code}")
    check("with the date -> 200, the item dated", per_cve(W, A3, C4, "SCHEDULED", planned=planned).status_code == 200
          and schedule(A3, W) is not None)

    print("Switch OFF")
    os.environ["PATCH_CALENDAR_ENABLED"] = "false"
    response = per_cve(X, A1, C2, "SCHEDULED")
    check("per-CVE Scheduled without a date works as before", response.status_code == 200
          and statuses(X, A1)[C2] == "SCHEDULED")
    os.environ["PATCH_CALENDAR_ENABLED"] = "true"

    print("Count script (app/scripts/scheduled_without_date_count.py)")
    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "app.scripts.scheduled_without_date_count"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    numbers = [int(line.split()[0]) for line in result.stdout.splitlines()[1:] if line.strip()]
    # Scheduled CVEs: X/TV-1 (all three, no date: switched off -- the
    # status reached the whole item), Y/TV-1, Z/TV-1, W/TV-3 (dated).
    check("counts: 4 items, 1 without a date (the whole item, none partial), 3 CVEs, 1 advisory",
          result.returncode == 0 and numbers == [4, 1, 0, 1, 3, 1], result.stdout + result.stderr[-300:])
    check("...prints counts only (no client name)", "Fake Client" not in result.stdout)

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_patch_schedule_per_cve() -> None:
    # Separate process: each run needs its own database, and the app's
    # engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
