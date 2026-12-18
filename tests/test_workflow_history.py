"""
Permanent workflow history and report dates (migration b9f3d7a2c6e4,
app/services/workflow_history.py).

On a throwaway PostgreSQL instance with fake data and throwaway keys only:

- migration: backfills the report dates from the old columns, counts
  only; downgrade and upgrade again; downgrade refused (nothing changed)
  while the history has rows
- one history row per change, with who (the login), when and old/new
  values: advisory status, client CVE status (incl. not affected),
  recorded time, assignment, planned date
- report dates: first reviewed kept, scheduled / updated / completed
  set and cleared with the status
- automatic changes as "system": auto-completion (in the user's
  request), auto-close in the collector's own transaction
- a refused change (409) leaves no history row (same transaction)
- a change made by hand in the database: "db:<login>"
- a client deleted: its rows stay, deletions recorded
- the audit retention job leaves the history alone
- the collector role can't read it; no client value in it

    .venv/bin/python tests/test_workflow_history.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "a7c3e9f1d5b2"
HISTORY = "b9f3d7a2c6e4"
PASSWORD = "correct horse battery staple 42"
ANALYST, OTHER = "Fake Analyst", "Fake Other"
MARK = "ZZ-CLIENT-MARK-7731"
C1, C2 = "CVE-2026-30001", "CVE-2026-30002"


def main() -> int:
    tmp = temp_dir("workflow-history-")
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
    port = urlparse(url.replace("postgresql+psycopg", "postgresql")).port

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def command(*args: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", *args], cwd=REPO,
                              env=dict(os.environ, **env), capture_output=True, text=True)

    def alembic(*args: str, **env: str) -> subprocess.CompletedProcess:
        return command("-m", "alembic", *args, **env)

    from sqlalchemy import create_engine, text

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as connection:
            return connection.execute(text(statement), params)

    # ------------------------------------------------------------------
    print("Migration")
    result = alembic("upgrade", BEFORE)
    check(f"upgrade {BEFORE}", result.returncode == 0, result.stderr[-300:])
    sql("INSERT INTO vendors (name) VALUES ('MigVendor')")
    sql("INSERT INTO clients (name_enc, created_at, updated_at) VALUES ('placeholder', now(), now())")
    for key, days in (("MIG-1", 10), ("MIG-2", 5), ("MIG-3", 3)):
        sql("INSERT INTO advisories (vendor_id, advisory_id, title, source_url, source_type, collected_at, "
            "created_at) SELECT id, :k, 'x', 'https://x.invalid', 'test', now(), now() - make_interval(days => :d) "
            "FROM vendors", k=key, d=days)
    sql("INSERT INTO cves (cve_id) VALUES ('CVE-2026-0001'), ('CVE-2026-0002'), ('CVE-2026-0003')")
    # CVE 1 in MIG-1 and MIG-2 (earliest: 10 days ago); CVE 3 in none.
    sql("INSERT INTO advisory_cves (advisory_id, cve_id) SELECT a.id, c.id FROM advisories a, cves c "
        "WHERE (a.advisory_id, c.cve_id) IN (('MIG-1', 'CVE-2026-0001'), ('MIG-2', 'CVE-2026-0001'), "
        "('MIG-3', 'CVE-2026-0002'))")
    sql("INSERT INTO advisory_tracking (advisory_id, status, reviewed_at, created_at, updated_at) "
        "SELECT id, CASE advisory_id WHEN 'MIG-1' THEN 'REVIEWING' WHEN 'MIG-2' THEN 'COMPLETED' ELSE 'NEW' END, "
        "CASE advisory_id WHEN 'MIG-3' THEN NULL ELSE timestamptz '2026-10-01 08:00+00' END, "
        "now(), timestamptz '2026-10-02 08:00+00' FROM advisories")
    sql("INSERT INTO client_cve_tracking (client_id, cve_id, status, is_affected, created_at, updated_at) "
        "SELECT cl.id, c.id, CASE c.cve_id WHEN 'CVE-2026-0001' THEN 'UPDATED' "
        "WHEN 'CVE-2026-0002' THEN 'SCHEDULED' ELSE 'REVIEWING' END, true, "
        "timestamptz '2026-10-03 08:00+00', timestamptz '2026-10-04 08:00+00' FROM clients cl, cves c")
    result = alembic("upgrade", HISTORY)
    check("upgrade: counts only", result.returncode == 0
          and "advisory_tracking: 2 first_reviewed_at, 1 completed_at (approximate) filled; "
              "0 reviewed without a date" in result.stdout
          and "client_cve_tracking: 3 first_reviewed_at, 1 scheduled_at, 1 marked_updated_at filled; "
              "1 UPDATED without a scheduled date" in result.stdout
          and "cves: 2 first_seen_at filled, 1 without an advisory" in result.stdout,
          (result.stdout + result.stderr)[-600:])
    check("advisory dates backfilled", [tuple(r) for r in sql(
        "SELECT a.advisory_id, t.first_reviewed_at IS NOT NULL, t.completed_at = t.updated_at "
        "FROM advisory_tracking t JOIN advisories a ON a.id = t.advisory_id ORDER BY 1")]
        == [("MIG-1", True, None), ("MIG-2", True, True), ("MIG-3", False, None)])
    check("client + CVE dates backfilled", [tuple(r) for r in sql(
        "SELECT c.cve_id, t.first_reviewed_at = t.created_at, t.scheduled_at = t.updated_at, "
        "t.marked_updated_at = t.updated_at FROM client_cve_tracking t JOIN cves c ON c.id = t.cve_id ORDER BY 1")]
        == [("CVE-2026-0001", True, None, True), ("CVE-2026-0002", True, True, None),
            ("CVE-2026-0003", True, None, None)])
    check("cves.first_seen_at = earliest advisory", sql(
        "SELECT bool_and(c.first_seen_at = (SELECT min(a.created_at) FROM advisory_cves ac JOIN advisories a "
        "ON a.id = ac.advisory_id WHERE ac.cve_id = c.id)) FROM cves c WHERE c.cve_id <> 'CVE-2026-0003'").scalar())
    check("migration wrote no history", sql("SELECT count(*) FROM workflow_history").scalar() == 0)
    result = alembic("downgrade", BEFORE)
    check("downgrade (empty history)", result.returncode == 0, result.stderr[-300:])
    # Later migrations place each client status in an advisory of the
    # client's vendors (5f2d8b3e6a1c stops on one that has none): link the
    # client to the vendor and drop the status on CVE 3 (in no advisory).
    sql("INSERT INTO client_vendors (client_id, vendor_id, analysis_enabled, remediation_enabled) "
        "SELECT cl.id, v.id, true, false FROM clients cl, vendors v")
    sql("DELETE FROM client_cve_tracking WHERE cve_id = (SELECT id FROM cves WHERE cve_id = 'CVE-2026-0003')")
    result = alembic("upgrade", "head")
    check("upgrade head again", result.returncode == 0, result.stderr[-300:])
    sql("UPDATE advisory_tracking SET status = 'APPLICABLE' WHERE advisory_id = "
        "(SELECT id FROM advisories WHERE advisory_id = 'MIG-3')")
    result = alembic("downgrade", BEFORE)
    check("downgrade refused while the history has rows, nothing changed", result.returncode != 0
          and "cannot be rebuilt" in result.stderr and sql("SELECT count(*) FROM workflow_history").scalar() == 1,
          result.stderr[-300:])
    for table in ("workflow_history", "client_cve_tracking", "client_vendors", "advisory_tracking",
                  "advisory_cves", "cves", "advisories", "clients", "vendors"):
        sql(f"DELETE FROM {table}")
    sql("DELETE FROM workflow_history")  # the deletes above were recorded too
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "postgres", "-d", "security_monitor", "-f", str(REPO / "deploy/db/collector_role.sql")],
                   check=True, capture_output=True)

    from fastapi.testclient import TestClient

    from app.db.models import CVE, Advisory, AdvisoryCVE, Client, ClientVendor, User, Vendor
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username=ANALYST, password=PASSWORD)
        create_user(db, username=OTHER, password=PASSWORD)
        vendor, lonely = Vendor(name="TestVendor"), Vendor(name="NoClientVendor")
        db.add_all([vendor, lonely])
        db.flush()
        cve1, cve2 = CVE(cve_id=C1), CVE(cve_id=C2)
        a1 = Advisory(advisory_id="TV-1", title="Advisory one", source_url="https://example.com/1",
                      vendor_id=vendor.id, published_at=now, updated_at=now, source_type="html", collected_at=now)
        x = Client(name=f"Fake Client X {MARK}")
        db.add_all([cve1, cve2, a1, x])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=a1.id, cve_id=cve1.id),
            AdvisoryCVE(advisory_id=a1.id, cve_id=cve2.id),
            ClientVendor(client_id=x.id, vendor_id=vendor.id, remediation_notes=f"notes {MARK}"),
        ])
        db.commit()
        A1, X, CVE1, CVE2, LONELY = a1.id, x.id, cve1.id, cve2.id, lonely.id
        users = {u.username: u.id for u in db.query(User)}
        ANALYST_ID, OTHER_ID = users[ANALYST], users[OTHER]

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst = login(ANALYST)

    def history(since: int = 0) -> list[tuple]:
        return [tuple(r) for r in sql(
            "SELECT kind, actor_user_id, actor_name, advisory_id, client_id, cve_id, stage, "
            "old_status, new_status, old_minutes, new_minutes, old_assignee_id, new_assignee_id, "
            "new_starts_at IS NOT NULL, old_starts_at IS NOT NULL FROM workflow_history WHERE id > :s ORDER BY id",
            s=since)]

    def last_id() -> int:
        return sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar()

    def client_dates(cve_id: int) -> tuple:
        return tuple(sql("SELECT first_reviewed_at, scheduled_at, marked_updated_at FROM client_cve_tracking "
                         "WHERE client_id = :c AND cve_id = :v", c=X, v=cve_id).one())

    def advisory_dates() -> tuple:
        return tuple(sql("SELECT status, first_reviewed_at, completed_at FROM advisory_tracking "
                         "WHERE advisory_id = :a", a=A1).one())

    def cve_status(cve, status, is_affected=None, times=None, not_affected=None):
        body = {"advisory_id": A1, "status": status}
        if is_affected is not None:
            body["is_affected"] = is_affected
        if not_affected is not None:
            body["not_affected"] = not_affected
        if times is not None:
            body["time_spent"] = times
        return analyst.put(f"/api/clients/{X}/cves/{cve}/tracking", json=body)

    def item_status(status, planned=None, times=None):
        body = {"status": status} | ({"planned": planned} if planned else {}) | (
            {"time_spent": times} if times else {})
        return analyst.put(f"/api/workflow/{A1}/{X}/status", json=body)

    me = (ANALYST_ID, ANALYST)

    # ------------------------------------------------------------------
    print("Advisory status")
    mark = last_id()
    response = analyst.put(f"/api/advisories/{A1}/tracking", json={"status": "REVIEWING"})
    check("New -> Reviewing: one row, as the login", response.status_code == 200 and history(mark) == [
        ("advisory_status", *me, A1, None, None, None, "NEW", "REVIEWING", None, None, None, None, False, False)],
        f"{response.status_code} {history(mark)}")
    first_reviewed = advisory_dates()[1]
    check("... first_reviewed_at set", first_reviewed is not None)
    mark = last_id()
    analyst.put(f"/api/advisories/{A1}/tracking", json={"status": "REVIEWING"})
    check("same status again: no row", history(mark) == [])
    analyst.put(f"/api/advisories/{A1}/tracking", json={"status": "APPLICABLE"})

    # ------------------------------------------------------------------
    print("Client CVE status, assignment, planned date, time")
    mark = last_id()
    cve_status(C1, None, is_affected=True)
    cve_status(C2, None, not_affected=True)
    check("affected / not affected: one row each", [h[:3] + h[4:6] + h[7:9] for h in history(mark)] == [
        ("client_cve_status", *me, X, CVE1, None, "REVIEWING"),
        ("client_cve_status", *me, X, CVE2, None, "NOT_AFFECTED")], str(history(mark)))
    check("... first_reviewed_at set, nothing else", client_dates(CVE1)[0] is not None
          and client_dates(CVE1)[1:] == (None, None))
    cve_status(C2, None, is_affected=True)

    mark = last_id()
    response = analyst.put(f"/api/assignments/{A1}/{X}/update", json={"assignee_id": OTHER_ID})
    check("assignment: one row, ids only", response.status_code == 204 and history(mark) == [
        ("assignment", *me, A1, X, None, "update", None, None, None, None, None, OTHER_ID, False, False)],
        f"{response.status_code} {history(mark)}")
    mark = last_id()
    analyst.delete(f"/api/assignments/{A1}/{X}/update")
    check("unassigned: old -> NULL", [(h[0], h[11], h[12]) for h in history(mark)] == [
        ("assignment", OTHER_ID, None)])

    tomorrow = (now + timedelta(days=1)).date().isoformat()
    mark = last_id()
    response = item_status("SCHEDULED", planned={"date": tomorrow, "slots": ["08:30"],
                                                 "note": f"note {MARK}"})
    kinds = [(h[0], h[5], h[7], h[8], h[13]) for h in history(mark)]
    check("item Scheduled with a date: a row per CVE + the planned date", response.status_code == 200
          and sorted(kinds, key=str) == sorted([("client_cve_status", CVE1, "REVIEWING", "SCHEDULED", False),
                                                ("client_cve_status", CVE2, "REVIEWING", "SCHEDULED", False),
                                                ("planned_date", None, None, None, True)], key=str),
          f"{response.status_code} {response.text[:200]} {kinds}")
    check("... scheduled_at set", client_dates(CVE1)[1] is not None and client_dates(CVE1)[2] is None)
    mark = last_id()
    analyst.put(f"/api/patch-schedule/{A1}/{X}", json={"date": tomorrow, "slots": ["14:00"]})
    check("planned date moved: old and new dates", [(h[0], h[13], h[14]) for h in history(mark)]
          == [("planned_date", True, True)], str(history(mark)))
    # 08:30-10:30 + 16:00-18:00 -> whole day: same start and end, other
    # slots (migration f3b8d2a6c9e1).
    analyst.put(f"/api/patch-schedule/{A1}/{X}", json={"date": tomorrow, "slots": ["08:30", "16:00"]})
    mark = last_id()
    analyst.put(f"/api/patch-schedule/{A1}/{X}", json={"date": tomorrow, "slots": ["08:30", "10:30", "14:00", "16:00"]})
    slot_rows = [tuple(r) for r in sql(
        "SELECT kind, old_slots, new_slots, old_starts_at = new_starts_at, old_ends_at = new_ends_at "
        "FROM workflow_history WHERE id > :s ORDER BY id", s=mark)]
    check("only the slots changed: still a history row, old / new slots", slot_rows
          == [("planned_date", 9, 15, True, True)], str(slot_rows))

    mark = last_id()
    response = item_status("UPDATED")
    check("Updated without times: 409, no history row (same transaction)", response.status_code == 409
          and history(mark) == [], f"{response.status_code} {history(mark)}")
    response = item_status("UPDATED", times=45)
    rows = history(mark)
    check("Updated with the time: status rows + ONE time row (the item, no CVE) as the login",
          response.status_code == 200
          and ("time", *me, A1, X, None, None, None, None, None, 45, None, None, False, False) in rows
          and sum(1 for r in rows if r[0] == "time") == 1
          and ("client_cve_status", *me, A1, X, CVE1, None, "SCHEDULED", "UPDATED", None, None, None, None,
               False, False) in rows, f"{response.status_code} {rows}")
    check("... auto-completion: a row as system, in the same request",
          ("advisory_status", None, "system", A1, None, None, None, "APPLICABLE", "COMPLETED", None, None, None,
           None, False, False) in rows, str(rows))
    status, reviewed, completed = advisory_dates()
    check("... completed_at set, first_reviewed_at kept", status == "COMPLETED" and completed is not None
          and reviewed == first_reviewed)
    check("... client: marked_updated_at set, scheduled_at kept",
          all(d is not None for d in client_dates(CVE1)))
    mark = last_id()
    analyst.put(f"/api/clients/{X}/cves/{C2}/time-spent", json={"advisory_id": A1, "minutes": 50})
    check("time corrected: old -> new minutes", [(h[0], h[9], h[10]) for h in history(mark)]
          == [("time", 45, 50)])

    mark = last_id()
    cve_status(C1, "REVIEWING")
    rows = history(mark)
    check("back to Reviewing: client row, and the advisory reopened as system",
          ("client_cve_status", *me, A1, X, CVE1, None, "UPDATED", "REVIEWING", None, None, None, None, False,
           False) in rows
          and ("advisory_status", None, "system", A1, None, None, None, "COMPLETED", "APPLICABLE", None, None, None,
               None, False, False) in rows, str(rows))
    check("... CVE 2 back to Reviewing with it (a status reaches every CVE of the advisory): its history row, "
          "and the planned date removed, recorded (old date, no new one)",
          ("client_cve_status", *me, A1, X, CVE2, None, "UPDATED", "REVIEWING", None, None, None, None, False,
           False) in rows
          and sql("SELECT count(*) FROM patch_schedules").scalar() == 0
          and [(h[0], h[13], h[14]) for h in rows if h[0] == "planned_date"] == [("planned_date", False, True)],
          str(rows))
    check("... completed_at, scheduled_at, marked_updated_at cleared; first reviewed kept",
          advisory_dates()[2] is None and client_dates(CVE1)[1:] == (None, None)
          and client_dates(CVE1)[0] is not None and advisory_dates()[1] == first_reviewed)

    # ------------------------------------------------------------------
    print("Other paths")
    mark = last_id()
    sql("UPDATE advisory_tracking SET status = 'REVIEWING' WHERE advisory_id = :a", a=A1)
    check("by hand in the database: db:<login>", [(h[0], h[1], h[2]) for h in history(mark)]
          == [("advisory_status", None, "db:security_monitor")], str(history(mark)))

    sql("UPDATE auto_close_settings SET enabled = true")
    collector = create_engine(url.replace("//security_monitor@", "//security_monitor_collector@"))
    with collector.begin() as connection:
        lonely_id = connection.execute(text(
            "INSERT INTO advisories (vendor_id, advisory_id, title, source_url, source_type, collected_at, "
            "created_at) VALUES (:v, 'NC-1', 'x', 'https://x.invalid', 'test', now(), now()) RETURNING id"),
            {"v": LONELY}).scalar_one()
        connection.execute(text("INSERT INTO advisory_events (advisory_id, event_type, detected_at, "
                                "visible_change) VALUES (:a, 'created', now(), true)"), {"a": lonely_id})
    check("auto-close in the collector's transaction: recorded as system, not a review",
          sql("SELECT actor_name, old_status, new_status FROM workflow_history WHERE advisory_id = :a",
              a=lonely_id).all() == [("system", "NEW", "NOT_APPLICABLE")]
          and sql("SELECT first_reviewed_at FROM advisory_tracking WHERE advisory_id = :a",
                  a=lonely_id).scalar() is None)
    denied = False
    try:
        with collector.begin() as connection:
            connection.execute(text("SELECT count(*) FROM workflow_history"))
    except Exception as exc:  # noqa: BLE001
        denied = "permission denied" in str(exc)
    check("collector role can't read workflow_history", denied)
    collector.dispose()

    sql("UPDATE audit_logs SET created_at = now() - interval '30 days'")
    sql("UPDATE workflow_history SET changed_at = now() - interval '30 days'")
    before = sql("SELECT count(*) FROM workflow_history").scalar()
    result = command("-m", "app.scripts.audit_retention", AUDIT_RETENTION_DAYS="1")
    check("audit retention: audit log emptied, history untouched", result.returncode == 0
          and sql("SELECT count(*) FROM audit_logs WHERE created_at < now() - interval '1 day'").scalar() == 0
          and sql("SELECT count(*) FROM workflow_history").scalar() == before,
          (result.stdout + result.stderr)[-300:])

    mark = last_id()
    response = analyst.delete(f"/api/clients/{X}")
    rows = history(mark)
    check("client deleted: earlier rows stay, deletions recorded as the login", response.status_code == 204
          and sql("SELECT count(*) FROM workflow_history WHERE id <= :m", m=mark).scalar() == before
          and ("client_cve_status", *me, A1, X, CVE2, None, "REVIEWING", None, None, None, None, None, False,
               False) in rows
          and ("time", *me, A1, X, None, None, None, None, 50, None, None, None, False, False) in rows,
          f"{response.status_code} {rows}")

    check("no client value anywhere in the history",
          sql("SELECT count(*) FROM workflow_history h WHERE row_to_json(h)::text LIKE :m",
              m=f"%{MARK}%").scalar() == 0
          and sql("SELECT count(*) FROM workflow_history").scalar() > 0)

    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("All passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
