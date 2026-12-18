"""
Client status per client + advisory + CVE (migration 5f2d8b3e6a1c).

The shared case: CVE X is in advisory A2 (vendor 2) and A3 (vendor 3);
client K1 has both vendors. A change on one advisory never touches the
other:

- migration: each client + CVE status copied to every advisory of the
  client's vendors with the CVE (status, report dates kept; no history
  written); a shared time goes to the oldest advisory only; the dry-run
  script shows the counts beforehand; a row that belongs to no advisory
  stops the migration (nothing changed); downgrade and upgrade again
- advisory page, Review Queue, client page, Workflow (+ dashboard card
  counts): each advisory's own status
- Affected / Not affected / status, audit ("client:advisory:CVE") and
  workflow history (advisory_id)
- time spent asked and recorded per advisory; the pencil per advisory
- completion and auto-reopen per advisory
- Calendar (trial on): planned dates per item; "Cancel schedule" works
  when every CVE is shared, and the other advisory's item keeps its
  status and date
- refusals: no advisory_id (422), a CVE not in the advisory or an
  advisory of a vendor the client doesn't have (404); Delivery / Control
  room read-only (403)

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test), with fake data and throwaway keys only.

    .venv/bin/python tests/test_client_cve_per_advisory.py
"""

import os
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "c3f6b8d1e4a9"
PASSWORD = "correct horse battery staple 42"
ANALYST, DELIVERY, ROOM = "Fake Analyst", "Fake Delivery", "Fake Room"
X, Y, Z = "CVE-2026-50001", "CVE-2026-50002", "CVE-2026-50003"


def main() -> int:
    tmp = temp_dir("per-advisory-")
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

    def python(*args: str) -> tuple[int, str]:
        result = subprocess.run([sys.executable, "-W", "ignore", *args],
                                cwd=REPO, env=os.environ, capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr

    def alembic(*args: str) -> str | None:
        code, output = python("-m", "alembic", *args)
        if code != 0:
            print(output[-2000:])
            return None
        return output

    if alembic("upgrade", BEFORE) is None:
        return 2

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, select, text

    from app.db.models import Advisory, AdvisoryCVE, AdvisoryTracking, AuditLog, Client, ClientVendor, Vendor
    from app.db.session import SessionLocal
    from app.main import app
    from app.services.auth import create_user

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    now = datetime.now(timezone.utc)
    T0 = datetime(2026, 1, 2, tzinfo=timezone.utc)
    T1 = datetime(2026, 1, 5, tzinfo=timezone.utc)

    # ------------------------------------------------------------------
    # Fixture at the revision before (SQL for cves and the client tables:
    # the models have later columns). A3 is created first (lower id) but
    # published later: the oldest advisory is A2.
    with SessionLocal() as db:
        create_user(db, username=ANALYST, password=PASSWORD)
        create_user(db, username=DELIVERY, password=PASSWORD, role="delivery")
        create_user(db, username=ROOM, password=PASSWORD, role="control_room")
        v2, v3 = Vendor(name="Vendor Two"), Vendor(name="Vendor Three")
        db.add_all([v2, v3])
        db.flush()
        cve = {ident: db.execute(text("INSERT INTO cves (cve_id) VALUES (:c) RETURNING id"),
                                 {"c": ident}).scalar_one() for ident in (X, Y, Z)}

        def advisory(vendor, advisory_id, cves, published):
            a = Advisory(vendor_id=vendor.id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                         cvss=7.5, severity="High", published_at=published, updated_at=published,
                         source_url=f"https://example.com/{advisory_id}", source_type="html",
                         collected_at=now)
            db.add(a)
            db.flush()
            for ident in cves:
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cve[ident]))
            # SQL, not the model: the schema here is older than the model.
            db.execute(text("INSERT INTO advisory_tracking (advisory_id, status, created_at, updated_at) "
                            "VALUES (:a, 'APPLICABLE', now(), now())"), {"a": a.id})
            return a

        a3 = advisory(v3, "V3-1", [X, Y], datetime(2026, 9, 1, tzinfo=timezone.utc))
        a2 = advisory(v2, "V2-1", [X], datetime(2026, 8, 1, tzinfo=timezone.utc))
        a2z = advisory(v2, "V2-2", [Z], datetime(2026, 7, 1, tzinfo=timezone.utc))
        k1, k2 = Client(name="Fake Client One"), Client(name="Fake Client Two")
        db.add_all([k1, k2])
        db.flush()
        db.add_all([ClientVendor(client_id=k1.id, vendor_id=v2.id), ClientVendor(client_id=k1.id, vendor_id=v3.id),
                    ClientVendor(client_id=k2.id, vendor_id=v3.id)])
        db.commit()
        A2, A3, A2Z, K1, K2 = a2.id, a3.id, a2z.id, k1.id, k2.id

    def old_status(client_id, ident, affected, status, not_affected=False):
        sql("INSERT INTO client_cve_tracking (client_id, cve_id, is_affected, status, not_affected_at, "
            "first_reviewed_at, marked_updated_at, created_at, updated_at) "
            "VALUES (:c, :v, :a, :s, :n, :t0, :t1, :t0, :t0)",
            c=client_id, v=cve[ident], a=affected, s=status, n=T0 if not_affected else None, t0=T0,
            t1=T1 if status == "UPDATED" else None)

    old_status(K1, X, True, "UPDATED")
    old_status(K1, Y, True, "REVIEWING")
    old_status(K2, X, False, None, not_affected=True)
    sql("INSERT INTO client_item_times (client_id, cve_id, minutes, recorded_by_name, recorded_at) "
        "VALUES (:c, :v, 30, 'someone', :t)", c=K1, v=cve[X], t=T1)
    # The report-date trigger fills these on insert: set them back.
    sql("UPDATE client_cve_tracking SET first_reviewed_at = :t0, "
        "marked_updated_at = CASE WHEN status = 'UPDATED' THEN CAST(:t1 AS timestamptz) END", t0=T0, t1=T1)

    def history_count():
        return sql("SELECT count(*) FROM workflow_history").scalar()

    # ------------------------------------------------------------------
    print("Dry run")
    code, output = python("-m", "app.scripts.client_cve_per_advisory_dry_run")
    lines = {line[10:]: int(line[:8]) for line in output.splitlines() if line[:8].strip().isdigit()}
    check("dry run: counts", code == 0 and lines == {
        "client status rows now": 3,
        "client status rows after the migration": 4,
        "client status rows in 2+ advisories (copied to each)": 1,
        "client status rows in no advisory (the migration stops if > 0)": 0,
        "recorded times (client)": 1,
        "recorded times in 2+ advisories (kept on the oldest only)": 1,
        "recorded times in no advisory (the migration stops if > 0)": 0,
    }, output)
    check("dry run: no names", "Fake" not in output)

    print("Migration")
    history_before = history_count()
    output = alembic("upgrade", "head")
    if output is None:
        return 2
    check("prints counts only", "3 rows -> 4" in output and "1 client times placed, 1 of them in 2+ advisories"
          in output and "Fake" not in output, output)

    def row(client_id, advisory_id, ident):
        return sql("SELECT is_affected, status, not_affected_at IS NOT NULL, first_reviewed_at, marked_updated_at "
                   "FROM client_cve_tracking WHERE client_id = :c AND advisory_id = :a AND cve_id = :v",
                   c=client_id, a=advisory_id, v=cve[ident]).one_or_none()

    check("K1 / X in A2: copied, Updated, report dates kept", row(K1, A2, X) == (True, "UPDATED", False, T0, T1),
          str(row(K1, A2, X)))
    check("K1 / X in A3: Updated, report dates kept", row(K1, A3, X) == (True, "UPDATED", False, T0, T1),
          str(row(K1, A3, X)))
    check("K2 / X: only in A3 (K2 hasn't vendor 2), Not affected", row(K2, A3, X)[:3] == (False, None, True)
          and row(K2, A2, X) is None)
    check("no history written by the migration", history_count() == history_before)

    def times():
        # Per client + advisory: head has one remediation time per item
        # (migration e6b2d9f4a8c1 added up the per-CVE times).
        return {(r[0], r[1]): r[2] for r in sql(
            "SELECT client_id, advisory_id, SUM(minutes) FROM client_item_times WHERE client_id IS NOT NULL "
            "GROUP BY client_id, advisory_id")}

    check("shared time: to the oldest advisory (A2) only", times() == {(K1, A2): 30}, str(times()))

    check("downgrade", alembic("downgrade", BEFORE) is not None)
    check("... one row per client + CVE again", sql("SELECT count(*) FROM client_cve_tracking").scalar() == 3
          and sql("SELECT count(*) FROM client_item_times WHERE advisory_id IS NULL").scalar() == 1)

    # A status the migration can't place: K2 hasn't vendor 2 (Z is only
    # in a vendor 2 advisory).
    old_status(K2, Z, True, "REVIEWING")
    code, output = python("-m", "app.scripts.client_cve_per_advisory_dry_run")
    check("dry run: shows the row with no advisory",
          "       1  client status rows in no advisory (the migration stops if > 0)" in output, output)
    code, output = python("-m", "alembic", "upgrade", "head")
    check("migration stops: 1 status row with no advisory, nothing changed", code != 0
          and "1 client status row(s) and 0 recorded time(s) belong to no advisory" in output
          and sql("SELECT version_num FROM alembic_version").scalar() == BEFORE
          and sql("SELECT count(*) FROM client_cve_tracking").scalar() == 4, output[-500:])
    sql("DELETE FROM client_cve_tracking WHERE client_id = :c AND cve_id = :v", c=K2, v=cve[Z])
    check("upgrade again", alembic("upgrade", "head") is not None)
    history_mark = sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar()
    check("... same result", row(K1, A2, X)[:2] == (True, "UPDATED") and row(K1, A3, X)[:2] == (True, "UPDATED")
          and times() == {(K1, A2): 30}, str(times()))

    # ------------------------------------------------------------------
    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, delivery, room = login(ANALYST), login(DELIVERY), login(ROOM)

    def put(session, client_id, advisory_id, ident, **body):
        return session.put(f"/api/clients/{client_id}/cves/{ident}/tracking",
                           json={"advisory_id": advisory_id, **body})

    def page(advisory_id):
        """Advisory page: (client, CVE) -> status / "NOT_AFFECTED" / None."""
        return {(r["client_id"], r["cve_id"]): ("NOT_AFFECTED" if r["not_affected"] else r["status"])
                for r in analyst.get(f"/api/advisories/{advisory_id}/clients").json()}

    def advisory_status(advisory_id):
        return sql("SELECT status FROM advisory_tracking WHERE advisory_id = :a", a=advisory_id).scalar()

    def last_audit(entity_id):
        with SessionLocal() as db:
            entry = db.scalars(select(AuditLog).where(AuditLog.entity_id == entity_id)
                               .order_by(AuditLog.id.desc())).first()
            return entry and entry.changes

    def last_history():
        return sql("SELECT advisory_id, client_id, cve_id, old_status, new_status FROM workflow_history "
                   "WHERE kind = 'client_cve_status' ORDER BY id DESC LIMIT 1").one()

    def queue():
        response = analyst.get("/api/review-queue/clients", params={"limit": 50, "client_id": K1})
        return {r["advisory"]["id"]: r["client_status"] for r in response.json()["items"]}

    def client_page():
        response = analyst.get(f"/api/clients/{K1}/cves", params={"limit": 50})
        return {(i["advisory_db_id"], i["cve_id"]): i["client_status"] for i in response.json()["items"]}

    def workflow():
        response = analyst.get("/api/workflow/", params={"limit": 50, "client_id": K1})
        return {i["advisory_id"]: i["status"] for i in response.json()["items"] if i["advisory_id"] in (A2, A3)}

    # ------------------------------------------------------------------
    print("Advisory page, status in one advisory")
    check("both advisories start Updated for K1 / X", page(A2)[(K1, X)] == "UPDATED" and page(A3)[(K1, X)] == "UPDATED")
    response = put(analyst, K1, A3, X, status="REVIEWING")
    check("A3 -> Reviewing: 200, advisory_id in the answer", response.status_code == 200
          and response.json()["advisory_id"] == A3, response.text)
    check("A3 shows Reviewing, A2 still Updated", page(A3)[(K1, X)] == "REVIEWING" and page(A2)[(K1, X)] == "UPDATED")
    check("audit: one line for the item, advisory:client (only X changed: Y was Reviewing already)",
          last_audit(f"{A3}:{K1}") == {"status": {"old": "UPDATED", "new": "REVIEWING"}, "cve_count": 1},
          str(last_audit(f"{A3}:{K1}")))
    check("history: advisory_id recorded", last_history() == (A3, K1, cve[X], "UPDATED", "REVIEWING"),
          str(last_history()))
    check("advisory statuses untouched", advisory_status(A2) == "APPLICABLE" and advisory_status(A3) == "APPLICABLE")
    check("Review Queue: A2 Updated, A3 Reviewing", queue() == {A2: "UPDATED", A3: "REVIEWING"}, str(queue()))
    check("client page: each advisory's own status",
          client_page()[(A2, X)] == "UPDATED" and client_page()[(A3, X)] == "REVIEWING", str(client_page()))
    check("Workflow: A2 Updated, A3 Reviewing", workflow() == {A2: "UPDATED", A3: "REVIEWING"}, str(workflow()))

    print("Not affected per advisory")
    put(analyst, K1, A2, X, not_affected=True)
    check("Not affected in A2 only", page(A2)[(K1, X)] == "NOT_AFFECTED" and page(A3)[(K1, X)] == "REVIEWING")
    put(analyst, K1, A2, X, is_affected=True)
    check("Affected again in A2 (Reviewing); A3 unchanged",
          page(A2)[(K1, X)] == "REVIEWING" and page(A3)[(K1, X)] == "REVIEWING")

    print("Time spent per advisory")
    response = put(analyst, K1, A3, X, status="UPDATED")
    items = response.status_code == 409 and response.json()["detail"]["items"]
    check("A3 -> Updated without a time: 409, for A3, nothing recorded there yet",
          bool(items) and items[0]["advisory_id"] == A3 and items[0]["minutes"] is None
          and items[0]["advisory_refs"] == ["V3-1"], str(items))
    check("... nothing saved", page(A3)[(K1, X)] == "REVIEWING")
    check("with the time: 200", put(analyst, K1, A3, X, status="UPDATED", time_spent=20).status_code == 200)
    check("times: A2 30 (migrated), A3 20", times() == {(K1, A2): 30, (K1, A3): 20}, str(times()))
    total = lambda a: analyst.get(f"/api/advisories/{a}/clients/time-spent").json()["total_minutes"]  # noqa: E731
    check("advisory totals: each its own", total(A2) == 30 and total(A3) == 20, f"{total(A2)} {total(A3)}")
    check("A2 still Reviewing", page(A2)[(K1, X)] == "REVIEWING")

    print("Completion and reopen per advisory")
    put(analyst, K1, A3, Y, status="UPDATED", time_spent=10)
    check("A3 all Updated: Completed; A2 (K1 Reviewing) not", advisory_status(A3) == "COMPLETED"
          and advisory_status(A2) == "APPLICABLE", f"{advisory_status(A2)} {advisory_status(A3)}")
    put(analyst, K1, A2, X, status="UPDATED", time_spent=45)
    check("A2 Updated: Completed; A3 still Completed", advisory_status(A2) == "COMPLETED"
          and advisory_status(A3) == "COMPLETED")
    check("A2's time replaced; A3's kept (Y became Updated together with X, so no new time was asked)",
          times() == {(K1, A2): 45, (K1, A3): 20}, str(times()))
    put(analyst, K1, A2, X, status="REVIEWING")
    check("A2 back from Updated: reopened; A3 stays Completed", advisory_status(A2) == "APPLICABLE"
          and advisory_status(A3) == "COMPLETED", f"{advisory_status(A2)} {advisory_status(A3)}")

    print("Workflow item change")
    response = analyst.put(f"/api/workflow/{A2}/{K1}/status", json={"status": "SCHEDULED"})
    check("A2 item -> Scheduled", response.status_code == 200 and workflow()[A2] == "SCHEDULED", response.text)
    check("A3 untouched (Updated, Completed)", workflow()[A3] == "UPDATED" and page(A3)[(K1, X)] == "UPDATED"
          and advisory_status(A3) == "COMPLETED")
    check("dashboard card: 1 Scheduled", analyst.get("/api/workflow/summary").json()["scheduled"] == 1)

    print("Calendar (trial on)")
    os.environ["PATCH_CALENDAR_ENABLED"] = "1"
    day = (date.today() + timedelta(days=3)).isoformat()
    planned = {"date": day, "slots": ["10:30"]}
    analyst.put(f"/api/workflow/{A2}/{K1}/status", json={"status": "REVIEWING"})
    response = analyst.put(f"/api/workflow/{A2}/{K1}/status", json={"status": "SCHEDULED"})
    check("Scheduled without a date: 409 for A2 only", response.status_code == 409
          and response.json()["detail"]["advisory_ids"] == [A2], response.text)
    analyst.put(f"/api/workflow/{A2}/{K1}/status", json={"status": "SCHEDULED", "planned": planned})
    response = analyst.put(f"/api/workflow/{A3}/{K1}/status", json={"status": "SCHEDULED", "planned": planned})
    check("both items Scheduled with a date", response.status_code == 200
          and workflow() == {A2: "SCHEDULED", A3: "SCHEDULED"}, response.text)
    check("A3 reopened (a client went back from Updated)", advisory_status(A3) == "APPLICABLE")
    check("dashboard card: 2 Scheduled", analyst.get("/api/workflow/summary").json()["scheduled"] == 2)

    def events():
        response = analyst.get("/api/patch-schedule/events", params={"start": day, "end": day})
        return {(e["advisory_id"], e["client_id"]): e["status"] for e in response.json()}

    check("Calendar: both items", events() == {(A2, K1): "SCHEDULED", (A3, K1): "SCHEDULED"}, str(events()))
    response = analyst.post(f"/api/patch-schedule/{A2}/{K1}/cancel", json={"reason": "postponed"})
    check("Cancel schedule on A2 (every CVE shared): 204", response.status_code == 204, response.text)
    check("A2 Reviewing, no date; A3 Scheduled with its date", events() == {(A3, K1): "SCHEDULED"}
          and workflow() == {A2: "REVIEWING", A3: "SCHEDULED"}, f"{events()} {workflow()}")
    check("dashboard card: 1 Scheduled", analyst.get("/api/workflow/summary").json()["scheduled"] == 1)
    os.environ.pop("PATCH_CALENDAR_ENABLED")

    print("Time pencil per advisory")
    response = analyst.put(f"/api/clients/{K1}/cves/{X}/time-spent", json={"advisory_id": A3, "minutes": 25})
    check("A3's time corrected, A2's not", response.status_code == 200
          and times() == {(K1, A2): 45, (K1, A3): 25}, str(times()))
    check("audit: advisory:client (one time per item)",
          (last_audit(f"{A3}:{K1}") or {}).get("minutes") == {"old": 20, "new": 25})

    print("Refused")
    check("no advisory_id: 422", analyst.put(f"/api/clients/{K1}/cves/{X}/tracking",
                                            json={"is_affected": True}).status_code == 422)
    check("time pencil without advisory_id: 422", analyst.put(f"/api/clients/{K1}/cves/{X}/time-spent",
                                                             json={"minutes": 5}).status_code == 422)
    check("CVE not in that advisory: 404", put(analyst, K1, A2, Y, is_affected=True).status_code == 404)
    check("advisory of a vendor the client hasn't: 404", put(analyst, K2, A2, X, is_affected=True).status_code == 404)
    for name, session in (("Delivery", delivery), ("Control room", room)):
        check(f"{name}: 403", put(session, K1, A3, X, status="REVIEWING").status_code == 403)
    check("... nothing changed", page(A3)[(K1, X)] == "SCHEDULED" and row(K2, A2, X) is None
          and sql("SELECT count(*) FROM client_cve_tracking WHERE advisory_id = :a AND cve_id = :v",
                  a=A2, v=cve[Y]).scalar() == 0)
    check("every new history row has its advisory", sql(
        "SELECT count(*) FROM workflow_history WHERE kind IN ('client_cve_status', 'time') "
        "AND client_id IS NOT NULL AND advisory_id IS NULL AND id > :m", m=history_mark).scalar() == 0)
    check("advisory A2Z untouched", advisory_status(A2Z) == "APPLICABLE")

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
