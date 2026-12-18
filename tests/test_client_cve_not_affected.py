"""
Client CVE "Not affected" as an explicit decision (migration
c3f6b8d1e4a9, PUT /api/clients/{id}/cves/{cve}/tracking with
not_affected).

- migration: existing rows not marked affected stay Not affected, who /
  when from the workflow history (a removed account: who unknown), else
  updated_at; prints counts only; downgrade and upgrade again
- three states: Not affected (who + when from the session), Affected,
  Not checked; both at once refused (400); a status on a Not affected
  row refused
- audit entry (not_affected old/new) and workflow history row for every
  change; first_reviewed_at set by the decision and kept when unmarked
- roles: Delivery and Control room can't change it (403, nothing saved)
- completion: Not affected (and Not checked) clients don't count
- sorting: Not affected rows last, in the same order otherwise, on the
  advisory page, the client page, the Review Queue "By client" and the
  Workflow page; unmarked, a row moves back up
- filters: NOT_AFFECTED / NOT_CHECKED on the client page, the Review
  Queue and the Workflow page

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test), with fake data and throwaway keys only.

    .venv/bin/python tests/test_client_cve_not_affected.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "a7d2f5c9e3b8"
PASSWORD = "correct horse battery staple 42"
ANALYST, DELIVERY, ROOM = "Fake Analyst", "Fake Delivery", "Fake Room"
C1, C2, C3, C4, C5 = (f"CVE-2026-4000{i}" for i in range(1, 6))


def main() -> int:
    tmp = temp_dir("not-affected-")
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

    def alembic(*args: str) -> str | None:
        result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                                cwd=REPO, env=os.environ, capture_output=True, text=True)
        if result.returncode != 0:
            print(result.stderr[-2000:])
            return None
        return result.stdout

    if alembic("upgrade", BEFORE) is None:
        return 2

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, select, text

    from app.db.models import (
        Advisory, AdvisoryCVE, AdvisoryTracking, AuditLog, Client, ClientVendor, CVE, Vendor,
    )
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

    # ------------------------------------------------------------------
    # Fixture at the revision before (SQL for client_cve_tracking and
    # cves: the models have later columns).
    with SessionLocal() as db:
        analyst = create_user(db, username=ANALYST, password=PASSWORD)
        create_user(db, username=DELIVERY, password=PASSWORD, role="delivery")
        create_user(db, username=ROOM, password=PASSWORD, role="control_room")
        vendor = Vendor(name="NAVendor")
        db.add(vendor)
        db.flush()
        cve = {}
        for ident in (C1, C2, C3, C4, C5):
            cve[ident] = db.execute(text("INSERT INTO cves (cve_id) VALUES (:c) RETURNING id"),
                                    {"c": ident}).scalar_one()

        def advisory(advisory_id, cves, published):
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

        adv1 = advisory("NA-1", [C1, C2], datetime(2026, 9, 1, tzinfo=timezone.utc))
        adv2 = advisory("NA-2", [C3], datetime(2026, 8, 1, tzinfo=timezone.utc))
        adv_old = advisory("NA-OLD", [C4, C5], datetime(2026, 7, 1, tzinfo=timezone.utc))
        clients = [Client(name=f"Fake Client {n}") for n in ("A", "B", "C")]
        db.add_all(clients)
        db.flush()
        for client in clients:
            db.add(ClientVendor(client_id=client.id, vendor_id=vendor.id))
        db.commit()
        A, B, C = (client.id for client in clients)
        ADV1, ADV2, OLD = adv1.id, adv2.id, adv_old.id
        ANALYST_ID = analyst.id

    # Old-style "not affected" rows: one with a history row by the
    # analyst, one by an account that no longer exists.
    def old_row(client_id, ident, actor_id):
        with raw.begin() as c:
            c.execute(text("SELECT set_config('secmon.actor_id', :a, true), "
                           "set_config('secmon.actor_name', 'someone', true)"), {"a": str(actor_id)})
            c.execute(text("INSERT INTO client_cve_tracking (client_id, cve_id, is_affected, status, "
                           "created_at, updated_at) VALUES (:c, :v, false, NULL, :t, :t)"),
                      {"c": client_id, "v": cve[ident], "t": datetime(2026, 1, 2, tzinfo=timezone.utc)})

    old_row(A, C4, ANALYST_ID)
    old_row(A, C5, 99999)

    # ------------------------------------------------------------------
    print("Migration")
    output = alembic("upgrade", "head")
    if output is None:
        return 2
    check("prints counts only", "2 rows kept as Not affected (1 with who, 1 unknown)" in output
          and "Fake" not in output, output)

    def state(client_id, ident):
        return sql("SELECT is_affected, status, not_affected_at IS NOT NULL, not_affected_by_id, "
                   "first_reviewed_at FROM client_cve_tracking WHERE client_id = :c AND cve_id = :v",
                   c=client_id, v=cve[ident]).one()

    history_at = sql("SELECT changed_at FROM workflow_history WHERE client_id = :c AND cve_id = :v",
                     c=A, v=cve[C4]).scalar()
    marked_at = sql("SELECT not_affected_at FROM client_cve_tracking WHERE client_id = :c AND cve_id = :v",
                    c=A, v=cve[C4]).scalar()
    check("old row with history: who + when from it", state(A, C4)[3] == ANALYST_ID and marked_at == history_at,
          str(state(A, C4)))
    check("old row by a removed account: still Not affected, who unknown",
          state(A, C5)[2] is True and state(A, C5)[3] is None, str(state(A, C5)))
    check("downgrade", alembic("downgrade", BEFORE) is not None)
    check("upgrade again", alembic("upgrade", "head") is not None)
    check("... same result", state(A, C4)[2:4] == (True, ANALYST_ID), str(state(A, C4)))

    # ------------------------------------------------------------------
    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst_c, delivery_c, room_c = login(ANALYST), login(DELIVERY), login(ROOM)

    # Each CVE is in one advisory here.
    advisory_of = {C1: ADV1, C2: ADV1, C3: ADV2, C4: OLD, C5: OLD}

    def put(client, client_id, ident, **body):
        return client.put(f"/api/clients/{client_id}/cves/{ident}/tracking",
                          json={"advisory_id": advisory_of[ident], **body})

    def audit_id(client_id, ident):
        return f"{client_id}:{advisory_of[ident]}:{ident}"

    def last_history():
        return sql("SELECT actor_user_id, old_status, new_status FROM workflow_history "
                   "WHERE kind = 'client_cve_status' ORDER BY id DESC LIMIT 1").one()

    def last_audit(entity_id):
        with SessionLocal() as db:
            entry = db.scalars(select(AuditLog).where(AuditLog.entity_id == entity_id)
                               .order_by(AuditLog.id.desc())).first()
            return entry and (entry.username, entry.changes)

    def history_count():
        return sql("SELECT count(*) FROM workflow_history").scalar()

    # ------------------------------------------------------------------
    print("Mark Not affected")
    response = put(analyst_c, A, C1, not_affected=True)
    data = response.json()
    check("200, Not affected, by me, now", response.status_code == 200 and data["not_affected"]
          and data["not_affected_by"] == ANALYST and data["not_affected_at"] and not data["is_affected"]
          and data["status"] is None, str(data))
    check("audit: not_affected false -> true, as me", last_audit(audit_id(A, C1)) == (
        ANALYST, {"not_affected": {"old": False, "new": True}}), str(last_audit(audit_id(A, C1))))
    check("workflow history: -> NOT_AFFECTED, as me", last_history() == (ANALYST_ID, None, "NOT_AFFECTED"),
          str(last_history()))
    check("report: first_reviewed_at set (a decision)", state(A, C1)[4] is not None)
    count = history_count()
    check("again: no change, no history", put(analyst_c, A, C1, not_affected=True).status_code == 200
          and history_count() == count)

    print("Roles")
    for name, client in (("Delivery", delivery_c), ("Control room", room_c)):
        for body in ({"not_affected": True}, {"not_affected": False}, {"is_affected": True}):
            response = put(client, B, C1, **body) if body.get("not_affected") else put(client, A, C1, **body)
            check(f"{name} {body}: 403", response.status_code == 403, str(response.status_code))
    check("... nothing changed", state(A, C1)[:3] == (False, None, True)
          and sql("SELECT count(*) FROM client_cve_tracking WHERE client_id = :c", c=B).scalar() == 0)

    print("Refused")
    check("affected and not affected at once: 400",
          put(analyst_c, A, C2, is_affected=True, not_affected=True).status_code == 400)
    check("a status on a Not affected row: refused", put(analyst_c, A, C1, status="SCHEDULED").status_code == 404
          and state(A, C1)[:3] == (False, None, True))

    # ------------------------------------------------------------------
    print("Sorting")
    put(analyst_c, A, C2, is_affected=True)
    put(analyst_c, B, C1, is_affected=True)
    put(analyst_c, C, C1, not_affected=True)
    put(analyst_c, C, C2, not_affected=True)

    def advisory_rows():
        return [(r["cve_id"], r["client_id"], r["not_affected"])
                for r in analyst_c.get(f"/api/advisories/{ADV1}/clients").json()]

    rows = advisory_rows()
    natural = [(ident, client_id) for ident in (C1, C2) for client_id in (A, B, C)]
    flags = {(C1, A), (C1, C), (C2, C)}
    expected = ([(i, c, False) for i, c in natural if (i, c) not in flags]
                + [(i, c, True) for i, c in natural if (i, c) in flags])
    check("advisory page: Not affected last, order kept within each group", rows == expected, str(rows))
    by = next(r for r in analyst_c.get(f"/api/advisories/{ADV1}/clients").json()
              if r["cve_id"] == C1 and r["client_id"] == A)
    check("advisory page: by whom and when", by["not_affected_by"] == ANALYST and by["not_affected_at"])

    def client_page(client_id, *params):
        response = analyst_c.get(f"/api/clients/{client_id}/cves", params=[("limit", 50), *params])
        assert response.status_code == 200, response.text
        return response.json()["items"]

    items = client_page(A)
    marks = [i["not_affected"] for i in items]
    check("client page: Not affected last", marks == sorted(marks), str([(i["cve_id"], m) for i, m in
                                                                         zip(items, marks)]))
    for sort in ("cve", "status", "published"):
        for order in ("asc", "desc"):
            marks = [i["not_affected"] for i in client_page(A, ("sort", sort), ("order", order))]
            check(f"client page {sort} {order}: Not affected last", marks == sorted(marks), str(marks))
    check("client page filter Not affected", sorted(i["cve_id"] for i in client_page(A, ("status", "NOT_AFFECTED")))
          == [C1, C4, C5])
    check("client page filter Not checked: undecided only",
          [i["cve_id"] for i in client_page(A, ("status", "NOT_CHECKED"))] == [C3])
    check("client page: who", next(i for i in items if i["cve_id"] == C1)["not_affected_by"] == ANALYST
          and next(i for i in items if i["cve_id"] == C5)["not_affected_by"] is None)

    def queue(*params):
        response = analyst_c.get("/api/review-queue/clients", params=[("limit", 50), *params])
        assert response.status_code == 200, response.text
        return [(r["advisory"]["id"], r["client_id"], r["client_status"]) for r in response.json()["items"]]

    rows = queue()
    check("Review Queue: Not affected rows last, newest advisory first otherwise", rows == [
        (ADV1, A, "REVIEWING"), (ADV1, B, "REVIEWING"),
        (ADV1, C, "NOT_AFFECTED"), (OLD, A, "NOT_AFFECTED")], str(rows))
    check("Review Queue filter Not affected",
          queue(("client_status", "NOT_AFFECTED")) == [(ADV1, C, "NOT_AFFECTED"), (OLD, A, "NOT_AFFECTED")])

    def workflow(*params):
        response = analyst_c.get("/api/workflow/", params=[("limit", 200), *params])
        assert response.status_code == 200, response.text
        return [(i["advisory_id"], i["client_id"], i["status"]) for i in response.json()["items"]]

    rows = workflow()
    statuses = [s == "NOT_AFFECTED" for _, _, s in rows]
    check("Workflow: Not affected items listed last", statuses == sorted(statuses) and any(statuses), str(rows))
    check("Workflow: item A / NA-1 is Reviewing (one CVE affected)", (ADV1, A, "REVIEWING") in rows)
    check("Workflow filter Not affected",
          set(workflow(("status", "NOT_AFFECTED"))) == {(ADV1, C, "NOT_AFFECTED"), (OLD, A, "NOT_AFFECTED")})
    check("Workflow Open: no Not affected", all(s != "NOT_AFFECTED" for _, _, s in workflow(("status", "OPEN"))))

    # ------------------------------------------------------------------
    print("Back to Not checked / Affected")
    response = put(analyst_c, A, C1, not_affected=False)
    data = response.json()
    check("unmark: Not checked", response.status_code == 200 and not data["not_affected"]
          and data["not_affected_by"] is None and not data["is_affected"], str(data))
    check("audit: true -> false", last_audit(audit_id(A, C1))[1] == {"not_affected": {"old": True, "new": False}})
    check("history: NOT_AFFECTED -> NOT_CHECKED", last_history() == (ANALYST_ID, "NOT_AFFECTED", "NOT_CHECKED"))
    check("first_reviewed_at kept", state(A, C1)[4] is not None)
    check("advisory page: the row moved back up",
          advisory_rows().index((C1, A, False)) == 0, str(advisory_rows()))
    check("client page: Not checked again",
          C1 in [i["cve_id"] for i in client_page(A, ("status", "NOT_CHECKED"))])
    count = history_count()
    check("unmark again: no change", put(analyst_c, A, C1, not_affected=False).status_code == 200
          and history_count() == count)
    check("unmark Not affected on an Affected row: stays Affected",
          put(analyst_c, A, C2, not_affected=False).json()["is_affected"] is True)

    response = put(analyst_c, C, C1, is_affected=True)
    data = response.json()
    check("Not affected -> Affected: Reviewing, mark cleared", data["is_affected"] and data["status"] == "REVIEWING"
          and not data["not_affected"], str(data))
    check("audit: both changes", last_audit(audit_id(C, C1))[1] == {
        "is_affected": {"old": False, "new": True}, "status": {"old": None, "new": "REVIEWING"},
        "not_affected": {"old": True, "new": False}}, str(last_audit(audit_id(C, C1))))
    check("history: NOT_AFFECTED -> REVIEWING", last_history()[1:] == ("NOT_AFFECTED", "REVIEWING"))
    check("Review Queue: C moved back up", queue()[:3] == [
        (ADV1, A, "REVIEWING"), (ADV1, B, "REVIEWING"), (ADV1, C, "REVIEWING")], str(queue()))

    response = put(analyst_c, C, C1, not_affected=True)
    check("Affected -> Not affected: workflow ends", response.json()["status"] is None
          and state(C, C1)[:3] == (False, None, True))
    response = put(analyst_c, C, C1, is_affected=False)
    check("is_affected false: Not checked (not Not affected)", state(C, C1)[:3] == (False, None, False))

    # ------------------------------------------------------------------
    print("Completion")

    def advisory_status(advisory_id):
        return sql("SELECT status FROM advisory_tracking WHERE advisory_id = :a", a=advisory_id).scalar()

    put(analyst_c, A, C3, is_affected=True)
    put(analyst_c, B, C3, not_affected=True)
    response = put(analyst_c, A, C3, status="UPDATED", time_spent={C3: 15})
    check("only affected client Updated, other Not affected: Completed",
          response.status_code == 200 and advisory_status(ADV2) == "COMPLETED",
          f"{response.status_code} {advisory_status(ADV2)}")
    put(analyst_c, B, C3, not_affected=False)
    check("Not affected -> Not checked: still Completed", advisory_status(ADV2) == "COMPLETED")
    put(analyst_c, B, C3, is_affected=True)
    check("a new affected client reopens it", advisory_status(ADV2) == "APPLICABLE", advisory_status(ADV2))
    put(analyst_c, B, C3, not_affected=True)
    check("that client Not affected: Completed again", advisory_status(ADV2) == "COMPLETED", advisory_status(ADV2))

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
