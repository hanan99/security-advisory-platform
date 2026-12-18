"""
Client work assignments and the Workflow page
(app/services/assignments.py, app/services/workflow.py).

- migration f1c8a3d5b7e9: upgrade, downgrade, upgrade again
- assign to yourself and to others, per stage (review / update);
  "assigned by" is the session's user even if the request says otherwise;
  reassign, unassign; only potentially affected clients; bad stage or
  user refused
- audit entries (CLIENT_ASSIGNMENT) hold ids and the stage only, no client
  values
- everyone sees every assignment; the advisory page and the Review Queue
  show both stages
- Workflow items, statuses and current stage; filters (employee: a user
  matches either stage, "mine", "mine, current stage", "unassigned" =
  nobody on the current stage; client, status, vendor, advisory status);
  the counts and the pages agree
- the dashboard numbers ("In review", "Scheduled", my open items) equal
  the Workflow page's counts with the filters they open it with
- My Workspace: my current-stage items (= the badge), filters, "Show
  done"; changing the status sets every CVE of the item, audited as me,
  and says where the item went ("assigned to Carol" / "Scheduled not
  assigned yet" / "done"); stages are labelled Review / Scheduled (the
  stored values stay review / update)
- a deleted user's assignments become unassigned; the audit history stays
- the users list gives id and name only; every new route needs a login

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_workflow_assignments.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

PASSWORD = "correct horse battery staple 42"
BEFORE = "e7b3c9d1f4a2"
REVISION = "f1c8a3d5b7e9"
CLIENT_NAMES = ("Fake Client One", "Fake Client Two", "Fake Client Three", "Fake Client Four")


def main() -> int:
    tmp = temp_dir("workflow-assign-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                              cwd=REPO, env=os.environ, capture_output=True, text=True)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Migration")
    for args in (("upgrade", BEFORE), ("upgrade", REVISION), ("downgrade", BEFORE), ("upgrade", "head")):
        result = alembic(*args)
        check(f"alembic {' '.join(args)}", result.returncode == 0, result.stderr[-300:])
        if result.returncode != 0:
            return 1
    output = alembic("downgrade", BEFORE)
    check("downgrade prints counts only", "dropped (0 assignments)" in output.stdout + output.stderr)
    alembic("upgrade", "head")

    from fastapi.testclient import TestClient
    from sqlalchemy import select, text

    from app.db.models import (
        Advisory, AdvisoryCVE, AdvisoryTracking, AuditLog, Client, ClientCVETracking,
        ClientVendor, CVE, User, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        for name in ("Alice", "Bob", "Carol"):
            create_user(db, username=name, password=PASSWORD)
        inactive = create_user(db, username="Dora", password=PASSWORD)
        inactive.is_active = False
        acme, other = Vendor(name="Acme"), Vendor(name="Other")
        db.add_all([acme, other])
        db.flush()
        cves = {c: CVE(cve_id=c) for c in ("CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003", "CVE-2026-10004", "CVE-2026-10005")}
        db.add_all(cves.values())
        clients = [Client(name=n) for n in CLIENT_NAMES]
        db.add_all(clients)
        db.flush()

        def advisory(vendor, ident, cve_ids, status=None):
            a = Advisory(vendor_id=vendor.id, advisory_id=ident, title=f"Title {ident}", severity="High",
                         published_at=now, updated_at=now, source_url=f"https://example.com/{ident}",
                         source_type="html", collected_at=now)
            db.add(a)
            db.flush()
            for c in cve_ids:
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cves[c].id))
            if status:
                db.add(AdvisoryTracking(advisory_id=a.id, status=status))
            return a

        # Acme clients: One, Two, Three. Four has only "Other".
        for c in clients[:3]:
            db.add(ClientVendor(client_id=c.id, vendor_id=acme.id, analysis_enabled=True, remediation_enabled=True))
        db.add(ClientVendor(client_id=clients[3].id, vendor_id=other.id, analysis_enabled=True, remediation_enabled=True))
        adv_r = advisory(acme, "ACME-R", ["CVE-2026-10001", "CVE-2026-10002"], "REVIEWING")
        adv_n = advisory(acme, "ACME-N", ["CVE-2026-10003"])  # NEW
        adv_o = advisory(other, "OTHER-1", ["CVE-2026-10004"])  # NEW, nobody touched
        # Not applicable: no client work, even with a client status on it.
        adv_x = advisory(acme, "ACME-X", ["CVE-2026-10005"], "NOT_APPLICABLE")
        db.flush()

        # Each CVE is in one advisory here: the status goes to that one.
        advisory_of = {"CVE-2026-10001": adv_r, "CVE-2026-10002": adv_r, "CVE-2026-10003": adv_n,
                       "CVE-2026-10004": adv_o, "CVE-2026-10005": adv_x}

        def track(client, cve, status, affected=True):
            db.add(ClientCVETracking(client_id=client.id, advisory_id=advisory_of[cve].id, cve_id=cves[cve].id,
                                     is_affected=affected, status=status if affected else None,
                                     reviewed_at=now, not_affected_at=None if affected else now))

        one, two, three, four = clients
        track(one, "CVE-2026-10001", "REVIEWING")
        track(one, "CVE-2026-10002", "SCHEDULED")       # ACME-R/One: Reviewing (least)
        track(two, "CVE-2026-10001", "SCHEDULED")
        track(two, "CVE-2026-10002", "UPDATED")         # ACME-R/Two: Scheduled
        # ACME-R/Three: nothing tracked -> Not checked (ACME-R is Reviewing)
        track(two, "CVE-2026-10003", "UPDATED")         # ACME-N/Two: Updated
        track(three, "CVE-2026-10003", None, affected=False)  # ACME-N/Three: Not affected
        track(one, "CVE-2026-10005", "REVIEWING")       # ACME-X/One: Not applicable advisory
        db.commit()
        ids = {u.username: u.id for u in db.scalars(select(User))}
        R, N, O, X = adv_r.id, adv_n.id, adv_o.id, adv_x.id
        C1, C2, C3, C4 = one.id, two.id, three.id, four.id

    def login(name: str) -> TestClient:
        client = TestClient(app)
        response = client.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                               follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return client

    alice, bob, carol, anonymous = login("Alice"), login("Bob"), login("Carol"), TestClient(app)

    def assign(as_client, a, c, stage, who, **extra):
        return as_client.put(f"/api/assignments/{a}/{c}/{stage}", json={"assignee_id": ids[who], **extra})

    def stored(a, c, stage):
        with engine.connect() as conn:
            return conn.execute(text(
                "SELECT assignee_id, assigned_by_id FROM client_assignments "
                "WHERE advisory_id=:a AND client_id=:c AND stage=:s"), {"a": a, "c": c, "s": stage}).one_or_none()

    # ------------------------------------------------------------------
    print("Assign, reassign, unassign")
    response = assign(alice, R, C1, "review", "Alice", assigned_by_id=ids["Carol"], assigned_by="Carol")
    check("assign to yourself", response.status_code == 204, str(response.status_code))
    check("... assigned by = the session's user (sent value ignored)",
          stored(R, C1, "review") == (ids["Alice"], ids["Alice"]), str(stored(R, C1, "review")))
    response = assign(alice, R, C2, "update", "Bob")
    check("assign to someone else (update stage)", response.status_code == 204 and
          stored(R, C2, "update") == (ids["Bob"], ids["Alice"]), str(stored(R, C2, "update")))
    response = assign(carol, R, C2, "review", "Carol")
    check("a second person on the other stage of the same item", stored(R, C2, "review") == (ids["Carol"], ids["Carol"]))
    response = assign(carol, R, C1, "review", "Bob")
    check("reassign: new assignee, assigned by the reassigner",
          stored(R, C1, "review") == (ids["Bob"], ids["Carol"]), str(stored(R, C1, "review")))
    check("not a potentially affected client: 404", assign(alice, R, C4, "review", "Alice").status_code == 404)
    check("unknown advisory: 404", assign(alice, 999999, C1, "review", "Alice").status_code == 404)
    check("bad stage: 400", assign(alice, R, C1, "fix", "Alice").status_code == 400)
    check("inactive user can't be assigned: 400", assign(alice, R, C1, "review", "Dora").status_code == 400)
    response = assign(bob, N, C1, "review", "Bob")
    check("assign a client not marked affected (check it)", response.status_code == 204)
    response = alice.delete(f"/api/assignments/{N}/{C1}/review")
    check("unassign", response.status_code == 204 and stored(N, C1, "review") is None)
    check("unassign when nobody: 404", alice.delete(f"/api/assignments/{N}/{C1}/review").status_code == 404)
    assign(bob, N, C1, "review", "Bob")

    print("Audit")
    with SessionLocal() as db:
        entries = db.scalars(select(AuditLog).where(AuditLog.entity_type == "CLIENT_ASSIGNMENT")
                             .order_by(AuditLog.id)).all()
        actions = [(e.action, e.user_id) for e in entries]
        changes = [e.changes for e in entries]
    check("every change audited, by the session's user",
          actions == [("ASSIGN", ids["Alice"]), ("ASSIGN", ids["Alice"]), ("ASSIGN", ids["Carol"]),
                      ("REASSIGN", ids["Carol"]), ("ASSIGN", ids["Bob"]), ("UNASSIGN", ids["Alice"]),
                      ("ASSIGN", ids["Bob"])], str(actions))
    check("reassign entry: old and new assignee ids",
          changes[3]["assignee_id"] == {"old": ids["Alice"], "new": ids["Bob"]} and changes[3]["stage"] == "review",
          str(changes[3]))
    allowed = {"advisory_id", "client_id", "stage", "assignee_id"}
    check("entries hold ids and the stage only", all(set(c) <= allowed for c in changes), str(changes[0]))
    check("no client value in any entry", not any(n in str(changes) for n in CLIENT_NAMES))

    # ------------------------------------------------------------------
    print("Everyone sees every assignment")
    rows = carol.get(f"/api/advisories/{R}/clients").json()
    c1 = next(r for r in rows if r["client_id"] == C1)
    check("advisory page: review stage (Bob, by Carol)",
          c1["review"]["assignee"] == "Bob" and c1["review"]["assigned_by"] == "Carol", str(c1["review"]))
    c2 = next(r for r in rows if r["client_id"] == C2)
    check("advisory page: both stages of one client",
          c2["review"]["assignee"] == "Carol" and c2["update"]["assignee"] == "Bob")
    queue = alice.get("/api/review-queue/clients").json()["items"]
    q2 = next((r for r in queue if r["client_id"] == C2 and r["advisory"]["id"] == R), None)
    check("Review Queue 'By client': both stages", q2 and q2["review"]["assignee"] == "Carol"
          and q2["update"]["assignee"] == "Bob", str(q2 and (q2["review"], q2["update"])))

    # ------------------------------------------------------------------
    print("Workflow page")

    def wf(client, **params):
        response = client.get("/api/workflow/", params={"limit": 200, **params})
        assert response.status_code == 200, response.text
        data = response.json()
        return {(i["advisory_id"], i["client_id"]): i for i in data["items"]}, data["total"], data["advisories"]

    items, total, advisories = wf(alice)
    # ACME-N/Three (Not affected) is listed last.
    expected = {(R, C1): ("REVIEWING", "review"), (R, C2): ("SCHEDULED", "update"),
                (R, C3): ("NOT_CHECKED", "review"), (N, C2): ("UPDATED", None),
                (N, C1): ("NOT_CHECKED", "review"), (N, C3): ("NOT_AFFECTED", None)}
    got = {k: (v["status"], v["stage"]) for k, v in items.items()}
    check("items: assigned, tracked, or advisory in review; status and stage", got == expected, str(got))
    check("untouched advisory (OTHER-1) not an item", all(k[0] != O for k in items))
    check("Not applicable advisory (ACME-X): no items, even with a client status", all(k[0] != X for k in items))
    check("Not affected items listed last", list(items)[-1] == (N, C3), str(list(items)))
    check("counts: items and advisories", total == 6 and advisories == 2, f"{total} {advisories}")
    check("client name decrypted", items[(R, C1)]["client_name"] == "Fake Client One")
    check("CVEs of the advisory", items[(R, C1)]["cves"] == ["CVE-2026-10001", "CVE-2026-10002"])

    def keys(client, **params):
        return set(wf(client, **params)[0])

    check("open = not checked, reviewing, scheduled",
          keys(alice, status="OPEN") == {(R, C1), (R, C2), (R, C3), (N, C1)})
    check("employee Bob: either stage", keys(alice, employee=str(ids["Bob"])) == {(R, C1), (R, C2), (N, C1)})
    check("mine (Bob): either stage", keys(bob, employee="mine") == {(R, C1), (R, C2), (N, C1)})
    check("mine, current stage (Bob): review of R/C1 and N/C1, update of R/C2",
          keys(bob, employee="mine_now") == {(R, C1), (R, C2), (N, C1)})
    check("mine, current stage (Carol): nothing (her R/C2 review is past)", keys(carol, employee="mine_now") == set())
    check("unassigned: nobody on the current stage", keys(alice, employee="unassigned") == {(R, C3)})
    check("client filter", keys(alice, client_id=C2) == {(R, C2), (N, C2)})
    check("status filter", keys(alice, status="UPDATED") == {(N, C2)})
    check("'Not affected' status filter", keys(alice, status="NOT_AFFECTED") == {(N, C3)})
    check("employee 'assigned': someone on the current stage",
          keys(alice, employee="assigned") == {(R, C1), (R, C2), (N, C1)})
    check("vendor filter", keys(alice, vendor="acme") == set(expected) and keys(alice, vendor="Other") == set())
    check("advisory status filter", keys(alice, advisory_status="NEW") == {(N, C1), (N, C2), (N, C3)})
    check("Not applicable never listed", keys(alice, advisory_status="NOT_APPLICABLE") == set())
    pages = [wf(alice, limit=2, offset=o)[0] for o in (0, 2, 4)]
    check("pages: no overlap, together the whole list",
          set().union(*map(set, pages)) == set(expected) and sum(map(len, pages)) == 6)
    grouped = alice.get("/api/workflow/", params={"group": "employee", "limit": 200}).json()["items"]
    current = [(i["review"]["assignee"] if i["stage"] == "review" else i["update"]["assignee"] if i["stage"] == "update"
                else (i["update"]["assignee"] or i["review"]["assignee"])) for i in grouped]
    named = [n for n in current if n]
    check("grouped by employee: by name, unassigned last", named == sorted(named, key=str.lower)
          and all(n is None for n in current[len(named):]), str(current))
    check("bad filter: 400", alice.get("/api/workflow/", params={"status": "BOGUS"}).status_code == 400)

    print("Dashboard numbers = the Workflow page they open")
    summary = bob.get("/api/workflow/summary").json()
    check("In review = items Reviewing (not ACME-X: Not applicable)",
          summary["in_review"] == wf(bob, status="REVIEWING")[1] == 1)
    check("Scheduled = items Scheduled", summary["scheduled"] == wf(bob, status="SCHEDULED")[1] == 1)
    check("my open items = mine, current stage, open",
          summary["my_open"] == wf(bob, employee="mine_now", status="OPEN")[1] == 3, str(summary["my_open"]))
    check("work in progress = everyone's open items someone is on (= employee 'assigned', open)",
          summary["work_total"] == wf(carol, employee="assigned", status="OPEN")[1] == 3, str(summary["work_total"]))
    check("work in progress: the same for every user (Carol sees Bob's items)",
          carol.get("/api/workflow/summary").json()["work_total"] == summary["work_total"])
    check("work in progress: newest assignment first",
          [(i["advisory_id"], i["client_id"]) for i in summary["latest_work"]][0] == (N, C1)
          and len(summary["latest_work"]) == 3)
    assign(alice, X, C1, "review", "Alice")
    check("Not applicable advisory: not in my workspace nor my badge",
          alice.get("/api/workflow/mine").json()["total"] == 0
          and alice.get("/api/workflow/summary").json()["my_open"] == 0)
    alice.delete(f"/api/assignments/{X}/{C1}/review")

    # ------------------------------------------------------------------
    print("My Workspace")

    def ws(client, **params):
        response = client.get("/api/workflow/mine", params={"limit": 200, **params})
        assert response.status_code == 200, response.text
        data = response.json()
        return [(i["advisory_id"], i["client_id"]) for i in data["items"]], data["total"]

    def set_status(client, a, c, value):
        response = client.put(f"/api/workflow/{a}/{c}/status", json={"status": value})
        detail = response.json().get("detail") if response.status_code == 409 else None
        if isinstance(detail, dict) and detail.get("code") == "time_spent_required":
            # As the dashboard does: send again with the time spent
            # (tests/test_item_time.py tests the rule itself).
            times = 30  # one remediation time for the item
            response = client.put(f"/api/workflow/{a}/{c}/status", json={"status": value, "time_spent": times})
        return response

    def cve_statuses(a, c):
        with engine.connect() as conn:
            return dict(conn.execute(text(
                "SELECT cves.cve_id, ct.status FROM advisory_cves ac JOIN cves ON cves.id = ac.cve_id "
                "LEFT JOIN client_cve_tracking ct ON ct.cve_id = ac.cve_id AND ct.client_id = :c "
                "AND ct.advisory_id = ac.advisory_id "
                "WHERE ac.advisory_id = :a"), {"a": a, "c": c}).all())

    def tracking_audits():
        with engine.connect() as conn:
            return conn.execute(text(
                "SELECT count(*) FROM audit_logs WHERE entity_type = 'CLIENT_ITEM_STATUS' AND user_id = :u"),
                {"u": ids["Bob"]}).scalar()

    order, total = ws(bob)
    check("my items: current stage only, newest assignment first",
          order == [(N, C1), (R, C1), (R, C2)] and total == 3, str(order))
    check("= the sidebar badge (my open items)", total == bob.get("/api/workflow/summary").json()["my_open"])
    check("stage filter", ws(bob, stage="update")[0] == [(R, C2)])
    check("client filter", set(ws(bob, client_id=C1)[0]) == {(R, C1), (N, C1)})
    check("status filter", ws(bob, status="SCHEDULED")[0] == [(R, C2)])
    check("someone else's workspace is theirs", ws(carol)[0] == [])

    audits_before = tracking_audits()
    response = set_status(bob, R, C1, "SCHEDULED")
    data = response.json()
    check("Reviewing -> Scheduled: 'Scheduled not assigned yet'",
          response.status_code == 200 and data["stage"] == "update" and not data["still_mine"]
          and data["message"] == "Moved to Scheduled; Scheduled not assigned yet.", str(data))
    check("... every CVE of the advisory for that client",
          cve_statuses(R, C1) == {"CVE-2026-10001": "SCHEDULED", "CVE-2026-10002": "SCHEDULED"}, str(cve_statuses(R, C1)))
    check("... audited as me: ONE line for the change (CLIENT_ITEM_STATUS)", tracking_audits() == audits_before + 1)
    check("... it left my workspace", (R, C1) not in ws(bob)[0])

    response = set_status(bob, N, C1, "REVIEWING")
    data = response.json()
    check("Not checked -> Reviewing: marked affected; still my review",
          data["still_mine"] and data["stage"] == "review" and cve_statuses(N, C1) == {"CVE-2026-10003": "REVIEWING"},
          str(data))
    assign(alice, N, C1, "update", "Carol")
    data = set_status(bob, N, C1, "SCHEDULED").json()
    check("-> Scheduled: assigned to Carol", data["message"] == "Moved to Scheduled; assigned to Carol."
          and not data["still_mine"], str(data))
    check("... now in Carol's workspace", (N, C1) in ws(carol)[0])

    data = set_status(bob, R, C2, "UPDATED").json()
    check("Scheduled -> Updated: done", data["stage"] is None and data["message"] == "Marked Updated: done.", str(data))
    check("finished items hidden by default", ws(bob)[0] == [])
    # 'Show done': also the items where MY stage is finished -- Review
    # once the client status is past Reviewing, Scheduled once Updated.
    # ACME-N/Three is Not affected: with Bob on its review, a finished
    # Review of his.
    assign(alice, N, C3, "review", "Bob")

    def done(client, **params):
        response = client.get("/api/workflow/mine", params={"limit": 200, "show_done": "true", **params})
        assert response.status_code == 200, response.text
        return [((i["advisory_id"], i["client_id"]), i["done_stage"], i["status"],
                 i["update"]["assignee"] if i["stage"] == "update" else None, i["moved_on_at"] is not None)
                for i in response.json()["items"]]

    rows = done(bob)
    check("'Show done': my finished stages, newest move first", rows == [
        ((R, C2), "update", "UPDATED", None, True),       # Done: Scheduled, finished
        ((N, C1), "review", "SCHEDULED", "Carol", True),  # Done: Review, now with Carol
        ((R, C1), "review", "SCHEDULED", None, True),      # Done: Review, Scheduled not assigned
        ((N, C3), "review", "NOT_AFFECTED", None, True),  # Done: Review, Not affected
    ], str(rows))
    check("'Show done' stage filter = my stage",
          [r[0] for r in done(bob, stage="update")] == [(R, C2)]
          and [r[0] for r in done(bob, stage="review")] == [(N, C1), (R, C1), (N, C3)])
    check("'Show done' status filter", [r[0] for r in done(bob, status="SCHEDULED")] == [(N, C1), (R, C1)])
    check("'Show done' client filter", [r[0] for r in done(bob, client_id=C1)] == [(N, C1), (R, C1)])
    check("'Show done': Not affected filter", [r[0] for r in done(bob, status="NOT_AFFECTED")] == [(N, C3)])
    check("'Not affected' without Show done: 400",
          bob.get("/api/workflow/mine", params={"status": "NOT_AFFECTED"}).status_code == 400)
    # Carol: ACME-N/One is her current (Scheduled) stage -> an open row;
    # her Review of ACME-R/Two is finished (Updated).
    check("Carol: her current stage open, her finished Review done",
          [(r[0], r[1]) for r in done(carol)] == [((N, C1), None), ((R, C2), "review")], str(done(carol)))
    # An open item of Bob's comes first, as an open row.
    assign(alice, R, C3, "review", "Bob")
    rows = done(bob)
    check("'Show done': open items first, then the finished ones",
          [r[0] for r in rows] == [(R, C3), (R, C2), (N, C1), (R, C1), (N, C3)] and rows[0][1] is None, str(rows))
    check("Show done off and the badge: open items only, as before",
          ws(bob)[0] == [(R, C3)] and bob.get("/api/workflow/summary").json()["my_open"] == 1)
    alice.delete(f"/api/assignments/{R}/{C3}/review")
    alice.delete(f"/api/assignments/{N}/{C3}/review")
    check("badge = workspace count afterwards", bob.get("/api/workflow/summary").json()["my_open"] == ws(bob)[1] == 0)
    check("bad status: 400", set_status(bob, R, C3, "DONE").status_code == 400)
    check("not a potentially affected client: 404", set_status(bob, R, C4, "REVIEWING").status_code == 404)
    with SessionLocal() as db:
        tracking_changes = [e.changes for e in db.scalars(select(AuditLog).where(
            AuditLog.entity_type == "CLIENT_CVE_TRACKING"))]
    check("status audit entries: no client values", not any(n in str(tracking_changes) for n in CLIENT_NAMES))
    options = [o["name"] for o in alice.get("/api/workflow/clients").json()]
    check("client filter options: clients with items, by name", options == sorted(options) and "Fake Client Four" not in options,
          str(options))

    # ------------------------------------------------------------------
    print("Deleted user")
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM user_sessions WHERE user_id = :u"), {"u": ids["Bob"]})
        conn.execute(text("DELETE FROM users WHERE id = :u"), {"u": ids["Bob"]})
    check("their assignments are unassigned", stored(R, C1, "review") == (None, ids["Carol"])
          and stored(R, C2, "update") == (None, ids["Alice"]))
    check("... and show up as unassigned (nobody on the current stage)",
          keys(alice, employee="unassigned") == {(R, C1), (R, C3)}, str(keys(alice, employee="unassigned")))
    with SessionLocal() as db:
        history = db.scalar(select(AuditLog.id).where(AuditLog.entity_type == "CLIENT_ASSIGNMENT").limit(1))
    check("the audit history stays", history is not None)
    rows = alice.get(f"/api/advisories/{N}/clients").json()
    n1 = next(r for r in rows if r["client_id"] == C1)
    check("an assigner who was deleted shows as 'former user'",
          n1["review"]["assignee"] is None and n1["review"]["assigned_by"] == "former user", str(n1["review"]))

    # ------------------------------------------------------------------
    print("Users list and login")
    users = alice.get("/api/users/").json()
    check("users list: id and name only, active users",
          users == [{"id": ids["Alice"], "name": "Alice"}, {"id": ids["Carol"], "name": "Carol"}], str(users))
    for method, path in (("GET", "/api/users/"), ("GET", "/api/workflow/"), ("GET", "/api/workflow/summary"),
                         ("GET", "/api/workflow/mine"), ("GET", "/api/workflow/clients"),
                         ("PUT", f"/api/workflow/{R}/{C3}/status"),
                         ("PUT", f"/api/assignments/{R}/{C3}/review"), ("DELETE", f"/api/assignments/{R}/{C3}/review")):
        body = {"status": "REVIEWING"} if path.endswith("/status") else {"assignee_id": ids["Alice"]}
        response = anonymous.request(method, path, json=body if method == "PUT" else None)
        check(f"{method} {path} without session: 401", response.status_code == 401, str(response.status_code))
    check("nothing assigned by them", stored(R, C3, "review") is None)

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_workflow_assignments() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
