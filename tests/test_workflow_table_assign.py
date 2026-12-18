"""
Workflow page: assigning in the table and the CVEs column
(dashboard/dashboard/states/workflow_page.py, pages/workflow_page.py,
components/version_note.py cve_note_list).

The page's handlers run for real against the API in-process (a throwaway
PostgreSQL instance, fake data only), with the dashboard's HTTP client
pointed at the app:

- the dropdowns list the assignable users (CVE and Delivery), never
  Control room, plus "Unassigned"
- assign / reassign / unassign a stage from the table: same API as the
  advisory page (who/when from the session, audit entry, workflow
  history), the row shows it at once, then a quiet reload and the
  sidebar badge
- the same person again does nothing; a Control room id is never sent
- Delivery and Control room: refused by the API ("Your account is
  read-only."), the row goes back, nothing saved
- the components: CVE users get the dropdowns (clicks stopped), read-only
  users the names; the CVEs cell (Workflow and My Workspace): each CVE once
  one per line with an icon-only note button after it, collapsed (first 3,
  then "+N more" on a 4th line) and expanded (all, "Show less")

    .venv/bin/python tests/test_workflow_table_assign.py
"""

import asyncio
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
CVE_COUNT = 15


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
    sys.path.insert(0, str(REPO / "dashboard"))

    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    import httpx
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.db.models import CVE, Advisory, AdvisoryCVE, Client, ClientVendor, Vendor
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user
    from app.services.roles import ROLE_CONTROL_ROOM, ROLE_DELIVERY

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    from dashboard.states import work, workflow_page as wp
    from dashboard.states.work import SidebarWorkState, UNASSIGNED
    from dashboard.states.workflow_page import WorkflowState, WorkListMixin, work_item
    from dashboard.utils import SESSION_COOKIE_NAME, _raise_read_only

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    names = {"Fake Analyst": "cve", "Fake Second": "cve", "Fake Delivery": ROLE_DELIVERY,
             "Fake Control": ROLE_CONTROL_ROOM}
    with SessionLocal() as db:
        ids = {name: create_user(db, username=name, password=PASSWORD, role=role).id
               for name, role in names.items()}
        vendor = Vendor(name="Fake Workflow Vendor")
        db.add(vendor)
        db.flush()
        advisory = Advisory(vendor_id=vendor.id, advisory_id="WF-A", title="Workflow test", cvss=7.0,
                            severity="High", published_at=now - timedelta(days=1), updated_at=now,
                            source_url="https://example.com/wf", source_type="html", collected_at=now)
        db.add(advisory)
        db.flush()
        for i in range(CVE_COUNT):
            cve = CVE(cve_id=f"CVE-2026-7{i:04d}")
            db.add(cve)
            db.flush()
            db.add(AdvisoryCVE(advisory_id=advisory.id, cve_id=cve.id))
        client = Client(name="Fake Workflow Client")
        db.add(client)
        db.flush()
        db.add(ClientVendor(client_id=client.id, vendor_id=vendor.id, analysis_enabled=True,
                            remediation_enabled=True))
        db.commit()
        adv_id, client_id = advisory.id, client.id

    def login(name: str) -> TestClient:
        session = TestClient(app)
        r = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                         follow_redirects=False)
        assert r.status_code == 303, r.status_code
        return session

    sessions = {name: login(name) for name in names}
    analyst = sessions["Fake Analyst"]
    current = {"user": "Fake Analyst"}
    calls: list[str] = []

    def fake_api_client(*, state, timeout: float = 10.0):
        token = sessions[current["user"]].cookies.get(SESSION_COOKIE_NAME)

        async def count(request):
            calls.append(f"{request.method} {request.url.path}")

        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), timeout=timeout,
                                 headers={"Cookie": f"{SESSION_COOKIE_NAME}={token}"},
                                 event_hooks={"request": [count], "response": [_raise_read_only]})

    work.api_client = fake_api_client
    wp.api_client = fake_api_client

    print("Users in the dropdowns")
    users = SimpleNamespace(users=[])
    asyncio.run(work.UsersState.load_users.fn(users))
    listed = {u["name"] for u in users.users}
    check("CVE and Delivery listed, Control room never",
          listed == {"Fake Analyst", "Fake Second", "Fake Delivery"}, str(listed))
    r = analyst.put(f"/api/assignments/{adv_id}/{client_id}/review", json={"assignee_id": ids["Fake Control"]})
    check("the API refuses a Control room assignee (400)", r.status_code == 400, str(r.status_code))

    # The item is in play once its advisory is Reviewing.
    assert analyst.put(f"/api/advisories/{adv_id}/tracking", json={"status": "REVIEWING"}).status_code == 200

    def items() -> list[dict]:
        data = analyst.get("/api/workflow/", params={"employee": "all"}).json()
        return [work_item(i) for i in data["items"] if i["advisory_id"] == adv_id]

    class Fake:
        """WorkflowState's fields and helpers the handlers use."""
        _item = WorkListMixin.__dict__["_item"]
        _set_item = WorkflowState.__dict__["_set_item"]

        def __init__(self, rows):
            self.items = rows
            self.error = ""
            self.notice = ""
            self.cves_open = []

        async def get_state(self, cls):
            assert cls is work.UsersState
            return users

    def assign(state, stage, value):
        return asyncio.run(WorkflowState.assign.fn(state, adv_id, client_id, stage, value))

    def assignee(stage: str):
        return sql("SELECT assignee_id FROM client_assignments WHERE advisory_id = :a AND client_id = :c "
                   "AND stage = :s", a=adv_id, c=client_id, s=stage).scalar()

    def counts() -> tuple[int, int]:
        return (sql("SELECT count(*) FROM audit_logs WHERE entity_type = 'CLIENT_ASSIGNMENT'").scalar(),
                sql("SELECT count(*) FROM workflow_history WHERE kind = 'assignment'").scalar())

    print("Assign from the table")
    rows = items()
    check("the item is listed, nobody assigned", len(rows) == 1 and rows[0]["review_id"] == UNASSIGNED, str(rows))
    state = Fake(rows)
    before = counts()
    second = str(ids["Fake Second"])
    result = assign(state, "review", second)
    check("Review assigned (same API as the advisory page)", assignee("review") == ids["Fake Second"])
    check("assigned by the session's user",
          sql("SELECT assigned_by_id FROM client_assignments WHERE advisory_id = :a AND stage = 'review'",
              a=adv_id).scalar() == ids["Fake Analyst"])
    check("audit entry and workflow history row", counts() == (before[0] + 1, before[1] + 1),
          f"{before} -> {counts()}")
    check("the row shows it at once",
          state.items[0]["review_id"] == second and state.items[0]["review_name"] == "Fake Second")
    check("then a quiet reload and the sidebar badge",
          result == [WorkflowState.refresh_items, SidebarWorkState.load_summary], str(result))
    check("notice says what happened", "Review assigned to Fake Second" in state.notice, state.notice)
    mine = sessions["Fake Second"].get("/api/workflow/summary").json().get("my_open")
    check("the assignee's My Workspace badge counts it", mine == 1, str(mine))
    reloaded = items()[0]
    check("the reloaded row agrees (name and 'by Fake Analyst')",
          reloaded["review_name"] == "Fake Second" and reloaded["review_note"].startswith("by Fake Analyst"),
          str(reloaded))

    state = Fake([reloaded])
    calls.clear()
    check("the same person again does nothing",
          assign(state, "review", second) is None and calls == [], str(calls))
    assign(state, "review", str(ids["Fake Control"]))
    check("a Control room id is never sent", calls == [] and assignee("review") == ids["Fake Second"])

    assign(state, "update", str(ids["Fake Delivery"]))
    check("Scheduled assigned to a Delivery user", assignee("update") == ids["Fake Delivery"])
    assign(state, "review", str(ids["Fake Analyst"]))
    check("reassigned", assignee("review") == ids["Fake Analyst"])

    print("Unassign from the table")
    state = Fake(items())
    before = counts()
    result = assign(state, "update", UNASSIGNED)
    check("Scheduled unassigned", assignee("update") is None)
    check("row shows Unassigned at once",
          state.items[0]["update_id"] == UNASSIGNED and state.items[0]["update_name"] == "")
    check("audit entry and workflow history row", counts() == (before[0] + 1, before[1] + 1))
    check("notice", "Scheduled unassigned" in state.notice, state.notice)

    print("Roles")
    for user in ("Fake Delivery", "Fake Control"):
        current["user"] = user
        state = Fake(items())
        before = counts()
        assign(state, "update", second)
        check(f"{user}: refused, row back, nothing saved",
              state.error == "Couldn't save the assignment: Your account is read-only."
              and state.items[0]["update_id"] == UNASSIGNED and assignee("update") is None
              and counts() == before, state.error)
    current["user"] = "Fake Analyst"

    print("CVEs column")
    row = items()[0]
    check(f"the row has all {CVE_COUNT} CVEs, each once",
          [r["cve_id"] for r in row["cve_rows"]] == [f"CVE-2026-7{i:04d}" for i in range(CVE_COUNT)],
          str(row["cve_rows"][:3]))
    rows = wp.cve_rows(["CVE-1", "CVE-2", "CVE-3"], [{"cve_id": "CVE-2", "summary": "x"},
                                                      {"cve_id": "CVE-3", "summary": ""}])
    check("an icon only for CVEs marked Affected, with the note's text",
          rows == [{"cve_id": "CVE-1", "noted": False, "summary": ""},
                   {"cve_id": "CVE-2", "noted": True, "summary": "x"},
                   {"cve_id": "CVE-3", "noted": True, "summary": ""}], str(rows))
    state = Fake([row])
    WorkflowState.toggle_cves.fn(state, row["key"])
    check("+N more opens the row", state.cves_open == [row["key"]])
    WorkflowState.toggle_cves.fn(state, row["key"])
    check("Show less closes it", state.cves_open == [])

    print("Components")
    import reflex as rx

    from dashboard.pages.workflow_page import stage_cell, workflow_page

    page = str(workflow_page().render())
    check("CVE users get the dropdowns, read-only users the names",
          "read_only" in page and "assign" in page and "Unassigned" in page and "u2014" in page)
    from dashboard.types import WorkItem

    item = rx.Var.create({**row, "cve_rows": [{"cve_id": f"CVE-2026-9{i:04d}", "noted": i % 2 == 0,
                                                "summary": "" if i % 4 else "a note"} for i in range(28)]}
                         ).to(WorkItem)
    cell = str(stage_cell(item, "review").render())
    check("dropdown clicks stopped and prevented (no row click)",
          "stopPropagation" in cell and "preventDefault" in cell, cell[:300])
    check("the users list (Control room left out by the API) and Unassigned",
          "users" in cell and "Unassigned" in cell)
    from dashboard.components.version_note import COLLAPSED_SHOWN, cve_note_list
    cves = str(cve_note_list(item, "workflow", rx.Var.create(False), rx.noop()).render())
    check("collapsed: one per line, first 3 then '+N more' (only when more), IDs never break",
          COLLAPSED_SHOWN == 3 and 'direction:"column"' in cves and "nowrap" in cves and " more" in cves
          and "slice" in cves and "> 3" in cves, cves[:300])
    check("expanded: all of them and 'Show less'", "Show less" in cves)
    check("each CVE once: the note button is an icon only, its CVE in the tooltip",
          "IconButton" in cves and "Note for " in cves and cves.count("cve_id") >= 2, cves[:300])
    check("filled with a note, outline without", "file-check" in cves and "file-plus" in cves)
    from dashboard.pages.workspace_page import workspace_page
    check("Workflow and My Workspace use it",
          all("toggle_cves" in p and "cves_open" in p for p in (page, str(workspace_page().render()))))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
