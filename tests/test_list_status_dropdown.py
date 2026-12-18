"""
Workflow status dropdown in lists: dashboard cards (Today's CVEs, Last 7
days, To check) and the Advisories page (dashboard/dashboard/states/
list_status.py, components/status_select.py).

The list handlers run for real against the API in-process (a throwaway
PostgreSQL instance, fake data only), with the dashboard's HTTP client
pointed at the app:

- same rules as the advisory page's dropdown: PUT /tracking with an audit
  entry and a workflow history row by the analyst
- Not applicable: asks first with the preview counts (nothing changed
  yet); Cancel changes nothing; Confirm sets it and marks the clients Not
  affected; back to Reviewing reverts the marks
- auto-completion: Applicable with every affected client Updated shows
  Completed straight away
- Completed can be chosen, as on the advisory page (no confirmation,
  audited); the same status does nothing
- the row updates at once: To check loses a row no longer New (and its
  count), card rows and Advisories rows get the new label; the page reloads
- Delivery and Control room: refused by the API ("Your account is
  read-only."), nothing changed
- the components: read-only users and selection mode get the badge;
  the five statuses of the advisory page, none disabled; clicks are stopped and prevented (the row
  link doesn't open); the advisory page uses the same confirmation dialog

    .venv/bin/python tests/test_list_status_dropdown.py
"""

import asyncio
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"


def main() -> int:
    tmp = temp_dir("list-status-")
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

    from dashboard.states import list_status
    from dashboard.states.advisories import AdvisoriesState
    from dashboard.states.dashboard_state import DashboardState, TO_CHECK_PARAMS, _card_row, _to_check_row
    from dashboard.utils import SESSION_COOKIE_NAME, _raise_read_only

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    with SessionLocal() as db:
        for name, role in (("Fake Analyst", "cve"), ("Fake Delivery", ROLE_DELIVERY),
                           ("Fake Control", ROLE_CONTROL_ROOM)):
            create_user(db, username=name, password=PASSWORD, role=role)
        vendor = Vendor(name="Fake List Vendor")
        db.add(vendor)
        db.flush()
        adv, cves = {}, {}
        for i, name in enumerate(("A", "B", "C")):
            a = Advisory(vendor_id=vendor.id, advisory_id=f"LIST-{name}", title=f"List test {name}", cvss=7.0,
                         severity="High", published_at=now - timedelta(days=1), updated_at=now,
                         source_url=f"https://example.com/{name}", source_type="html", collected_at=now)
            db.add(a)
            db.flush()
            c = CVE(cve_id=f"CVE-2026-8{i:04d}")
            db.add(c)
            db.flush()
            db.add(AdvisoryCVE(advisory_id=a.id, cve_id=c.id))
            adv[name], cves[name] = a.id, c.cve_id
        clients = []
        for n in range(2):
            client = Client(name=f"Fake List Client {n}")
            db.add(client)
            db.flush()
            db.add(ClientVendor(client_id=client.id, vendor_id=vendor.id, analysis_enabled=True,
                                remediation_enabled=True))
            clients.append(client.id)
        db.commit()

    def login(name: str) -> TestClient:
        session = TestClient(app)
        r = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                         follow_redirects=False)
        assert r.status_code == 303, r.status_code
        return session

    sessions = {name: login(name) for name in ("Fake Analyst", "Fake Delivery", "Fake Control")}
    analyst = sessions["Fake Analyst"]

    # The dashboard's HTTP client, sent to the app in-process with the
    # user's session cookie (as utils.api_client does for the browser).
    current = {"user": "Fake Analyst"}
    calls: list[str] = []

    def fake_api_client(*, state, timeout: float = 10.0):
        token = sessions[current["user"]].cookies.get(SESSION_COOKIE_NAME)

        async def count(request):
            calls.append(f"{request.method} {request.url.path}")

        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), timeout=timeout,
                                 headers={"Cookie": f"{SESSION_COOKIE_NAME}={token}"},
                                 event_hooks={"request": [count], "response": [_raise_read_only]})

    list_status.api_client = fake_api_client

    mixin = list_status.ListStatusMixin.__dict__

    class Fake:
        """A page state: the mixin's fields, the page's rows and its own
        _after_status_change."""
        _put_row_status = mixin["_put_row_status"]

        def __init__(self, page, **rows):
            self.page = page
            self.status_error = ""
            self.row_na_open = False
            self.row_na_advisory_id = 0
            self.row_na_rows_to_mark = self.row_na_clients_to_mark = self.row_na_clients_with_work = 0
            self.__dict__.update(rows)

        def _after_status_change(self, advisory_id, label):
            return self.page.__dict__["_after_status_change"](self, advisory_id, label)

    def handle(page, name, *args):
        result = getattr(page, name).fn(*args)
        return asyncio.run(result) if asyncio.iscoroutine(result) else result

    def status(name: str) -> str:
        return sql("SELECT COALESCE((SELECT status FROM advisory_tracking WHERE advisory_id = :a), 'NEW')",
                   a=adv[name]).scalar()

    def client_rows(name: str) -> list[tuple]:
        return sorted(sql("SELECT client_id, not_affected_at IS NOT NULL, auto_not_affected "
                          "FROM client_cve_tracking WHERE advisory_id = :a", a=adv[name]).all())

    def to_check() -> tuple[list[dict], int]:
        data = analyst.get("/api/advisories/", params={**TO_CHECK_PARAMS, "limit": 5, "offset": 0}).json()
        return [_to_check_row(item) for item in data["items"]], data["total"]

    print("Dashboard: To check")
    rows, total = to_check()
    check("all three New advisories listed, with id and status",
          total == 3 and {r["id"] for r in rows} == {str(v) for v in adv.values()}
          and all(r["status"] == "New" for r in rows), str(rows))
    item = {"id": str(adv["A"]), "cves": [cves["A"]], "cvss": 7.0, "severity": "High",
            "vendor": "Fake List Vendor", "title": "List test A", "workflow_status": "NEW"}
    card = _card_row(item, db_id=adv["A"], advisory_id="LIST-A", label="New")
    state = Fake(DashboardState, to_check_items=rows, to_check_total=total, today_cves=[card], week_cves=[card])
    audit_before = sql("SELECT count(*) FROM audit_logs WHERE action = 'STATUS_CHANGE'").scalar()
    history_before = sql("SELECT count(*) FROM workflow_history WHERE kind = 'advisory_status'").scalar()
    result = handle(DashboardState, "change_row_status", state, str(adv["A"]), "New", "Reviewing")
    check("Reviewing saved (same API as the advisory page)", status("A") == "REVIEWING", status("A"))
    check("audit entry and workflow history row",
          sql("SELECT count(*) FROM audit_logs WHERE action = 'STATUS_CHANGE'").scalar() == audit_before + 1
          and sql("SELECT count(*) FROM workflow_history WHERE kind = 'advisory_status'").scalar()
          == history_before + 1)
    check("row leaves To check at once, count down",
          str(adv["A"]) not in {r["id"] for r in state.to_check_items} and state.to_check_total == 2,
          f"{state.to_check_items} {state.to_check_total}")
    check("card rows show Reviewing at once",
          state.today_cves[0]["status"] == "Reviewing" and state.week_cves[0]["status"] == "Reviewing")
    check("then the cards reload (counts)", result == DashboardState.load_dashboard, str(result))
    check("the reloaded To check agrees", to_check()[1] == 2)

    print("Not applicable: confirmation")
    calls.clear()
    handle(DashboardState, "change_row_status", state, str(adv["B"]), "New", "Not applicable")
    check("asks first with the preview counts, nothing changed",
          state.row_na_open and state.row_na_advisory_id == adv["B"] and state.row_na_clients_to_mark == 2
          and state.row_na_rows_to_mark == 2 and state.row_na_clients_with_work == 0
          and status("B") == "NEW" and calls == [f"GET /api/advisories/{adv['B']}/clients/not-applicable-preview"],
          f"{state.__dict__} {calls}")
    handle(DashboardState, "cancel_row_not_applicable", state)
    check("Cancel: closed, nothing changed", not state.row_na_open and status("B") == "NEW"
          and client_rows("B") == [])
    handle(DashboardState, "change_row_status", state, str(adv["B"]), "New", "Not applicable")
    handle(DashboardState, "confirm_row_not_applicable", state)
    check("Confirm: Not applicable, clients marked Not affected",
          status("B") == "NOT_APPLICABLE"
          and client_rows("B") == [(clients[0], True, True), (clients[1], True, True)], str(client_rows("B")))
    page = Fake(AdvisoriesState, advisories=[{"id": adv["B"], "status": "Not applicable"}])
    result = handle(AdvisoriesState, "change_row_status", page, adv["B"], "Not applicable", "Reviewing")
    check("Advisories page: back to Reviewing reverts the marks",
          status("B") == "REVIEWING" and all(not r[1] for r in client_rows("B")), str(client_rows("B")))
    check("Advisories row updated at once, page reloads",
          page.advisories[0]["status"] == "Reviewing" and result == AdvisoriesState.load_advisories)

    print("Completed / auto-completion")
    calls.clear()
    handle(AdvisoriesState, "change_row_status", page, adv["C"], "New", "New")
    check("same status does nothing", calls == [] and status("C") == "NEW", str(calls))
    page = Fake(AdvisoriesState, advisories=[{"id": adv["C"], "status": "New"}])
    audit_before = sql("SELECT count(*) FROM audit_logs WHERE action = 'STATUS_CHANGE'").scalar()
    handle(AdvisoriesState, "change_row_status", page, adv["C"], "New", "Completed")
    check("Completed chosen: saved at once (no confirmation), audited, row shows it",
          status("C") == "COMPLETED" and not page.row_na_open and page.advisories[0]["status"] == "Completed"
          and calls == [f"PUT /api/advisories/{adv['C']}/tracking"]
          and sql("SELECT count(*) FROM audit_logs WHERE action = 'STATUS_CHANGE'").scalar() == audit_before + 1,
          f"{status('C')} {calls}")
    handle(AdvisoriesState, "change_row_status", page, adv["C"], "Completed", "New")
    check("and back from Completed to New", status("C") == "NEW")
    r = analyst.put(f"/api/clients/{clients[0]}/cves/{cves['C']}/tracking",
                    json={"advisory_id": adv["C"], "is_affected": True})
    r2 = analyst.put(f"/api/clients/{clients[0]}/cves/{cves['C']}/tracking",
                     json={"advisory_id": adv["C"], "status": "UPDATED", "time_spent": {cves["C"]: 30}})
    assert r.status_code == r2.status_code == 200, (r.text, r2.text)
    analyst.put(f"/api/advisories/{adv['C']}/tracking", json={"status": "REVIEWING"})
    page = Fake(AdvisoriesState, advisories=[{"id": adv["C"], "status": "Reviewing"}])
    handle(AdvisoriesState, "change_row_status", page, adv["C"], "Reviewing", "Applicable")
    check("Applicable with every affected client Updated -> Completed, shown at once",
          status("C") == "COMPLETED" and page.advisories[0]["status"] == "Completed",
          f"{status('C')} {page.advisories}")

    print("Roles")
    for user in ("Fake Delivery", "Fake Control"):
        current["user"] = user
        page = Fake(AdvisoriesState, advisories=[{"id": adv["A"], "status": "Reviewing"}])
        handle(AdvisoriesState, "change_row_status", page, adv["A"], "Reviewing", "Applicable")
        check(f"{user}: refused, nothing changed",
              page.status_error == "Your account is read-only." and status("A") == "REVIEWING"
              and page.advisories[0]["status"] == "Reviewing", page.status_error)
    current["user"] = "Fake Analyst"

    print("Components")
    import reflex as rx

    from dashboard.components.status_select import list_status as list_status_component
    from dashboard.pages.advisory_detail_page import not_applicable_dialog
    from dashboard.pages.advisories_page import advisories_page
    from dashboard.pages.dashboard_page import card_row, to_check_row

    row = rx.Var.create({"id": "1", "status": "New"})
    rendered = str(list_status_component(row, AdvisoriesState, rx.badge("x"),
                                         hidden=AdvisoriesState.selection_mode).render())
    check("badge for read-only users and in selection mode",
          "read_only" in rendered and "selection_mode" in rendered, rendered[:300])
    check("clicks stopped and prevented (the row link doesn't open)",
          "stopPropagation" in rendered and "preventDefault" in rendered)
    from dashboard.constants import ADVISORY_STATUS_LABELS
    check("the advisory page's five statuses, none disabled",
          list_status.LIST_STATUS_LABELS == list(ADVISORY_STATUS_LABELS.values())
          and all(f'"{label}"' in rendered for label in ADVISORY_STATUS_LABELS.values())
          and "disabled" not in rendered, rendered[:200])
    adv_row = str(advisories_page().render())
    card = str(card_row(rx.Var.create({k: "" for k in ("id", "vendor", "advisory_id", "title", "details",
                                                      "severity", "status", "label", "detected", "href")})).render())
    check_row = str(to_check_row(rx.Var.create({k: "" for k in ("id", "vendor", "advisory_id", "title", "cvss",
                                                               "severity", "clients", "status", "detected",
                                                               "href")})).render())
    check("dropdown on the Advisories rows and all three cards",
          all("change_row_status" in s for s in (adv_row, card, check_row)))
    dialog = str(not_applicable_dialog().render())
    check("advisory page uses the same confirmation text",
          "will be marked Not affected" in dialog and "na_confirm_open" in dialog)

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
