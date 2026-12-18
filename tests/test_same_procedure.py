"""
Same procedure everywhere: the same change made from each place leaves
an IDENTICAL result (2026-11-20).

On a throwaway PostgreSQL instance with fake data and throwaway keys
only. Identical fake clients (each: C1 Reviewing, C2 Not checked, C3 Not
affected by hand, C4 Not affected automatic on one advisory); each gets
the same change from a different place, through that page's REAL
dashboard handler (its API calls go to the app in-process) and the REAL
shared popups (scheduling dialog, time popup with its 0 default and Done
on field):

- Updated with time and Done on (Calendar off): advisory page, client
  page, Workflow, My Workspace
- Scheduled with a date, then Updated with time (Calendar on): advisory
  page, client page, Workflow, My Workspace, and Calendar's "Mark as
  Updated" (its Scheduled step from Workflow: the Calendar can't
  schedule a Reviewing item)
- Analysis only clients, Updated: advisory page, client page, Workflow,
  My Workspace -- no time popup; the same small "Mark as Updated?"
  confirmation from every one of them
- the bulk marking ("Mark all Affected" for one client) vs. the same
  marks ticked one by one: identical rows and history (the bulk writes
  ONE Recent Changes line for the whole action, on purpose)

Compared per client: every CVE's status (Not affected ones untouched,
the automatic flag kept), the remediation time, the planned date, the
Done on, the Recent Changes lines and the workflow history rows.

    .venv/bin/python tests/test_same_procedure.py
"""

import asyncio
import json
import os
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
ANALYST = "Fake Analyst"
MARK = "ZZ-SAME-PROC-4419"
C1, C2, C3, C4 = (f"CVE-2026-6200{i}" for i in range(1, 5))


def main() -> int:
    tmp = temp_dir("same-procedure-")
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
    from sqlalchemy import create_engine, text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientCVETracking, ClientVendor, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2
    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as connection:
            return connection.execute(text(statement), params)

    # ------------------------------------------------------------------
    # Fake data: one advisory, identical clients (named by the place they
    # will be changed from).
    groups = {
        "updated": ["advisory", "client", "workflow", "workspace"],
        "scheduled": ["advisory", "client", "workflow", "workspace", "calendar"],
        "analysis": ["advisory", "client", "workflow", "workspace"],
        "bulk": ["bulk", "ticks"],
    }
    now = datetime.now(timezone.utc)
    ids: dict[tuple[str, str], int] = {}
    with SessionLocal() as db:
        create_user(db, username=ANALYST, password=PASSWORD)
        vendor = Vendor(name="SameVendor")
        db.add(vendor)
        db.flush()
        cves = {c: CVE(cve_id=c) for c in (C1, C2, C3, C4)}
        advisory = Advisory(vendor_id=vendor.id, advisory_id="SP-1", title="Same procedure", cvss=7.5,
                            severity="High", published_at=now, updated_at=now, source_type="html",
                            source_url="https://example.invalid/sp", collected_at=now)
        db.add_all([*cves.values(), advisory])
        db.flush()
        db.add_all([AdvisoryCVE(advisory_id=advisory.id, cve_id=c.id) for c in cves.values()]
                   + [AdvisoryTracking(advisory_id=advisory.id, status="APPLICABLE")])
        for group, places in groups.items():
            for place in places:
                client = Client(name=f"Fake {group} {place} {MARK}",
                                contract_type="Analisi" if group == "analysis" else "Analisi+Remediation")
                db.add(client)
                db.flush()
                db.add(ClientVendor(client_id=client.id, vendor_id=vendor.id))
                db.flush()
                if group != "bulk":
                    db.add_all([
                        ClientCVETracking(client_id=client.id, advisory_id=advisory.id, cve_id=cves[C1].id,
                                          is_affected=True, status="REVIEWING"),
                        ClientCVETracking(client_id=client.id, advisory_id=advisory.id, cve_id=cves[C3].id,
                                          is_affected=False, not_affected_at=now),
                        ClientCVETracking(client_id=client.id, advisory_id=advisory.id, cve_id=cves[C4].id,
                                          is_affected=False, not_affected_at=now, auto_not_affected=True),
                    ])
                ids[(group, place)] = client.id
        db.commit()
        A = advisory.id

    session = TestClient(app)
    response = session.post("/api/auth/login", data={"username": ANALYST, "password": PASSWORD},
                            follow_redirects=False)
    assert response.status_code == 303, response.status_code

    # ------------------------------------------------------------------
    # The dashboard's API calls go to the app in-process.
    from dashboard.config import API_BASE_URL
    from dashboard.states import advisory_detail, client_detail, item_time, patch_schedule, status_change
    from dashboard.states.advisory_detail import AdvisoryDetailState
    from dashboard.states.client_detail import ClientDetailState
    from dashboard.states.item_time import ConfirmUpdatedState, TimeSpentDialogState
    from dashboard.states.patch_schedule import CalendarState, ScheduleDialogState
    from dashboard.states.workflow_page import WorkflowState, WorkspaceState
    import reflex as rx

    class Forward:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def _path(self, url):
            return url[len(API_BASE_URL):] if url.startswith(API_BASE_URL) else url

        async def put(self, url, json=None, **_kw):
            return session.put(self._path(url), json=json)

        async def post(self, url, json=None, **_kw):
            return session.post(self._path(url), json=json)

        async def get(self, url, params=None, **_kw):
            return session.get(self._path(url), params=params)

    def forward(*_args, **_kwargs):
        return Forward()

    for module in (advisory_detail, client_detail, item_time, patch_schedule, status_change):
        module.api_client = forward

    # The last StatusChange (to answer the popup it opened, as the user does).
    last: dict = {}
    real_send = status_change.send_status_change

    async def recording_send(state, path, body, **kwargs):
        result = await real_send(state, path, body, **kwargs)
        last.update(path=path, body=body, result=result, kwargs=kwargs)
        return result

    status_change.send_status_change = recording_send

    # The client page's client id comes from the route (registered with
    # the app's pages): set it per call.
    import dashboard.dashboard  # noqa: F401
    route_var = rx.State.computed_vars["client_id"]
    current_client = {"id": ""}
    object.__setattr__(route_var, "_fget", lambda self: current_client["id"])

    day = (date.today() + timedelta(days=3)).isoformat()
    yesterday = (datetime.now(ZoneInfo("Europe/Rome")).date() - timedelta(days=1)).isoformat()

    def answer_popup() -> str:
        """Answer the popup the last change opened, as the user does, with
        the shared dialog states. Returns which popup ("" for none)."""
        result = last.get("result")
        if result is None or result.popup is None:
            return ""
        kind, detail = result.popup
        kwargs = last["kwargs"]
        if kind == "confirm":
            confirm = ConfirmUpdatedState(_reflex_internal_init=True)
            confirm.open_confirm(last["path"], last["body"], kwargs["origin"], detail)
            assert confirm.question.startswith("Mark ") and "Analysis only" in confirm.question, confirm.question
            asyncio.run(confirm.confirm())
            assert not confirm.error, confirm.error
            return "confirm"
        if kind == "schedule":
            dialog = ScheduleDialogState(_reflex_internal_init=True)
            asyncio.run(dialog.open_status_change(last["path"], last["body"], kwargs["advisory_id"],
                                                  kwargs["client_id"], kwargs["heading"], kwargs["origin"], detail))
            dialog.selected_day, dialog.chosen = day, ["10:30"]
            asyncio.run(dialog.save())
            assert not dialog.error, dialog.error
            return "schedule"
        popup = TimeSpentDialogState(_reflex_internal_init=True)
        popup.open_status_change(last["path"], last["body"], kwargs["origin"], detail)
        assert (popup.rows[0]["hours"], popup.rows[0]["minutes"]) == ("0", "0"), popup.rows
        popup.set_hours(0, "1")
        popup.set_minutes(0, "15")
        if popup.done_allowed:
            popup.set_done_date(yesterday)
        asyncio.run(popup.save())
        assert not popup.error, popup.error
        return "time"

    def change(place: str, client_id: int, label: str) -> list[str]:
        """The status change from that place's real handler, then its
        popups answered. Returns the popups that opened."""
        last.clear()
        if place == "advisory":
            state = AdvisoryDetailState(_reflex_internal_init=True)
            state.advisory_db_id, state.advisory_id = A, "SP-1"
            asyncio.run(state.update_client_cve_status(client_id, C1, label))
            error = state.error_message
        elif place == "client":
            current_client["id"] = str(client_id)
            state = ClientDetailState(_reflex_internal_init=True)
            asyncio.run(state.update_client_cve_status(A, C1, label))
            error = state.error_message
        elif place in ("workflow", "workspace"):
            state = (WorkflowState if place == "workflow" else WorkspaceState)(_reflex_internal_init=True)
            asyncio.run(state.change_status(A, client_id, label))
            error = state.error
        elif place == "calendar":
            state = CalendarState(_reflex_internal_init=True)
            state.detail = {"advisory_id": str(A), "client_id": str(client_id), "heading": "SP-1"}
            assert label == "Updated"
            asyncio.run(state.mark_updated())
            error = state.mark_error
        else:
            raise ValueError(place)
        assert not error, f"{place}: {error}"
        popups = []
        while (opened := answer_popup()):
            popups.append(opened)
            last.clear()
        return popups

    def result_of(client_id: int) -> dict:
        """Everything a change leaves for one client, without ids and times
        of day that differ between clients."""
        statuses = {r[0]: tuple(r[1:]) for r in sql(
            "SELECT c.cve_id, t.is_affected, t.status, t.not_affected_at IS NOT NULL, t.auto_not_affected "
            "FROM client_cve_tracking t JOIN cves c ON c.id = t.cve_id WHERE t.client_id = :c", c=client_id)}
        time = sql("SELECT minutes, recorded_by_name FROM client_item_times WHERE client_id = :c",
                   c=client_id).all()
        schedule = sql("SELECT starts_at, ends_at, slots FROM patch_schedules WHERE client_id = :c",
                       c=client_id).all()
        done_on = sql("SELECT starts_at, ends_at, slots FROM client_item_done_on WHERE client_id = :c",
                      c=client_id).all()
        audits = [
            (entity_type, action, json.dumps({k: v for k, v in (changes or {}).items() if k != "client_id"},
                                             sort_keys=True))
            for entity_type, action, changes in sql(
                # Item entries: "<advisory>:<client>"; per-CVE ones:
                # "<client>:<advisory>:CVE-..." (only those types: the ids
                # alone can collide).
                "SELECT entity_type, action, changes FROM audit_logs WHERE (entity_id = :item AND entity_type IN "
                "('CLIENT_ITEM_STATUS', 'CLIENT_ITEM_TIME', 'CLIENT_DONE_ON', 'CLIENT_PATCH_SCHEDULE')) OR "
                "(entity_id = :per_cve AND entity_type IN ('CLIENT_CVE_TRACKING', 'CLIENT_CVE_TIME')) "
                "OR (entity_id LIKE :per_cve_any AND entity_type IN ('CLIENT_CVE_TRACKING', 'CLIENT_CVE_TIME')) "
                "ORDER BY id", item=f"{A}:{client_id}", per_cve=f"{client_id}:{A}",
                per_cve_any=f"{client_id}:{A}:%")
        ]
        history = [tuple(r) for r in sql(
            "SELECT h.kind, c.cve_id, h.old_status, h.new_status, h.old_minutes, h.new_minutes, h.actor_name "
            "FROM workflow_history h LEFT JOIN cves c ON c.id = h.cve_id WHERE h.client_id = :c ORDER BY h.id",
            c=client_id)]
        return {"statuses": statuses, "time": [tuple(t) for t in time], "schedule": [tuple(s) for s in schedule],
                "done_on": [tuple(d) for d in done_on], "audits": audits, "history": history}

    def identical(label: str, group: str, popups: dict, expected_popups: list[str]) -> dict:
        results = {place: result_of(ids[(group, place)]) for place in groups[group]}
        first_place = groups[group][0]
        reference = results[first_place]
        for place, outcome in results.items():
            differing = [k for k in reference if outcome[k] != reference[k]]
            check(f"{label}: {place} = {first_place}", not differing,
                  f"{differing}: {[(outcome[k], reference[k]) for k in differing][:1]}")
        check(f"{label}: the same popups from every place ({expected_popups})",
              all(p == expected_popups for p in popups.values()), str(popups))
        return reference

    # ------------------------------------------------------------------
    print("Updated with time and Done on (Calendar off)")
    popups = {place: change(place, ids[("updated", place)], "Updated") for place in groups["updated"]}
    reference = identical("Updated", "updated", popups, ["time"])
    check("...the result: C1, C2 Updated; C3 Not affected by hand, C4 automatic, untouched",
          reference["statuses"] == {C1: (True, "UPDATED", False, False), C2: (True, "UPDATED", False, False),
                                    C3: (False, None, True, False), C4: (False, None, True, True)},
          str(reference["statuses"]))
    check("...one remediation time (1h 15m) and the Done on", reference["time"] == [(75, ANALYST)]
          and len(reference["done_on"]) == 1, str(reference))
    check("...one Recent Changes line for the status (+ the time's and the Done on's), one history row per CVE",
          [a[0] for a in reference["audits"]].count("CLIENT_ITEM_STATUS") == 1
          and not any(a[0] == "CLIENT_CVE_TRACKING" for a in reference["audits"])
          and sorted(h[1] for h in reference["history"] if h[0] == "client_cve_status" and h[3] == "UPDATED")
          == [C1, C2],
          str(reference["audits"]))

    print("Scheduled with a date, then Updated (Calendar on)")
    os.environ["PATCH_CALENDAR_ENABLED"] = "1"
    popups = {}
    for place in groups["scheduled"]:
        first = change("workflow" if place == "calendar" else place, ids[("scheduled", place)], "Scheduled")
        popups[place] = first + change(place, ids[("scheduled", place)], "Updated")
    reference = identical("Scheduled then Updated", "scheduled", popups, ["schedule", "time"])
    check("...one planned date (10:30 slot), kept when Updated; no Done on (it has a planned date)",
          len(reference["schedule"]) == 1 and reference["done_on"] == []
          and reference["statuses"][C2] == (True, "UPDATED", False, False), str(reference["schedule"]))
    os.environ.pop("PATCH_CALENDAR_ENABLED")

    print("Analysis only clients")
    popups = {place: change(place, ids[("analysis", place)], "Updated") for place in groups["analysis"]}
    reference = identical("Analysis only Updated", "analysis", popups, ["confirm"])
    check("...no time from any place, Not affected untouched", reference["time"] == []
          and reference["statuses"][C3] == (False, None, True, False)
          and reference["statuses"][C1] == (True, "UPDATED", False, False), str(reference))

    print("Bulk marking vs. the same marks one by one")
    response = session.post(f"/api/advisories/{A}/clients/marking",
                            json={"mark": "affected", "client_id": ids[("bulk", "bulk")]})
    check("bulk: Mark all Affected for one client", response.status_code == 200, response.text[:200])
    ticker = AdvisoryDetailState(_reflex_internal_init=True)
    ticker.advisory_db_id, ticker.advisory_id = A, "SP-1"
    for cve in (C1, C2, C3, C4):
        asyncio.run(ticker.update_client_affected(ids[("bulk", "ticks")], cve, True))
    check("ticks: no error", not ticker.error_message, ticker.error_message)
    bulk, ticks = result_of(ids[("bulk", "bulk")]), result_of(ids[("bulk", "ticks")])
    check("identical rows (every CVE Affected, Reviewing) and history",
          bulk["statuses"] == ticks["statuses"] and bulk["history"] == ticks["history"]
          and set(bulk["statuses"].values()) == {(True, "REVIEWING", False, False)},
          f"{bulk['statuses']} | {ticks['statuses']}")
    check("Recent Changes: the bulk writes ONE line for the action (on purpose), the ticks one per CVE",
          sql("SELECT count(*) FROM audit_logs WHERE entity_type = 'ADVISORY_CLIENT_MARKING'").scalar() == 1
          and len(ticks["audits"]) == 4, str(ticks["audits"]))

    print("One code path")
    import inspect

    for name, handler in (("advisory page", AdvisoryDetailState.update_client_cve_status),
                          ("client page", ClientDetailState.update_client_cve_status),
                          ("Workflow / My Workspace", WorkflowState._save_status),
                          ("Calendar", CalendarState.mark_updated)):
        source = inspect.getsource(getattr(handler, "fn", handler))
        check(f"{name}: the shared send_status_change", "send_status_change" in source)
    from app.services import workspace

    check("backend: the item route and the per-CVE route share change_item_status",
          "change_item_status" in inspect.getsource(workspace.set_item_status)
          and "change_item_status" in (REPO / "app/api/clients.py").read_text())
    check("no client value in the audit log",
          sql("SELECT count(*) FROM audit_logs WHERE changes::text LIKE :m", m=f"%{MARK}%").scalar() == 0)

    raw.dispose()
    engine.dispose()
    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
