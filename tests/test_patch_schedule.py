"""
Patch scheduling (TRIAL; app/services/patch_schedule.py,
app/api/patch_schedule.py, docs/patch-calendar-trial.md).

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), with fake data only:

- migration c7e2a9f4b1d6: creates the two tables, prints counts only;
  downgrade drops exactly those two tables; upgrade again
- migration f3b8d2a6c9e1 (2-hour slots): adds patch_schedules.slots and
  workflow_history.old_slots / new_slots, counts only; down and up again
- migration 9c4f1e7a2b8d (Lunch break): the slots check allows the
  lunch bit (16); counts only; the downgrade stops while a date uses it
- slots: one or more of 08:30-10:30, 10:30-12:30, 12:30-14:00 (Lunch
  break), 14:00-16:00, 16:00-18:00, stored exactly (non-adjacent ones, whole day); at least
  one; a slot already over can't be chosen (one in progress can);
  labels "30-10-2026 08:30–10:30, 14:00–16:00" / "whole day"; a date
  from before the slots (slots NULL) is shown as it is
- the dialog's rules (dashboard source, no Reflex): one click selects,
  another unselects; Whole day selects / unselects all four, unselecting
  one turns it off, lunch is left as it is; past slots can't be chosen;
  labels
- the Calendar's time grid (dashboard source): one block per slot at
  its real time and height, whole day in the row above, overlapping
  ones side by side with equal widths, more than 4: 3 and "+N more"
- switch OFF (default): /api/features says off, every
  /api/patch-schedule route answers 404, and moving to Scheduled works
  exactly as before, without a date (a planned date sent is ignored)
- switch ON:
  - Scheduled can't be saved without a date: 409, nothing changes (the
    dialog's Cancel), on both status routes (My Workspace and the per-CVE
    route of the advisory / client page); a bad or past date is 400
  - with a date: status and date saved together, audited (ids and dates
    only, never the note); an item of another advisory sharing the CVE
    is untouched (the status is per client + advisory + CVE)
  - change the date, Calendar events (client name, CVE IDs, assignee,
    filters), dates for page rows, week summary, overdue
  - notes: the author is the login, not what the request says;
    Delivery reads them; Delivery gets 403 on every write
  - Updated keeps the date; Updated -> Scheduled asks again with the old
    date; back to Reviewing removes it (audited)
  - "Cancel schedule": date removed and back to Reviewing in one step,
    the reason added as a note, notes kept, audited with "cancelled";
    gone from the Calendar and the week card; only that advisory's item
    moves, another advisory's item sharing a CVE keeps its status and
    date; also when every CVE is shared; 409 when not Scheduled;
    Delivery 403
  - no note text in the audit log
- switched off again: 404 again, rows untouched, Scheduled without a date
- every route needs a login

    .venv/bin/python tests/test_patch_schedule.py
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
BEFORE = "d6a2f8c4e1b9"
REVISION = "c7e2a9f4b1d6"
SLOTS_BEFORE, SLOTS_REVISION = "a6d3f8b2c5e7", "f3b8d2a6c9e1"
LUNCH_BEFORE, LUNCH_REVISION = "b5e1d8a3c7f2", "9c4f1e7a2b8d"
ALL_FOUR = ["08:30", "10:30", "14:00", "16:00"]
PASSWORD = "correct horse battery staple 42"
CVE_NAME, CVE_TWO, DELIVERY_NAME = "Fake Analyst", "Fake Analyst Two", "Fake Delivery"
ROME = ZoneInfo("Europe/Rome")
NOTE_MARKER = "ZZ-NOTE-MARKER-7731"
EVENT_NOTE_MARKER = "ZZ-EVENT-NOTE-4410"
REASON_MARKER = "ZZ-CANCEL-REASON-5182"
TRIAL_PREFIX = "/api/patch-schedule"


def main() -> int:
    tmp = temp_dir("patch-schedule-")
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

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                              cwd=REPO, env=os.environ, capture_output=True, text=True)

    from sqlalchemy import create_engine, inspect, text

    # ------------------------------------------------------------------
    print("Migration")
    result = alembic("upgrade", BEFORE)
    check(f"alembic upgrade {BEFORE}", result.returncode == 0, result.stderr[-300:])
    raw = create_engine(url)
    tables_before = set(inspect(raw).get_table_names())
    result = alembic("upgrade", REVISION)
    output = result.stdout + result.stderr
    check("alembic upgrade (patch schedules)", result.returncode == 0, result.stderr[-300:])
    check("prints counts only", "patch_schedules: created, 0 rows" in output, output[-300:])
    raw.dispose()
    raw = create_engine(url)
    added = set(inspect(raw).get_table_names()) - tables_before
    check("adds exactly the two tables", added == {"patch_schedules", "patch_schedule_notes"}, str(added))
    result = alembic("downgrade", BEFORE)
    check("alembic downgrade", result.returncode == 0, result.stderr[-300:])
    check("downgrade prints counts", "patch_schedules: dropped (0 rows)" in result.stdout + result.stderr)
    raw.dispose()
    raw = create_engine(url)
    check("downgrade drops only those two", set(inspect(raw).get_table_names()) == tables_before)
    raw.dispose()
    result = alembic("upgrade", "head")
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])

    def columns(table: str) -> set[str]:
        engine_ = create_engine(url)
        try:
            return {c["name"] for c in inspect(engine_).get_columns(table)}
        finally:
            engine_.dispose()

    check("slots columns there", "slots" in columns("patch_schedules")
          and {"old_slots", "new_slots"} <= columns("workflow_history"))
    result = alembic("downgrade", SLOTS_BEFORE)
    output = result.stdout + result.stderr
    check("slots migration: downgrade", result.returncode == 0, result.stderr[-300:])
    check("...prints counts only", "slots dropped (0 planned dates" in output and "(0 rows had them)" in output,
          output[-300:])
    check("...columns gone", "slots" not in columns("patch_schedules")
          and not {"old_slots", "new_slots"} & columns("workflow_history"))
    result = alembic("upgrade", SLOTS_REVISION)
    output = result.stdout + result.stderr
    check("slots migration: upgrade again", result.returncode == 0, result.stderr[-300:])
    check("...prints counts only", "0 existing planned dates keep their start / end time" in output
          and "planned-date trigger records slots" in output, output[-300:])
    result = alembic("upgrade", "head")
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])

    def lunch_allowed() -> bool:
        engine_ = create_engine(url)
        try:
            checks = inspect(engine_).get_check_constraints("patch_schedules")
        finally:
            engine_.dispose()
        return any(c["name"] == "ck_patch_schedules_slots" and "31" in c["sqltext"] for c in checks)

    check("lunch migration: slots check allows 1..31", lunch_allowed())
    result = alembic("downgrade", LUNCH_BEFORE)
    output = result.stdout + result.stderr
    check("lunch migration: downgrade (no date uses it)", result.returncode == 0
          and "0 planned dates used it" in output and not lunch_allowed(), output[-300:])
    result = alembic("upgrade", LUNCH_REVISION)
    output = result.stdout + result.stderr
    check("...upgrade again, counts only", result.returncode == 0 and "0 existing planned dates unchanged" in output,
          output[-300:])
    result = alembic("upgrade", "head")
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])

    # ------------------------------------------------------------------
    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, AuditLog, Client, ClientCVETracking,
        ClientVendor, PatchSchedule, PatchScheduleNote, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        analyst_user = create_user(db, username=CVE_NAME, password=PASSWORD)
        second_user = create_user(db, username=CVE_TWO, password=PASSWORD)
        create_user(db, username=DELIVERY_NAME, password=PASSWORD, role="delivery")
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        cve1, cve2 = CVE(cve_id="CVE-2026-10001"), CVE(cve_id="CVE-2026-10002")
        adv = dict(vendor_id=vendor.id, cvss=7.5, severity="High", published_at=now, updated_at=now,
                   source_type="html", collected_at=now)
        a1 = Advisory(advisory_id="TV-1", title="Advisory one", source_url="https://example.com/1", **adv)
        # Shares CVE 2 with TV-1.
        a2 = Advisory(advisory_id="TV-2", title="Advisory two", source_url="https://example.com/2", **adv)
        x, y = Client(name="Fake Client X"), Client(name="Fake Client Y")
        db.add_all([cve1, cve2, a1, a2, x, y])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=a1.id, cve_id=cve1.id, cvss=7.5, severity="High"),
            AdvisoryCVE(advisory_id=a1.id, cve_id=cve2.id, cvss=7.5, severity="High"),
            AdvisoryCVE(advisory_id=a2.id, cve_id=cve2.id, cvss=7.5, severity="High"),
            AdvisoryTracking(advisory_id=a1.id, status="REVIEWING"),
            AdvisoryTracking(advisory_id=a2.id, status="REVIEWING"),
            ClientVendor(client_id=x.id, vendor_id=vendor.id, analysis_enabled=True, remediation_enabled=True),
            ClientVendor(client_id=y.id, vendor_id=vendor.id, analysis_enabled=True, remediation_enabled=True),
        ])
        db.commit()
        A1, A2, X, Y, V = a1.id, a2.id, x.id, y.id, vendor.id
        analyst_id, second_id = analyst_user.id, second_user.id

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, deliverer = login(CVE_NAME), login(DELIVERY_NAME)
    anonymous = TestClient(app)

    def count(model) -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(model))

    def statuses(client_id: int, advisory_id: int | None = None) -> dict:
        """The client's CVE statuses in one advisory (TV-1 unless given)."""
        with SessionLocal() as db:
            rows = db.execute(select(CVE.cve_id, ClientCVETracking.status)
                              .join(CVE, CVE.id == ClientCVETracking.cve_id)
                              .where(ClientCVETracking.client_id == client_id,
                                     ClientCVETracking.advisory_id == (advisory_id or A1))).all()
            return dict(rows)

    def item_status(client_id: int, advisory_id: int) -> str:
        from app.services.patch_schedule import item_statuses
        with SessionLocal() as db:
            return item_statuses(db, [(advisory_id, client_id)])[(advisory_id, client_id)]

    def schedule(advisory_id: int, client_id: int):
        with SessionLocal() as db:
            return db.scalar(select(PatchSchedule).where(PatchSchedule.advisory_id == advisory_id,
                                                         PatchSchedule.client_id == client_id))

    def set_status(session, advisory_id, client_id, status, planned=None):
        body = {"status": status}
        if planned is not None:
            body["planned"] = planned
        if status == "UPDATED":
            # The item's one remediation time, required for Updated
            # (tests/test_item_time.py).
            body["time_spent"] = 60
        return session.put(f"/api/workflow/{advisory_id}/{client_id}/status", json=body)

    def all_routes():
        for route in app.routes:
            inner = route.original_router.routes if hasattr(route, "original_router") else [route]
            prefix = route.include_context.prefix if hasattr(route, "include_context") else ""
            for r in inner:
                for method in getattr(r, "methods", None) or ():
                    yield method, prefix + r.path

    trial_routes = sorted({(m, p) for m, p in all_routes() if p.startswith(TRIAL_PREFIX) and m != "HEAD"})
    values = {"advisory_id": A1, "client_id": X}

    def fill(path: str) -> str:
        for name, value in values.items():
            path = path.replace("{" + name + "}", str(value))
        return path

    tomorrow = (datetime.now(ROME) + timedelta(days=1)).date()
    in_two_days = tomorrow + timedelta(days=1)
    planned = {"date": tomorrow.isoformat(), "slots": ["08:30"], "note": NOTE_MARKER}

    # ------------------------------------------------------------------
    print("Slots: rules and labels (app/services/patch_schedule.py)")
    from app.services.patch_schedule import PlannedDateError, parse_planned, when_label

    def refused(*args, **kwargs) -> bool:
        try:
            parse_planned(*args, **kwargs)
        except PlannedDateError:
            return True
        return False

    today = datetime.now(ROME).date()
    at_11 = datetime(today.year, today.month, today.day, 11, 0, tzinfo=ROME)
    check("today 11:00: 08:30-10:30 is over, can't be chosen", refused(today, ["08:30"], now=at_11))
    check("...10:30-12:30 (in progress) can", parse_planned(today, ["10:30"], now=at_11).slots == 2)
    check("...whole day can't (one slot is over)", refused(today, ALL_FOUR, now=at_11))
    check("...14:00-16:00 + 16:00-18:00 can", parse_planned(today, ["14:00", "16:00"], now=at_11).slots == 12)
    check("today 18:00: nothing left", refused(today, ["16:00"], now=at_11.replace(hour=18)))
    check("a day before today: refused", refused(today - timedelta(days=1), ["14:00"], now=at_11))
    check("same slot twice counts once", parse_planned(tomorrow, ["14:00", "14:00"]).slots == 4)
    lunch = parse_planned(tomorrow, ["12:30"])
    check("Lunch break 12:30-14:00: bit 16, its own start / end",
          lunch.slots == 16 and lunch.starts_at.astimezone(ROME).strftime("%H:%M") == "12:30"
          and lunch.ends_at.astimezone(ROME).strftime("%H:%M") == "14:00")
    check("...with the slots around it: 10:30-16:00", parse_planned(tomorrow, ["14:00", "12:30", "10:30"]).slots == 22
          and parse_planned(tomorrow, ["10:30", "12:30", "14:00"]).ends_at.astimezone(ROME).strftime("%H:%M") == "16:00")
    check("whole day + lunch is stored as whole day (15)", parse_planned(tomorrow, ALL_FOUR + ["12:30"]).slots == 15)
    check("today 14:30: the lunch slot is over", refused(today, ["12:30"], now=at_11.replace(hour=14, minute=30)))
    planned_utc = datetime(2026, 10, 30, 7, 30, tzinfo=timezone.utc)  # 08:30 in Rome
    check("label: non-adjacent slots", when_label(planned_utc, planned_utc, 5) == "30-10-2026 08:30–10:30, 14:00–16:00",
          when_label(planned_utc, planned_utc, 5))
    check("label: whole day", when_label(planned_utc, planned_utc, 15) == "30-10-2026 whole day")
    check("label: lunch", when_label(planned_utc, planned_utc, 18)
          == "30-10-2026 10:30–12:30, 12:30–14:00 (Lunch break)", when_label(planned_utc, planned_utc, 18))
    check("label: a date from before the slots: as it is",
          when_label(planned_utc + timedelta(hours=1), None, None) == "30-10-2026 09:30")

    print("Dialog rules and labels (dashboard source, no Reflex)")
    import ast
    from datetime import date, time

    source = REPO / "dashboard/dashboard/states/patch_schedule.py"
    names = {"LOCAL_TZ", "SLOTS", "SLOT_ENDS", "LUNCH", "LUNCH_LABEL", "WORK_SLOTS", "slot_label", "is_whole_day",
             "_parse", "slots_text", "time_range", "planned_label", "slot_over", "toggle_slot", "toggle_whole_day",
             "_minutes", "covers"}
    ns = {"ZoneInfo": ZoneInfo, "datetime": datetime, "date": date, "time": time, "timezone": timezone}
    for node in ast.parse(source.read_text()).body:
        name = getattr(node, "name", None) or getattr(getattr(node, "targets", [None])[0], "id", None)
        if name in names:
            exec(compile(ast.Module([node], []), source.name, "exec"), ns)
    check("found the dialog's functions", names <= set(ns), str(names - set(ns)))
    toggle, whole = ns["toggle_slot"], ns["toggle_whole_day"]
    day = tomorrow.isoformat()
    check("one click selects a slot", toggle([], "08:30", day) == ["08:30"])
    check("another click unselects it", toggle(["08:30"], "08:30", day) == [])
    check("non-adjacent slots, kept in day order", toggle(toggle([], "14:00", day), "08:30", day) == ["08:30", "14:00"])
    check("Whole day selects all four", whole([], day) == ALL_FOUR and whole(["10:30"], day) == ALL_FOUR)
    check("Whole day again unselects them", whole(ALL_FOUR, day) == [])
    check("unselecting one slot turns Whole day off", len(toggle(ALL_FOUR, "10:30", day)) == 3)
    check("today 11:00: an over slot can't be selected", toggle([], "08:30", today.isoformat(), at_11) == [])
    check("...one in progress can", toggle([], "10:30", today.isoformat(), at_11) == ["10:30"])
    check("...Whole day can't", whole([], today.isoformat(), at_11) == [])
    check("Lunch break: selected like the others, in day order",
          toggle(toggle([], "14:00", day), "12:30", day) == ["12:30", "14:00"])
    check("Whole day selects the four, keeps lunch", whole(["12:30"], day) == ["08:30", "10:30", "12:30", "14:00", "16:00"])
    check("...and unselects only the four", whole(ALL_FOUR + ["12:30"], day) == ["12:30"])
    check("unselecting lunch keeps Whole day", ns["is_whole_day"](toggle(ALL_FOUR + ["12:30"], "12:30", day)))
    label = ns["planned_label"]
    check("label: non-adjacent", label("2026-10-30T07:30:00+00:00", "2026-10-30T15:00:00+00:00", ["08:30", "14:00"])
          == "30-10-2026 08:30–10:30, 14:00–16:00")
    check("label: whole day", label("2026-10-30T07:30:00+00:00", "2026-10-30T17:00:00+00:00", ALL_FOUR)
          == "30-10-2026 whole day")
    check("label: a date from before the slots, as it is",
          label("2026-10-30T08:30:00+00:00", "2026-10-30T09:30:00+00:00", []) == "30-10-2026 09:30–10:30")
    check("label: lunch", ns["slots_text"](["12:30", "16:00"]) == "12:30–14:00 (Lunch break), 16:00–18:00")
    check("label: whole day with lunch", ns["slots_text"](ALL_FOUR + ["12:30"]) == "whole day")
    covers = ns["covers"]
    check("clash per slot: a patch with slots takes only those", covers({"slots": ["08:30", "14:00"]}, "14:00")
          and not covers({"slots": ["08:30", "14:00"]}, "10:30"))
    check("...an older one by its start / end (09:30-11:00: both morning slots, not the afternoon)",
          covers({"slots": [], "start": "09:30", "end": "11:00"}, "08:30")
          and covers({"slots": [], "start": "09:30", "end": "11:00"}, "10:30")
          and not covers({"slots": [], "start": "09:30", "end": "11:00"}, "14:00"))
    check("...the lunch slot counts clashes too", covers({"slots": ["12:30"]}, "12:30")
          and covers({"slots": [], "start": "13:00", "end": "13:30"}, "12:30"))

    print("Calendar time grid (dashboard state)")
    sys.path.insert(0, str(REPO / "dashboard"))
    from dashboard.states import patch_schedule as ps

    def fake(key, slots, start="", end=""):
        return {"key": str(key), "advisory_id": 1, "client_id": key, "kind": "scheduled", "client": f"Fake {key}",
                "advisory": "FAKE-1", "line": "", "slots": slots, "start": start, "end": end,
                "time_label": f"{start}–{end}" if start else ""}

    blocks, all_day = ps.day_layout([fake(1, ["08:30", "14:00"]), fake(2, ["12:30"]), fake(3, ALL_FOUR)], 480)
    by = {(b["client"], b["time"]): b for b in blocks}
    check("one block per chosen slot, whole day only in the row above",
          set(by) == {("Fake 1", "08:30–10:30"), ("Fake 1", "14:00–16:00"), ("Fake 2", "12:30–14:00 (Lunch break)")}
          and [b["client"] for b in all_day] == ["Fake 3"], str(sorted(by)))
    check("real position and height: 08:30 at half past 8, 2 h; lunch 1.5 h",
          by[("Fake 1", "08:30–10:30")]["top"] == f"{ps.HOUR_PX // 2}px"
          and by[("Fake 1", "08:30–10:30")]["height"] == f"{2 * ps.HOUR_PX - 2}px"
          and by[("Fake 2", "12:30–14:00 (Lunch break)")]["top"] == f"{ps.HOUR_PX * 9 // 2}px"
          and by[("Fake 2", "12:30–14:00 (Lunch break)")]["height"] == f"{ps.HOUR_PX * 3 // 2 - 2}px")
    check("hours 08:00-18:00 by default", ps.grid_range([fake(1, ["08:30"])]) == (480, 1080))
    check("...wider for an older date outside them", ps.grid_range([fake(1, [], "07:15", "18:30")]) == (420, 1140))

    def widths(events):
        return [(b["left"], b["width"], b["more"]) for b in ps.day_layout(events, 480)[0]]

    two = widths([fake(1, ["14:00"]), fake(2, ["14:00"])])
    check("2 in a slot: half each, side by side", [w[1] for w in two] == ["calc(50.0000% - 2px)"] * 2
          and two[0][0] != two[1][0], str(two))
    three = widths([fake(i, ["14:00"]) for i in range(3)])
    check("3: a third each", {w[1] for w in three} == {"calc(33.3333% - 2px)"} and len({w[0] for w in three}) == 3)
    check("an older date overlapping a slot shares it",
          len({w[0] for w in widths([fake(1, ["08:30"]), fake(2, [], "09:00", "09:30")])}) == 2)
    check("different slots don't share", {w[1] for w in widths([fake(1, ["08:30"]), fake(2, ["10:30"])])}
          == {"calc(100.0000% - 2px)"})
    four = widths([fake(i, ["14:00"]) for i in range(4)])
    check("4: a quarter each, no '+N more'", len(four) == 4 and not any(w[2] for w in four))
    six = ps.day_layout([fake(i, ["14:00"]) for i in range(6)], 480)[0]
    more = [b for b in six if b["more"]]
    check("6: the first 3 and '+3 more' for that slot", len(six) == 4 and len(more) == 1 and more[0]["more"] == 3
          and (more[0]["more_start"], more[0]["more_end"]) == (840, 960), str(more))
    whole = ps.day_layout([fake(i, ALL_FOUR) for i in range(5)], 480)[1]
    check("whole-day row: the same rule (5: 3 and '+2 more')", [b["more"] for b in whole] == [0, 0, 0, 2])
    check("...2: half each", {b["width"] for b in ps.day_layout([fake(i, ALL_FOUR) for i in range(2)], 480)[1]}
          == {"calc(50.0000% - 2px)"})
    from dashboard.components.schedule_dialog import schedule_dialog
    from dashboard.pages.calendar_page import calendar_page
    page, dialog = str(calendar_page().render()), str(schedule_dialog().render())
    check("page: hours on the left, the whole-day row, '+N more' list, sideways scroll",
          all(word in page for word in ("grid_hours", "Whole day", "open_more", "more_events", "overflowX")))
    check("dialog: the Lunch break tile spans the row", "lunch" in dialog and "1 / -1" in dialog)

    # ------------------------------------------------------------------
    print("Switch OFF (default)")
    check("/api/features: off", analyst.get("/api/features").json() == {"patch_calendar": False})
    check("found the trial routes", len(trial_routes) >= 6, str(trial_routes))
    for method, path in trial_routes:
        response = analyst.request(method, fill(path), json={"date": tomorrow.isoformat(), "slots": ["08:30"],
                                                              "text": "x"})
        check(f"{method:6} {path} -> 404", response.status_code == 404, f"-> {response.status_code}")
        response = anonymous.request(method, fill(path))
        check(f"{method:6} {path} -> 404 logged out too", response.status_code == 404,
              f"-> {response.status_code}")
    response = set_status(analyst, A1, X, "SCHEDULED")
    check("Scheduled without a date works as today", response.status_code == 200, response.text[:200])
    check("...item is Scheduled", item_status(X, A1) == "SCHEDULED")
    response = set_status(analyst, A1, X, "REVIEWING", planned=planned)
    response = set_status(analyst, A1, X, "SCHEDULED", planned=planned)
    check("a planned date sent while off is ignored", response.status_code == 200 and count(PatchSchedule) == 0)
    response = analyst.put(f"/api/clients/{Y}/cves/CVE-2026-10001/tracking",
                           json={"advisory_id": A1, "is_affected": True, "status": "SCHEDULED"})
    check("per-CVE route: Scheduled without a date works as today", response.status_code == 200, response.text[:200])
    # Back to the start.
    for client_id in (X, Y):
        set_status(analyst, A1, client_id, "REVIEWING")
    check("reset to Reviewing", item_status(X, A1) == "REVIEWING" and item_status(Y, A1) == "REVIEWING")

    # ------------------------------------------------------------------
    os.environ["PATCH_CALENDAR_ENABLED"] = "true"
    print("Switch ON")
    check("/api/features: on", analyst.get("/api/features").json() == {"patch_calendar": True})
    for method, path in trial_routes:
        response = anonymous.request(method, fill(path))
        check(f"{method:6} {path} -> 401 logged out", response.status_code == 401, f"-> {response.status_code}")

    print("Scheduled can't be saved without a date (= the dialog's Cancel changes nothing)")
    audit_before, cves_before = count(AuditLog), statuses(X)
    response = set_status(analyst, A1, X, "SCHEDULED")
    detail = response.json().get("detail") if response.status_code == 409 else {}
    check("My Workspace route: 409 planned_date_required", response.status_code == 409
          and detail.get("code") == "planned_date_required", f"-> {response.status_code} {response.text[:200]}")
    check("...names only its own item (TV-2 shares CVE 2 but has its own status)",
          detail.get("advisory_ids") == [A1], str(detail))
    check("...nothing changed: status, audit, schedules",
          statuses(X) == cves_before and count(AuditLog) == audit_before and count(PatchSchedule) == 0)
    # CVE 2 in TV-2 (its only CVE): TV-2 becomes Scheduled.
    response = analyst.put(f"/api/clients/{Y}/cves/CVE-2026-10002/tracking",
                           json={"advisory_id": A2, "is_affected": True, "status": "SCHEDULED"})
    detail = response.json().get("detail") if response.status_code == 409 else {}
    check("per-CVE route: 409 for the item it makes Scheduled", response.status_code == 409
          and detail.get("advisory_ids") == [A2], f"-> {response.status_code} {detail}")
    check("...nothing changed", item_status(Y, A2) == "NOT_CHECKED" and count(AuditLog) == audit_before)
    yesterday = (datetime.now(ROME) - timedelta(days=1)).date().isoformat()
    for label, bad in (("past day", {"date": yesterday, "slots": ["08:30"]}),
                       ("no slot", {"date": tomorrow.isoformat(), "slots": []}),
                       ("old body (start / end, no slots)", {"date": tomorrow.isoformat(), "start": "09:00",
                                                             "end": "10:00"}),
                       ("unknown slot", {"date": tomorrow.isoformat(), "slots": ["09:00"]}),
                       ("note too long", {"date": tomorrow.isoformat(), "slots": ["08:30"], "note": "n" * 201})):
        response = set_status(analyst, A1, X, "SCHEDULED", planned=bad)
        check(f"{label}: 400, nothing changed", response.status_code == 400 and count(AuditLog) == audit_before,
              f"-> {response.status_code}")

    print("With a date: status and date together")
    response = set_status(analyst, A1, X, "SCHEDULED", planned=planned)
    check("200", response.status_code == 200, response.text[:200])
    check("item Scheduled", item_status(X, A1) == "SCHEDULED")
    row = schedule(A1, X)
    expected_start = datetime(tomorrow.year, tomorrow.month, tomorrow.day, 8, 30, tzinfo=ROME)
    check("date saved (Europe/Rome slot 08:30-10:30)", row is not None and row.starts_at == expected_start
          and row.ends_at == expected_start + timedelta(hours=2) and row.slots == 1, str(row and row.starts_at))
    check("note saved, encrypted in the database", row is not None and row.note == NOTE_MARKER
          and NOTE_MARKER not in (row.note_enc or ""))
    check("set by the login", row is not None and row.set_by_id == analyst_id)
    check("the item of the other advisory sharing the CVE is untouched (no status, no date)",
          schedule(A2, X) is None and item_status(X, A2) == "NOT_CHECKED" and statuses(X, A2) == {})
    with SessionLocal() as db:
        entries = db.scalars(select(AuditLog).where(AuditLog.entity_type == "CLIENT_PATCH_SCHEDULE")).all()
        check("audited: CREATE for the item, by the user, ids and dates",
              [e.entity_id for e in entries] == [f"{A1}:{X}"]
              and all(e.action == "CREATE" and e.username == CVE_NAME for e in entries)
              and entries[0].changes["starts_at"]["new"] == expected_start.astimezone(timezone.utc).isoformat()
              and entries[0].changes["slots"] == {"old": None, "new": ["08:30"]}
              and entries[0].changes["note_changed"] is True,
              str([(e.entity_id, e.changes) for e in entries]))
    response = analyst.put(f"/api/clients/{Y}/cves/CVE-2026-10002/tracking",
                           json={"advisory_id": A2, "is_affected": True, "status": "SCHEDULED",
                                 "planned": {"date": in_two_days.isoformat(), "slots": ["14:00"]}})
    check("per-CVE route with a date: 200", response.status_code == 200, response.text[:200])
    check("...item Scheduled with its date", item_status(Y, A2) == "SCHEDULED" and schedule(A2, Y) is not None)
    check("...the other item (still Reviewing) got none", item_status(Y, A1) == "REVIEWING" and schedule(A1, Y) is None)

    print("Change the date")
    # Non-adjacent slots: stored exactly, not as one range.
    response = analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": in_two_days.isoformat(), "slots": ["14:00", "08:30"],
                                                             "note": NOTE_MARKER + " changed"})
    check("PUT -> 200", response.status_code == 200, response.text[:200])
    row = schedule(A1, X)
    two_days_0830 = datetime(in_two_days.year, in_two_days.month, in_two_days.day, 8, 30, tzinfo=ROME)
    check("non-adjacent slots stored exactly (08:30-10:30 + 14:00-16:00), start / end around them",
          row.slots == 5 and row.starts_at == two_days_0830 and row.ends_at == two_days_0830 + timedelta(hours=7, minutes=30),
          f"{row.slots} {row.starts_at} {row.ends_at}")
    check("...the details return them in day order", response.json().get("slots") == ["08:30", "14:00"],
          str(response.json().get("slots")))
    with SessionLocal() as db:
        entry = db.scalars(select(AuditLog).where(AuditLog.entity_type == "CLIENT_PATCH_SCHEDULE",
                                                  AuditLog.action == "UPDATE")).all()
        check("audited UPDATE with old / new start and slots", len(entry) == 1 and entry[0].changes["starts_at"]["old"]
              == expected_start.astimezone(timezone.utc).isoformat() and entry[0].changes.get("note_changed") is True
              and entry[0].changes["slots"] == {"old": ["08:30"], "new": ["08:30", "14:00"]},
              str([e.changes for e in entry]))
    response = analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": in_two_days.isoformat(), "slots": ALL_FOUR,
                                                             "note": NOTE_MARKER + " changed"})
    check("whole day: all four slots (15), 08:30-18:00", response.status_code == 200 and schedule(A1, X).slots == 15
          and schedule(A1, X).ends_at == two_days_0830 + timedelta(hours=9, minutes=30), response.text[:200])
    response = analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": in_two_days.isoformat(), "slots": ["08:30", "16:00"],
                                                             "note": NOTE_MARKER + " changed"})
    with SessionLocal() as db:
        history = db.execute(text("SELECT old_slots, new_slots FROM workflow_history WHERE kind = 'planned_date' "
                                  "ORDER BY id DESC LIMIT 1")).one()
    check("whole day -> 08:30 + 16:00 (same start and end): stored and in the history",
          response.status_code == 200 and schedule(A1, X).slots == 9 and tuple(history) == (15, 9), str(tuple(history)))
    response = analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": in_two_days.isoformat(),
                                                             "slots": ["12:30", "16:00"],
                                                             "note": NOTE_MARKER + " changed"})
    check("Lunch break saved (the database check allows it) and returned",
          response.status_code == 200 and schedule(A1, X).slots == 24
          and response.json().get("slots") == ["12:30", "16:00"], response.text[:200])
    analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": in_two_days.isoformat(), "slots": ["08:30", "16:00"],
                                                  "note": NOTE_MARKER + " changed"})
    response = analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": yesterday, "slots": ["08:30"]})
    check("past date -> 400", response.status_code == 400)
    response = analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": in_two_days.isoformat(), "slots": []})
    check("no slot -> 400", response.status_code == 400 and schedule(A1, X).slots == 9)

    print("Calendar events")
    analyst.put(f"/api/assignments/{A1}/{X}/update", json={"assignee_id": second_id})
    events = analyst.get(f"{TRIAL_PREFIX}/events", params={"start": tomorrow.isoformat(),
                                                           "end": in_two_days.isoformat()}).json()
    mine = [e for e in events if (e["advisory_id"], e["client_id"]) == (A1, X)]
    check("two events in range", len(events) == 2, str(len(events)))
    check("event: client name, advisory, CVE IDs, assignee, time",
          mine and mine[0]["client_name"] == "Fake Client X" and mine[0]["advisory_ref"] == "TV-1"
          and mine[0]["cve_ids"] == ["CVE-2026-10001", "CVE-2026-10002"] and mine[0]["assignee"] == CVE_TWO
          and mine[0]["starts_at"].startswith(in_two_days.isoformat())
          and mine[0]["slots"] == ["08:30", "16:00"], str(mine))
    check("events don't carry the note", mine and "note" not in mine[0] and NOTE_MARKER not in str(events))
    two = login(CVE_TWO)
    only_mine = two.get(f"{TRIAL_PREFIX}/events", params={"employee": "mine"}).json()
    check("filter: only mine", [(e["advisory_id"], e["client_id"]) for e in only_mine] == [(A1, X)], str(only_mine))
    check("filter: client", len(analyst.get(f"{TRIAL_PREFIX}/events", params={"client_id": Y}).json()) == 1)
    check("filter: vendor", len(analyst.get(f"{TRIAL_PREFIX}/events", params={"vendor_id": V}).json()) == 2)
    check("filter: vendor name", len(analyst.get(f"{TRIAL_PREFIX}/events", params={"vendor": "TestVendor"}).json()) == 2
          and analyst.get(f"{TRIAL_PREFIX}/events", params={"vendor": "Other"}).json() == [])
    check("filter: status", len(analyst.get(f"{TRIAL_PREFIX}/events", params={"status": "UPDATED"}).json()) == 0)
    check("filter: bad status 400", analyst.get(f"{TRIAL_PREFIX}/events", params={"status": "X"}).status_code == 400)
    check("outside the range: none", analyst.get(f"{TRIAL_PREFIX}/events", params={
        "start": yesterday, "end": yesterday}).json() == [])
    dates = analyst.get(f"{TRIAL_PREFIX}/dates", params=[("item", f"{A1}:{X}"), ("item", f"{A1}:{Y}")]).json()
    check("dates for page rows: only items with one", [(d["advisory_id"], d["client_id"]) for d in dates]
          == [(A1, X)] and set(dates[0]) == {"advisory_id", "client_id", "starts_at", "ends_at", "slots", "overdue"}
          and dates[0]["slots"] == ["08:30", "16:00"], str(dates))

    print("Overdue and the week card")
    with SessionLocal() as db:
        # Also a date from before the slots: no slots, its own start / end.
        db.execute(text("UPDATE patch_schedules SET starts_at = :t, ends_at = :e, slots = NULL "
                        "WHERE advisory_id = :a AND client_id = :c"),
                   {"t": datetime.now(timezone.utc) - timedelta(days=2),
                    "e": datetime.now(timezone.utc) - timedelta(days=2) + timedelta(minutes=45), "a": A2, "c": Y})
        db.commit()
    events = analyst.get(f"{TRIAL_PREFIX}/events", params={"overdue": "true"}).json()
    check("overdue: planned day passed, not Updated", [(e["advisory_id"], e["client_id"]) for e in events]
          == [(A2, Y)] and events[0]["overdue"] is True, str(events))
    check("a date from before the slots is shown as it is (no slots, its start / end)",
          events and events[0]["slots"] == [] and events[0]["ends_at"] is not None, str(events))
    def pairs(**params):
        response = analyst.get(f"{TRIAL_PREFIX}/events", params=params)
        return [(e["advisory_id"], e["client_id"]) for e in response.json()]

    check("status filter Overdue: only the overdue one", pairs(status="OVERDUE") == [(A2, Y)], str(pairs(status="OVERDUE")))
    check("status filter Scheduled: not the overdue one", (A2, Y) not in pairs(status="SCHEDULED")
          and (A1, X) in pairs(status="SCHEDULED"), str(pairs(status="SCHEDULED")))
    check("no status filter: all of them", {(A1, X), (A2, Y)} <= set(pairs()))
    detail = analyst.get(f"{TRIAL_PREFIX}/{A1}/{X}").json()
    check("details of a Scheduled item: not marked Updated, no time",
          detail.get("marked_updated_at") is None and detail.get("marked_updated_by") is None
          and detail.get("time_minutes") == 0 and detail.get("cve_times") == [], str(detail)[:300])
    summary = analyst.get(f"{TRIAL_PREFIX}/week-summary").json()
    check("week summary: overdue 1", summary.get("overdue") == 1, str(summary))
    with SessionLocal() as db:
        from app.services.patch_schedule import list_events, week_summary
        from app.db.models import User
        user = db.get(User, analyst_id)
        s = week_summary(db, user)
        expected = len(list_events(db, user=user, start=s["week_start"], end=s["week_end"]))
    check("week summary: this week's count", summary.get("count") == expected, f"{summary} vs {expected}")

    print("Notes")
    response = analyst.post(f"{TRIAL_PREFIX}/{A1}/{X}/notes",
                            json={"text": EVENT_NOTE_MARKER, "author": "Someone Else", "author_name": "Someone Else"})
    check("CVE user adds a note", response.status_code == 201, response.text[:200])
    check("author is the login, not the request", response.json().get("author") == CVE_NAME)
    with SessionLocal() as db:
        note = db.scalar(select(PatchScheduleNote))
        check("stored: author id, encrypted text", note.author_id == analyst_id
              and EVENT_NOTE_MARKER not in (note.text_enc or ""))
    detail = deliverer.get(f"{TRIAL_PREFIX}/{A1}/{X}").json()
    check("Delivery reads the details and notes", detail.get("client_name") == "Fake Client X"
          and [n["text"] for n in detail.get("notes", [])] == [EVENT_NOTE_MARKER] and detail.get("note"), str(detail)[:200])
    check("empty note -> 400", analyst.post(f"{TRIAL_PREFIX}/{A1}/{X}/notes", json={"text": "  "}).status_code == 400)
    check("note on an item without a planned patch -> 404",
          analyst.post(f"{TRIAL_PREFIX}/{A1}/{Y}/notes", json={"text": "x"}).status_code == 404)

    print("Delivery: 403 on every write")
    before = (count(PatchSchedule), count(PatchScheduleNote), count(AuditLog))
    for method, path, body in (
        ("PUT", f"{TRIAL_PREFIX}/{A1}/{X}", {"date": in_two_days.isoformat(), "slots": ["10:30"]}),
        ("POST", f"{TRIAL_PREFIX}/{A1}/{X}/notes", {"text": "x"}),
        ("PUT", f"/api/workflow/{A1}/{Y}/status", {"status": "SCHEDULED", "planned": planned}),
        ("PUT", f"/api/clients/{Y}/cves/CVE-2026-10002/tracking",
         {"advisory_id": A2, "status": "SCHEDULED", "planned": planned}),
    ):
        response = deliverer.request(method, path, json=body)
        check(f"{method} {path} -> 403", response.status_code == 403, f"-> {response.status_code}")
    check("...nothing changed", (count(PatchSchedule), count(PatchScheduleNote), count(AuditLog)) == before)
    for path in ("/events", "/week-summary", f"/{A1}/{X}"):
        check(f"Delivery reads {path}", deliverer.get(TRIAL_PREFIX + path).status_code == 200)

    print("Updated keeps the date; back to Reviewing removes it")
    response = set_status(analyst, A1, X, "UPDATED")
    check("Updated: 200", response.status_code == 200, response.text[:200])
    check("...date kept", schedule(A1, X) is not None)
    check("...still shown, not overdue", [d["overdue"] for d in analyst.get(
        f"{TRIAL_PREFIX}/dates", params={"item": f"{A1}:{X}"}).json()] == [False])
    check("...in the Calendar on its planned date, status filter Updated",
          [(e["advisory_id"], e["client_id"], e["status"], e["starts_at"][:10]) for e in analyst.get(
              f"{TRIAL_PREFIX}/events", params={"status": "UPDATED"}).json()]
          == [(A1, X, "UPDATED", schedule(A1, X).starts_at.astimezone(timezone.utc).isoformat()[:10])])
    detail = analyst.get(f"{TRIAL_PREFIX}/{A1}/{X}").json()
    check("details: marked Updated when and by whom, and the item's one remediation time (no per-CVE list)",
          detail.get("status") == "UPDATED" and detail.get("marked_updated_by") == CVE_NAME
          and detail.get("marked_updated_at") and detail.get("time_minutes") == 60
          and detail.get("cve_times") == [], str(detail)[:400])
    check("...Delivery sees them too", deliverer.get(f"{TRIAL_PREFIX}/{A1}/{X}").json().get("time_minutes") == 60)
    check("changing an Updated item's date -> 409",
          analyst.put(f"{TRIAL_PREFIX}/{A1}/{X}", json={"date": in_two_days.isoformat(), "slots": ["10:30"]}).status_code == 409)
    response = set_status(analyst, A1, X, "SCHEDULED")
    detail = response.json().get("detail", {}) if response.status_code == 409 else {}
    check("Updated -> Scheduled asks again, with the old date", response.status_code == 409
          and str(A1) in detail.get("current", {}), str(detail))
    response = set_status(analyst, A1, X, "REVIEWING")
    check("Reviewing: 200", response.status_code == 200)
    check("...date removed", schedule(A1, X) is None)
    with SessionLocal() as db:
        deleted = db.scalars(select(AuditLog).where(AuditLog.entity_type == "CLIENT_PATCH_SCHEDULE",
                                                    AuditLog.action == "DELETE")).all()
        check("...audited DELETE with the old date and the new status",
              len(deleted) == 1 and all(e.changes["status"] == "REVIEWING" and e.changes["starts_at"]["new"] is None
                                        for e in deleted), str([e.changes for e in deleted]))
    check("notes stay with the item", count(PatchScheduleNote) == 1)
    check("details of an item without a planned patch -> 404", analyst.get(f"{TRIAL_PREFIX}/{A1}/{X}").status_code == 404)

    print("Cancel schedule")
    response = set_status(analyst, A1, X, "SCHEDULED", planned=planned)
    check("scheduled again with a date", response.status_code == 200 and schedule(A1, X) is not None)
    # TV-2 (shares CVE 2) Scheduled for X too, with its own date.
    response = set_status(analyst, A2, X, "SCHEDULED", planned={"date": in_two_days.isoformat(), "slots": ["14:00"]})
    check("the other advisory's item Scheduled too", response.status_code == 200 and schedule(A2, X) is not None)
    week_before = analyst.get(f"{TRIAL_PREFIX}/week-summary").json()
    before = (count(PatchSchedule), count(PatchScheduleNote), count(AuditLog), statuses(X))
    response = deliverer.post(f"{TRIAL_PREFIX}/{A1}/{X}/cancel", json={"reason": "x"})
    check("Delivery: cancel -> 403", response.status_code == 403, f"-> {response.status_code}")
    check("...nothing changed", (count(PatchSchedule), count(PatchScheduleNote), count(AuditLog), statuses(X)) == before)
    notes_before = count(PatchScheduleNote)
    response = analyst.post(f"{TRIAL_PREFIX}/{A1}/{X}/cancel",
                            json={"reason": REASON_MARKER, "author": "Someone Else"})
    check("CVE user: cancel -> 204", response.status_code == 204, f"-> {response.status_code} {response.text[:200]}")
    check("...date removed", schedule(A1, X) is None)
    check("...item back to Reviewing", item_status(X, A1) == "REVIEWING")
    check("...all its CVEs back to Reviewing, the shared one too (in TV-1)",
          statuses(X) == {"CVE-2026-10001": "REVIEWING", "CVE-2026-10002": "REVIEWING"}, str(statuses(X)))
    check("...the other advisory's item sharing the CVE keeps its status and date",
          item_status(X, A2) == "SCHEDULED" and schedule(A2, X) is not None
          and statuses(X, A2) == {"CVE-2026-10002": "SCHEDULED"}, str(statuses(X, A2)))
    with SessionLocal() as db:
        notes = db.scalars(select(PatchScheduleNote).where(PatchScheduleNote.advisory_id == A1,
                                                           PatchScheduleNote.client_id == X)
                           .order_by(PatchScheduleNote.id)).all()
        check("...reason added as a note by the login, earlier notes kept",
              count(PatchScheduleNote) == notes_before + 1 and len(notes) == 2
              and notes[0].text == EVENT_NOTE_MARKER and REASON_MARKER in notes[-1].text
              and notes[-1].text.startswith(f"Patch planned for {tomorrow.strftime('%d-%m-%Y')} 08:30–10:30 cancelled")
              and notes[-1].author_id == analyst_id, str([n.text for n in notes]))
        cancelled = db.scalars(select(AuditLog).where(AuditLog.entity_type == "CLIENT_PATCH_SCHEDULE",
                                                      AuditLog.entity_id == f"{A1}:{X}",
                                                      AuditLog.action == "DELETE")
                               .order_by(AuditLog.id.desc())).first()
        check("...audited: ids, old date, cancelled",
              cancelled is not None and cancelled.changes.get("cancelled") is True
              and cancelled.changes["starts_at"]["old"] == expected_start.astimezone(timezone.utc).isoformat()
              and cancelled.changes["starts_at"]["new"] is None and cancelled.username == CVE_NAME
              and cancelled.changes["slots"] == {"old": ["08:30"], "new": None},
              str(cancelled and cancelled.changes))
    events = analyst.get(f"{TRIAL_PREFIX}/events").json()
    check("...gone from the Calendar", all((e["advisory_id"], e["client_id"]) != (A1, X) for e in events), str(events))
    week_after = analyst.get(f"{TRIAL_PREFIX}/week-summary").json()
    check("...gone from the week card", week_after["count"] <= week_before["count"]
          and week_after["count"] == len(analyst.get(f"{TRIAL_PREFIX}/events", params={
              "start": week_after["week_start"], "end": week_after["week_end"]}).json()),
          f"{week_before} -> {week_after}")
    response = analyst.post(f"{TRIAL_PREFIX}/{A1}/{X}/cancel", json={})
    check("cancel an item that isn't Scheduled -> 409", response.status_code == 409, f"-> {response.status_code}")
    y_in_tv1 = statuses(Y)
    response = analyst.post(f"{TRIAL_PREFIX}/{A2}/{Y}/cancel", json={"reason": "x"})
    check("cancel when every CVE is shared with another advisory (overdue item) -> 204",
          response.status_code == 204, f"-> {response.status_code} {response.text[:200]}")
    check("...TV-2 back to Reviewing, no date; overdue count drops", item_status(Y, A2) == "REVIEWING"
          and schedule(A2, Y) is None and analyst.get(f"{TRIAL_PREFIX}/week-summary").json()["overdue"] == 0)
    check("...TV-1 (same CVE) untouched", statuses(Y) == y_in_tv1, str(statuses(Y)))
    set_status(analyst, A1, X, "SCHEDULED", planned=planned)
    notes_before = count(PatchScheduleNote)
    response = analyst.post(f"{TRIAL_PREFIX}/{A1}/{X}/cancel", json={"reason": "  "})
    check("cancel without a reason -> 204, no note added",
          response.status_code == 204 and count(PatchScheduleNote) == notes_before
          and schedule(A1, X) is None and item_status(X, A1) == "REVIEWING"
          and item_status(X, A2) == "SCHEDULED" and schedule(A2, X) is not None, f"-> {response.status_code}")
    set_status(analyst, A1, X, "SCHEDULED", planned=planned)
    audit_before = count(AuditLog)
    response = analyst.post(f"{TRIAL_PREFIX}/{A1}/{X}/cancel", json={"reason": "r" * 2001})
    check("reason too long -> 400, nothing changed", response.status_code == 400 and schedule(A1, X) is not None
          and item_status(X, A1) == "SCHEDULED" and count(AuditLog) == audit_before, f"-> {response.status_code}")
    response = set_status(analyst, A1, X, "REVIEWING")
    set_status(analyst, A2, X, "REVIEWING")
    check("reset to Reviewing", response.status_code == 200 and schedule(A1, X) is None and schedule(A2, X) is None)

    print("F4: no note text in the audit log")
    with engine.connect() as conn:
        dump = " ".join(map(repr, conn.execute(text("SELECT * FROM audit_logs")).all()))
    check("no note marker in any audit row", NOTE_MARKER not in dump and EVENT_NOTE_MARKER not in dump
          and REASON_MARKER not in dump)
    check("no client name in any audit row", "Fake Client" not in dump)

    # ------------------------------------------------------------------
    os.environ["PATCH_CALENDAR_ENABLED"] = "false"
    print("Switched off again")
    rows_before = count(PatchSchedule), count(PatchScheduleNote)
    for method, path in trial_routes:
        response = analyst.request(method, fill(path), json={"date": tomorrow.isoformat(), "slots": ["08:30"],
                                                              "text": "x"})
        check(f"{method:6} {path} -> 404", response.status_code == 404, f"-> {response.status_code}")
    response = set_status(analyst, A1, Y, "SCHEDULED")
    check("Scheduled without a date works again", response.status_code == 200 and item_status(Y, A1) == "SCHEDULED")
    response = set_status(analyst, A1, Y, "REVIEWING")
    check("leaving Scheduled doesn't touch the table", response.status_code == 200
          and (count(PatchSchedule), count(PatchScheduleNote)) == rows_before)

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_patch_schedule() -> None:
    # Separate process: each run needs its own database, and the app's
    # engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
