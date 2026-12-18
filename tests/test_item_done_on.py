"""
"Done on" for Updated items (app/services/item_done_on.py, migration
d2a7f4c9e1b6): one optional date (+ slots) per client + advisory.

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), fake data and throwaway keys only:

- parsing: a day, a slot, the lunch slot, whole day (= 15); today or
  earlier only; today, a slot not started yet refused; "" = remove
- the 409 that opens the Time spent popup says whether Done on is
  offered and pre-fills the one entered earlier
- per CVE (advisory / client page) and per item (Workflow, My Workspace,
  Calendar): saved with the times; not sent = nothing (as before); a
  future date = 400 and nothing saved; one per item, the last one wins
- workflow history (trigger): kind done_on, changed_at = recorded,
  new_starts_at = the Done on; removal recorded too; audited with dates
  only, no client value
- the pencil (time-spent route): change or remove it; not for an item
  without an Updated CVE
- tidied: no Updated CVE left, or a planned date (Calendar on): removed;
  an item with a planned date is not offered it and refuses it (400)
- Calendar: an Updated item with a Done on shows on that day / slot,
  status Updated, done_on true, never overdue; its details say "Done on"
- Reports (the service, fake data): Updated date, Published -> Updated,
  per month, detail list and "Date of the work" use the Done on
- advisory page time data: the client's Done on and whether allowed
- Delivery 403; the collector role can't read the table
- migration: downgrade (counts only) and upgrade again
- dashboard: the popup's helpers and field

    .venv/bin/python tests/test_item_done_on.py
"""

import json
import os
import subprocess
import sys
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
MARK = "ZZ-DONE-ON-MARK-5521"
ROME = ZoneInfo("Europe/Rome")
CVE_NAME, DELIVERY_NAME = "Fake Analyst", "Fake Delivery"
C1, C2, C3 = "CVE-2026-71001", "CVE-2026-71002", "CVE-2026-71003"


def main() -> int:
    tmp = temp_dir("done-on-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    os.environ.pop("PATCH_CALENDAR_ENABLED", None)
    os.environ.pop("REPORT_ANALYSIS_MINUTES", None)
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(REPO / "dashboard"))
    port = urlparse(url.replace("postgresql+psycopg", "postgresql")).port

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                              cwd=REPO, env=os.environ, capture_output=True, text=True)

    from sqlalchemy import create_engine, text

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as connection:
            return connection.execute(text(statement), params)

    result = alembic("upgrade", "head")
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "postgres", "-d", "security_monitor", "-f", str(REPO / "deploy/db/collector_role.sql")],
                   check=True, capture_output=True)

    from fastapi.testclient import TestClient

    from app.db.models import CVE, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientVendor, User, Vendor
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services import item_done_on, reports
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    today = now.astimezone(ROME).date()
    with SessionLocal() as db:
        create_user(db, username=CVE_NAME, password=PASSWORD)
        create_user(db, username=DELIVERY_NAME, password=PASSWORD, role="delivery")
        vendor = Vendor(name="DoneVendor")
        db.add(vendor)
        db.flush()
        cve1, cve2, cve3 = CVE(cve_id=C1), CVE(cve_id=C2), CVE(cve_id=C3)
        adv = dict(vendor_id=vendor.id, cvss=7.5, severity="High", updated_at=now, source_type="html",
                   collected_at=now)
        # A1: CVE 1 + 2 (published 50 days ago). A2: CVE 3.
        a1 = Advisory(advisory_id="DN-1", title="Advisory one", source_url="https://example.invalid/1",
                      published_at=now - timedelta(days=50), **adv)
        a2 = Advisory(advisory_id="DN-2", title="Advisory two", source_url="https://example.invalid/2",
                      published_at=now - timedelta(days=5), **adv)
        x, y = Client(name=f"Fake Client X {MARK}"), Client(name=f"Fake Client Y {MARK}")
        db.add_all([cve1, cve2, cve3, a1, a2, x, y])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=a1.id, cve_id=cve1.id), AdvisoryCVE(advisory_id=a1.id, cve_id=cve2.id),
            AdvisoryCVE(advisory_id=a2.id, cve_id=cve3.id),
            *[AdvisoryTracking(advisory_id=a.id, status="APPLICABLE") for a in (a1, a2)],
            ClientVendor(client_id=x.id, vendor_id=vendor.id), ClientVendor(client_id=y.id, vendor_id=vendor.id),
        ])
        db.commit()
        A1, A2, X, Y = a1.id, a2.id, x.id, y.id

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, deliverer = login(CVE_NAME), login(DELIVERY_NAME)

    def per_cve(client_id, cve, advisory_id, status="UPDATED", **extra):
        return analyst.put(f"/api/clients/{client_id}/cves/{cve}/tracking",
                           json={"advisory_id": advisory_id, "status": status, "is_affected": True, **extra})

    def per_item(client_id, advisory_id, status="UPDATED", session=None, **extra):
        return (session or analyst).put(f"/api/workflow/{advisory_id}/{client_id}/status",
                                        json={"status": status, **extra})

    def row(advisory_id, client_id):
        return sql("SELECT starts_at, ends_at, slots FROM client_item_done_on WHERE advisory_id = :a "
                   "AND client_id = :c", a=advisory_id, c=client_id).first()

    def local(day: date, hhmm: str = "00:00") -> datetime:
        return datetime.combine(day, time.fromisoformat(hhmm), tzinfo=ROME).astimezone(timezone.utc)

    def history():
        return sql("SELECT actor_name, changed_at, advisory_id, client_id, old_starts_at, new_starts_at, "
                   "new_ends_at, new_slots FROM workflow_history WHERE kind = 'done_on' ORDER BY id").all()

    # ------------------------------------------------------------------
    print("Parsing")
    noon = datetime.combine(today, time(12, 0), tzinfo=ROME)
    week = today - timedelta(days=7)
    parsed = item_done_on.parse({"date": week.isoformat(), "slots": ["08:30"]}, now=noon)
    check("a day and a slot: start / end of the slot (UTC), slots 1",
          (parsed.starts_at, parsed.ends_at, parsed.slots) == (local(week, "08:30"), local(week, "10:30"), 1))
    parsed = item_done_on.parse({"date": week.isoformat()}, now=noon)
    check("a day without slot: that day's 00:00 (Rome), no end, no slots",
          (parsed.starts_at, parsed.ends_at, parsed.slots) == (local(week), None, None))
    parsed = item_done_on.parse({"date": week.isoformat(), "slots": ["12:30"]}, now=noon)
    check("the Lunch break slot (16)", (parsed.slots, parsed.ends_at) == (16, local(week, "14:00")))
    parsed = item_done_on.parse({"date": week.isoformat(), "slots": ["08:30", "10:30", "14:00", "16:00"]}, now=noon)
    check("whole day = 15, 08:30-18:00", (parsed.slots, parsed.starts_at, parsed.ends_at)
          == (15, local(week, "08:30"), local(week, "18:00")))
    check("today, a slot already started: allowed",
          item_done_on.parse({"date": today.isoformat(), "slots": ["10:30"]}, now=noon).slots == 2)
    for label, sent in (("tomorrow", {"date": (today + timedelta(days=1)).isoformat()}),
                       ("today, a slot not started yet", {"date": today.isoformat(), "slots": ["14:00"]}),
                       ("not a date", {"date": "12-11-2026"}), ("unknown slot", {"date": week.isoformat(),
                                                                                 "slots": ["09:00"]})):
        try:
            item_done_on.parse(sent, now=noon)
            ok = False
        except item_done_on.DoneOnError:
            ok = True
        check(f"refused: {label}", ok)
    check('"" = remove; not sent = nothing', item_done_on.parse({"date": ""}) == item_done_on.CLEAR
          and item_done_on.parse(None) is None)

    # ------------------------------------------------------------------
    print("Per CVE (advisory / client page)")
    first = per_cve(X, C1, A1)
    detail = first.json().get("detail", {})
    check("409 time_spent_required offers Done on, nothing entered yet",
          first.status_code == 409 and detail.get("done_on") == {"allowed": True, "current": None}, first.text[:300])
    future = per_cve(X, C1, A1, time_spent={C1: 30}, done_on={"date": (today + timedelta(days=2)).isoformat()})
    check("a future Done on: 400, nothing saved", future.status_code == 400 and "future" in future.text
          and sql("SELECT count(*) FROM client_cve_tracking WHERE client_id = :c AND status = 'UPDATED'",
                  c=X).scalar() == 0, future.text[:200])
    ten = today - timedelta(days=10)
    saved = per_cve(X, C1, A1, time_spent={C1: 30}, done_on={"date": ten.isoformat(), "slots": ["08:30"]})
    check("with the time: saved, that day 08:30-10:30", saved.status_code == 200
          and tuple(row(A1, X)) == (local(ten, "08:30"), local(ten, "10:30"), 1), saved.text[:200])
    rows = history()
    check("history: kind done_on, recorded now by the analyst, Done on as new_starts_at",
          len(rows) == 1 and rows[0].actor_name == CVE_NAME and rows[0].new_starts_at == local(ten, "08:30")
          and rows[0].new_slots == 1 and rows[0].old_starts_at is None
          and abs((rows[0].changed_at - now).total_seconds()) < 600, str(rows))
    check("the advisory's other CVE came along (Updated together), one Done on for the item",
          sql("SELECT count(*) FROM client_cve_tracking WHERE client_id = :c AND advisory_id = :a "
              "AND status = 'UPDATED'", c=X, a=A1).scalar() == 2
          and sql("SELECT count(*) FROM client_item_done_on").scalar() == 1)
    five = today - timedelta(days=5)
    analyst.put(f"/api/clients/{X}/cves/{C2}/time-spent",
                json={"advisory_id": A1, "minutes": 30, "done_on": {"date": five.isoformat()}})
    check("one per item: the last one entered wins (the pencil; a day, no slot)",
          tuple(row(A1, X)) == (local(five), None, None)
          and sql("SELECT count(*) FROM client_item_done_on").scalar() == 1)
    nothing = per_cve(Y, C3, A2, time_spent={C3: 20})
    check("without a Done on: nothing stored (the moment of saving counts, as before)",
          nothing.status_code == 200 and row(A2, Y) is None)

    print("Per item (Workflow, My Workspace, Calendar)")
    check("409 offers it", per_item(Y, A1).json()["detail"]["done_on"]["allowed"] is True)
    item = per_item(Y, A1, time_spent={C1: 40}, done_on={"date": ten.isoformat(),
                                                         "slots": ["08:30", "10:30", "14:00", "16:00"]})
    check("saved with the times: whole day", item.status_code == 200 and row(A1, Y).slots == 15, item.text[:200])
    bad = per_item(X, A2, time_spent={C3: 10}, done_on={"date": "yesterday"})
    check("a bad date: 400, nothing saved", bad.status_code == 400 and sql(
        "SELECT count(*) FROM client_cve_tracking WHERE client_id = :c AND advisory_id = :a",
        c=X, a=A2).scalar() == 0, bad.text[:200])

    print("The pencil (advisory page)")
    times = analyst.get(f"/api/advisories/{A1}/clients/time-spent").json()
    x_times = next(c for c in times["clients"] if c["client_id"] == X)
    check("time data: the client's Done on and that it's allowed",
          x_times["done_on"] == {"date": five.isoformat(), "slots": [], "label": five.strftime("%d-%m-%Y")}
          and x_times["done_on_allowed"] is True, str(x_times))
    three = today - timedelta(days=3)
    pencil = analyst.put(f"/api/clients/{X}/cves/{C1}/time-spent",
                         json={"advisory_id": A1, "minutes": 35, "done_on": {"date": three.isoformat(),
                                                                             "slots": ["12:30"]}})
    check("change it with the time", pencil.status_code == 200 and tuple(row(A1, X))
          == (local(three, "12:30"), local(three, "14:00"), 16), pencil.text[:200])
    pencil = analyst.put(f"/api/clients/{X}/cves/{C1}/time-spent",
                         json={"advisory_id": A1, "minutes": 35, "done_on": {"date": ""}})
    check("remove it", pencil.status_code == 200 and row(A1, X) is None)
    check("history: the removal too (new_starts_at NULL)", history()[-1].new_starts_at is None
          and history()[-1].old_starts_at == local(three, "12:30"))
    analyst.put(f"/api/clients/{X}/cves/{C1}/time-spent",
                json={"advisory_id": A1, "minutes": 35, "done_on": {"date": five.isoformat()}})
    check("set again with the pencil", row(A1, X) is not None)
    denied = deliverer.put(f"/api/clients/{X}/cves/{C1}/time-spent",
                           json={"advisory_id": A1, "minutes": 35, "done_on": {"date": ""}})
    check("Delivery: 403, nothing changed", denied.status_code == 403 and row(A1, X) is not None)

    # ------------------------------------------------------------------
    print("Calendar (trial on)")
    os.environ["PATCH_CALENDAR_ENABLED"] = "true"
    events = analyst.get("/api/patch-schedule/events").json()
    done = [e for e in events if e["done_on"]]
    check("Updated items with a Done on and no planned date are shown: on that day, Updated, never overdue",
          sorted((e["advisory_id"], e["client_id"]) for e in done) == sorted([(A1, X), (A1, Y)])
          and all(e["status"] == "UPDATED" and not e["overdue"] for e in done)
          and next(e for e in done if e["client_id"] == Y)["slots"] == ["08:30", "10:30", "14:00", "16:00"],
          json.dumps(events)[:400])
    only_updated = analyst.get("/api/patch-schedule/events", params={"status": "UPDATED"}).json()
    overdue = analyst.get("/api/patch-schedule/events", params={"status": "OVERDUE"}).json()
    check("...in the Updated filter, not in Overdue", any(e["done_on"] for e in only_updated)
          and not any(e["done_on"] for e in overdue))
    ranged = analyst.get("/api/patch-schedule/events",
                         params={"start": ten.isoformat(), "end": ten.isoformat()}).json()
    check("...day filter on the Done on", [(e["advisory_id"], e["client_id"]) for e in ranged if e["done_on"]]
          == [(A1, Y)], str(ranged))
    item_detail = analyst.get(f"/api/patch-schedule/{A1}/{X}").json()
    check("item details: done_on and its label", item_detail.get("done_on") is True
          and item_detail.get("done_on_label") == five.strftime("%d-%m-%Y"), str(item_detail)[:300])
    # A planned date: not offered, refused, and it removes a Done on.
    day_after = (today + timedelta(days=2)).isoformat()
    sched = per_item(X, A2, status="SCHEDULED", planned={"date": day_after, "slots": ["08:30"]})
    check("an item gets a planned date (Scheduled)", sched.status_code == 200, sched.text[:200])
    planned = per_item(X, A2)
    check("Scheduled -> Updated with a planned date: Done on not offered",
          planned.status_code == 409 and planned.json()["detail"]["done_on"] == {"allowed": False, "current": None})
    refused = per_item(X, A2, time_spent={C3: 25}, done_on={"date": five.isoformat()})
    check("...and refused if sent anyway (400, nothing saved)", refused.status_code == 400
          and "planned date" in refused.text and row(A2, X) is None, refused.text[:200])
    back = per_item(Y, A1, status="SCHEDULED", planned={"date": day_after, "slots": ["10:30"]})
    check("an item with a Done on that gets a planned date loses the Done on",
          back.status_code == 200 and row(A1, Y) is None, back.text[:200])
    os.environ.pop("PATCH_CALENDAR_ENABLED")

    # ------------------------------------------------------------------
    print("Reports (the service, fake data)")
    with SessionLocal() as db:
        user = db.query(User).filter(User.username == CVE_NAME).one()

        def report(factors, start, end, basis):
            request = reports.parse_request("client", [X], start.isoformat(), end.isoformat(), basis, factors, [])
            built = reports.build(db, request, user=user, detail_limit=None)
            tables = {t["key"]: t for t in built["tables"]}
            summary = tables.get("summary")
            values = dict(zip([c["label"] for c in summary["columns"]], summary["rows"][0])) if summary else {}
            return values, tables

        published = today - timedelta(days=50)
        values, tables = report(["published_to_updated", "detail", "trend"], published - timedelta(days=1),
                                today, "published")
        expected = round((local(five) - (now - timedelta(days=50))).total_seconds() / 86400, 1)
        check(f"Published -> Updated: to the Done on ({expected} days), not to today (50)",
              values.get("Published → Updated (days)") == expected, str(values))
        detail_rows = [r for r in tables["detail"]["rows"] if r[2] == "DN-1"]
        check("detail list: Updated = the Done on date", {r[11] for r in detail_rows} == {five.strftime("%d-%m-%Y")},
              str(detail_rows))
        trend = {r[0]: r[3] for r in tables["trend"]["rows"]}
        check("per month, published date: grouped by the advisory's published month",
              trend.get(published.strftime("%m-%Y"), 0) >= 2, str(trend))
        _, work_tables = report(["trend"], published, today, "work")
        trend = {r[0]: r[3] for r in work_tables["trend"]["rows"]}
        check("per month, date of the work: the CVEs counted Updated in the Done on's month",
              trend.get(five.strftime("%m-%Y"), 0) >= 2, str(trend))
        values, _ = report(["remediation"], five, five, "work")
        check("date of the work = the Done on day: the item's one remediation time counts (35 min, the "
              "pencil's correction; one time per client + advisory)",
              values.get("Remediation time") == 35, str(values))
        values, _ = report(["remediation"], today, today, "work")
        check("date of the work = today (when it was recorded): its time doesn't count",
              values.get("Remediation time") == 0, str(values))
        request = reports.parse_request("client", [Y], today.isoformat(), today.isoformat(), "work",
                                        ["remediation"], [])
        built = reports.build(db, request, user=user, detail_limit=None)
        summary = built["tables"][0]
        y_values = dict(zip([c["label"] for c in summary["columns"]], summary["rows"][0]))
        check("...items without a Done on still count today (Y: DN-2 20 min + DN-1 40 min, whose Done on "
              "went with its planned date)", y_values.get("Remediation time") == 60, str(y_values))

    # ------------------------------------------------------------------
    print("Tidy, privacy")
    per_item(X, A1, status="REVIEWING")
    check("no Updated CVE left: the Done on is removed", row(A1, X) is None)
    audit = sql("SELECT action, changes FROM audit_logs WHERE entity_type = 'CLIENT_DONE_ON' ORDER BY id").all()
    check("audited: create / update / delete, dates only, no client value",
          {a.action for a in audit} >= {"CREATE", "UPDATE", "DELETE"}
          and MARK not in json.dumps([a.changes for a in audit])
          and all(set(a.changes) <= {"starts_at", "ends_at", "slots", "status"} for a in audit), str(audit[:2]))
    collector = create_engine(url.replace("//security_monitor@", "//security_monitor_collector@"))
    try:
        with collector.connect() as connection:
            connection.execute(text("SELECT count(*) FROM client_item_done_on"))
        denied = False
    except Exception as exc:
        denied = "permission denied" in str(exc)
    collector.dispose()
    check("the collector role can't read client_item_done_on", denied)

    # ------------------------------------------------------------------
    print("Migration down and up")
    per_cve(X, C1, A1, time_spent={C1: 30}, done_on={"date": five.isoformat()})
    engine.dispose()
    # Down past this migration (and the one-time-per-item one after it).
    result = alembic("downgrade", "9c4f1e7a2b8d")
    check("downgrade: counts only, table and history rows gone", result.returncode == 0
          and "1 Done on dates" in result.stdout and "done_on rows removed" in result.stdout
          and sql("SELECT to_regclass('client_item_done_on')").scalar() is None
          and sql("SELECT count(*) FROM workflow_history WHERE kind = 'done_on'").scalar() == 0,
          (result.stdout + result.stderr)[-300:])
    result = alembic("upgrade", "head")
    check("upgrade again", result.returncode == 0 and sql("SELECT count(*) FROM client_item_done_on").scalar() == 0,
          result.stderr[-300:])

    # ------------------------------------------------------------------
    print("Dashboard: the popup")
    from dashboard.components.time_dialog import time_dialog
    from dashboard.states.item_time import (
        TimeSpentDialogState, done_on_body, done_on_error, done_slot_choice,
    )

    rendered = str(time_dialog().render())
    check("Done on field: date, time slots with Lunch break and Whole day, Clear",
          all(w in rendered for w in ("Done on (optional)", "Lunch break", "Whole day", "No time slot")))
    check("body: not sent when empty, removal when emptied, slots per choice",
          done_on_body(True, "", "none", False) is None and done_on_body(True, "", "none", True) == {"date": ""}
          and done_on_body(True, "2026-11-10", "whole", False) == {"date": "2026-11-10",
                                                                    "slots": ["08:30", "10:30", "14:00", "16:00"]}
          and done_on_body(True, "2026-11-10", "12:30", False) == {"date": "2026-11-10", "slots": ["12:30"]}
          and done_on_body(True, "2026-11-10", "none", False) == {"date": "2026-11-10", "slots": []}
          and done_on_body(False, "2026-11-10", "none", True) is None)
    check("slot choice from stored slots", done_slot_choice([]) == "none"
          and done_slot_choice(["08:30", "10:30", "14:00", "16:00"]) == "whole" and done_slot_choice(["12:30"]) == "12:30")
    check("a future date is refused in the popup already",
          done_on_error((today + timedelta(days=1)).isoformat()) != "" and done_on_error(today.isoformat()) == "")
    state = TimeSpentDialogState(_reflex_internal_init=True)
    state.open_status_change("/api/workflow/1/2/status", {"status": "UPDATED"}, "workflow", {
        "items": [{"client_id": 2, "advisory_id": 1, "cve_id": C1, "client_name": "Fake", "minutes": None}],
        "done_on": {"allowed": True, "current": {"date": "2026-11-10", "slots": ["12:30"], "label": "x"}}})
    check("popup: offered and pre-filled", state.done_allowed and state.done_date == "2026-11-10"
          and state.done_slot == "12:30" and state.done_had)
    state.open_status_change("/api/workflow/1/2/status", {"status": "UPDATED"}, "workflow", {
        "items": [{"client_id": 2, "advisory_id": 1, "cve_id": C1, "client_name": "Fake", "minutes": None}],
        "done_on": {"allowed": False, "current": None}})
    check("popup: a planned date hides it", not state.done_allowed and state.done_date == "")

    from dashboard.states.activity import ActivityState

    activity = ActivityState(_reflex_internal_init=True)
    entries = [a.changes for a in audit]
    created = activity._change_summary({"action": "CREATE", "entity_type": "CLIENT_DONE_ON",
                                        "entity_id": f"{A1}:{X}", "changes": entries[0]})
    removed = activity._change_summary({"action": "DELETE", "entity_type": "CLIENT_DONE_ON", "entity_id": f"{A1}:{X}",
                                        "changes": next(e for e in entries if e.get("status"))})
    check("Recent Changes: readable lines, the advisory's page as link",
          created == f"Done on set: {ten.strftime('%d-%m-%Y')} 08:30–10:30" and removed.startswith("Done on removed: ")
          and activity._item_label("CLIENT_DONE_ON", f"{A1}:{X}", {}, {str(X): "Fake X"}) == f"Advisory {A1} · Fake X"
          and activity._item_href("CLIENT_DONE_ON", f"{A1}:{X}") == f"/advisories/{A1}", f"{created} | {removed}")

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
