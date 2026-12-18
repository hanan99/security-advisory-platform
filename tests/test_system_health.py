"""
System Health page (app/services/system_health.py, app/api/system_health.py)
and the job recording behind it (app/services/job_runs.py,
app/scripts/collect.py).

- schedule from the systemd timer files: next window / backup, daylight
  saving, RandomizedDelaySec, unsupported OnCalendar lines
- all healthy -> "ok", no problems
- jobs that didn't run, not only failures: a vendor with no successful
  run in 24 h (nothing failed), a scheduled window with no run, a window
  stuck "running" (interrupted), no successful backup in 26 h
- a "partial" run whose fallback read the whole window counts as data
  for the overdue check (not for last success)
- a vendor killed in a window (no collector_runs row) shows as failed
- a window expands to its vendors, with counts and error messages;
  credentials in error messages are masked
- no "missed window" before the first recorded collection run
- collect.py records windows and catch-ups (ok / partial / failed, per
  vendor), a crash as "failed", and keeps collecting if recording fails;
  collector_runs rows carry the window's id
- both API routes need a login

Throwaway SQLite database and fake data only -- never the production
database or the running services. The role grants and row-level security
are tested against PostgreSQL in tests/test_collector_role.sh, the backup
recording in tests/test_backup_script.sh.

    .venv/bin/python tests/test_system_health.py
"""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
TMP = temp_dir("health-test-")
DB_PATH = TMP / "test.db"

# Before anything imports the engine; overrides any DATABASE_URL already
# in the environment.
os.environ["DATABASE_URL"] = f"sqlite:///{DB_PATH}"
os.environ.pop("AUTH_COOKIE_SECURE", None)
use_test_keys(TMP / "keys")
sys.path.insert(0, str(REPO))
os.chdir(REPO)

USERNAME = "Health Tester"
PASSWORD = "correct horse battery staple 42"

FAILS = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global FAILS
    print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        FAILS += 1


UTC = timezone.utc
# 14:00 in Rome (summer time): the 07:30, 10:30 and 13:30 windows are due.
NOW = datetime(2026, 10, 9, 12, 0, tzinfo=UTC)
NAMES = {"cisco": "Cisco", "hpe": "HPE", "qnap": "QNAP"}
COLLECT_TIMER = """
[Timer]
OnCalendar=*-*-* 07:30:00 Europe/Rome
OnCalendar=*-*-* 10:30:00 Europe/Rome
OnCalendar=*-*-* 13:30:00 Europe/Rome
Persistent=true
"""
BACKUP_TIMER = """
[Timer]
OnCalendar=*-*-* 02:30:00 UTC
RandomizedDelaySec=10min
"""


def at(hour: int, minute: int = 0, days: int = 0) -> datetime:
    return NOW.replace(hour=hour, minute=minute) + timedelta(days=days)


def main() -> int:
    from app.db.base import Base
    from app.db.models import CollectorRun, JobRun
    from app.db.session import SessionLocal, engine
    from app.services import system_health as sh

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(DB_PATH):
        print(f"Refusing to run: engine points at {engine.url!r}")
        return 2

    collect_schedule = sh.parse_timer(COLLECT_TIMER, "collect.timer")
    backup_schedule = sh.parse_timer(BACKUP_TIMER, "backup.timer")

    def fresh_db():
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        # A healthy audit log retention (tested in test_audit_retention.py).
        with SessionLocal() as db:
            db.add(JobRun(job="audit-retention", status="ok", started_at=NOW - timedelta(hours=6),
                          finished_at=NOW - timedelta(hours=6), summary="0 entries deleted"))
            db.commit()

    def report(db, **kwargs):
        options = dict(now=NOW, collect_schedule=collect_schedule,
                       backup_schedule=backup_schedule, names=NAMES)
        options.update(kwargs)
        return sh.build_report(db, **options)

    def window(db, start, status, vendors, job="collection-window", minutes=10):
        """A finished window; vendors: slug -> (status, result, collector_runs status or None)."""
        entries = [{"slug": s, "status": v[0], "result": v[1], "seconds": 60}
                   for s, v in vendors.items()]
        run = JobRun(job=job, status=status, started_at=start,
                     finished_at=start + timedelta(minutes=minutes) if status != "running" else None,
                     summary=f"{len(entries)} vendors" if status != "running" else None,
                     details={"vendors": entries} if entries else None)
        db.add(run)
        db.flush()
        for slug, (_, _, run_status, *error) in vendors.items():
            if run_status:
                db.add(CollectorRun(
                    vendor=NAMES[slug], status=run_status, fetched_count=5, saved_count=4,
                    started_at=start + timedelta(minutes=1), finished_at=start + timedelta(minutes=2),
                    error_message=error[0] if error else None, job_run_id=run.id))
        db.commit()
        return run

    def backup(db, start, status, restore=True, kept=7, summary=""):
        db.add(JobRun(job="backup", status=status, started_at=start,
                      finished_at=start + timedelta(minutes=3) if status != "running" else None,
                      summary=summary,
                      details={"restore_test_passed": restore, "backups_kept": kept}
                      if status != "running" else None))
        db.commit()

    ok_vendors = {s: ("success", "ok", "success") for s in NAMES}

    print("1. Schedule from the timer files")
    check("3 window times read", len(collect_schedule.times) == 3)
    check("next window: 13:30 Rome passed -> tomorrow 07:30 Rome (05:30 UTC)",
          collect_schedule.next_after(NOW) == datetime(2026, 10, 10, 5, 30, tzinfo=UTC),
          str(collect_schedule.next_after(NOW)))
    check("last window before 12:00 UTC: 11:30 UTC (13:30 Rome)",
          collect_schedule.last_before(NOW) == at(11, 30))
    winter = datetime(2026, 10, 25, 3, 0, tzinfo=UTC)  # after the switch to CET
    check("daylight saving: 07:30 Rome = 06:30 UTC in winter",
          collect_schedule.next_after(winter) == datetime(2026, 10, 25, 6, 30, tzinfo=UTC),
          str(collect_schedule.next_after(winter)))
    check("backup at 02:30 UTC, random delay 10 min",
          backup_schedule.next_after(NOW) == datetime(2026, 10, 10, 2, 30, tzinfo=UTC)
          and backup_schedule.random_delay == timedelta(minutes=10))
    odd = sh.parse_timer("OnCalendar=Mon *-*-* 08:00:00\nOnCalendar=*-*-* 09:00\n")
    check("unsupported OnCalendar -> no next time (not a wrong one)",
          odd.unsupported and odd.next_after(NOW) is None)
    repo = sh.read_timer(sh.COLLECT_TIMER, (TMP / "nowhere", REPO / "deploy" / "systemd"))
    check("falls back to the repo's timer copy",
          repo.usable and repo.source.endswith("deploy/systemd/security-monitor-collect.timer"))
    check("no timer file -> empty schedule",
          not sh.read_timer("missing.timer", (TMP / "nowhere",)).usable)

    print("2. All healthy")
    fresh_db()
    with SessionLocal() as db:
        for hour, minute in ((5, 30), (8, 30), (11, 30)):
            window(db, at(hour, minute), "ok", ok_vendors)
        backup(db, at(2, 31), "ok", summary="Restore test passed: 25 tables; 7 backup(s) kept")
        data = report(db)
    check("ok, no problems", data["ok"] and data["problems"] == [], str(data["problems"]))
    check("3 windows, newest first",
          [w["started_at"] for w in data["windows"]] == [at(11, 30), at(8, 30), at(5, 30)])
    check("window expands to its 3 vendors with counts",
          [(v["slug"], v["fetched"], v["saved"]) for v in data["windows"][0]["vendors"]]
          == [("cisco", 5, 4), ("hpe", 5, 4), ("qnap", 5, 4)])
    check("window duration", data["windows"][0]["duration_seconds"] == 600)
    check("vendors: success, last success recorded, not overdue",
          all(v["status"] == "success" and not v["overdue"] and v["last_success_at"]
              for v in data["vendors"]))
    b = data["backup"]
    check("backup: ok, restore test passed, 7 kept, not overdue",
          b["status"] == "ok" and b["restore_test_passed"] is True
          and b["backups_kept"] == 7 and not b["overdue"], str(b))
    check("next window and backup",
          data["schedule"]["next_window_at"] == datetime(2026, 10, 10, 5, 30, tzinfo=UTC)
          and data["schedule"]["next_backup_at"] == datetime(2026, 10, 10, 2, 30, tzinfo=UTC)
          and data["schedule"]["backup_random_delay_minutes"] == 10)

    print("3. Failures and jobs that didn't run")
    fresh_db()
    with SessionLocal() as db:
        # QNAP: last success 30 h ago, only partial runs since -- nothing failed.
        db.add(CollectorRun(vendor="QNAP", status="success", fetched_count=1, saved_count=1,
                            started_at=NOW - timedelta(hours=30),
                            finished_at=NOW - timedelta(hours=30)))
        window(db, at(5, 30), "partial", {
            "cisco": ("success", "ok", "success"),
            "hpe": ("success", "ok", "success"),
            "qnap": ("partial", "ok", "partial", "QN-1: parse error"),
        })
        window(db, at(8, 30), "partial", {
            "cisco": ("success", "ok", "success"),
            # killed after the timeout: no collector_runs row
            "hpe": ("failed", "failed (timed out, killed)", None),
            "qnap": ("partial", "ok", "partial",
                     "GET https://user:hunter2@example.com/x?api_key=abc123def failed; "
                     "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload"),
        })
        # no 11:30 window at all
        backup(db, NOW - timedelta(hours=27), "ok")
        backup(db, at(2, 31), "failed", restore=False, kept=7,
               summary="restore test failed: restored row counts don't match")
        data = report(db)
    problems = data["problems"]
    vendors = {v["slug"]: v for v in data["vendors"]}
    check("4 problems", len(problems) == 4, str(problems))
    check("missed window reported (13:30 Rome)",
          any("09-10-2026 13:30" in p and "didn't run" in p for p in problems), str(problems))
    check("HPE: killed in the window -> failed, with the window's result",
          vendors["hpe"]["status"] == "failed"
          and vendors["hpe"]["error_message"] == "failed (timed out, killed)"
          and vendors["hpe"]["last_run_at"] == at(8, 30)
          and any(p.startswith("HPE: last run failed") for p in problems), str(vendors["hpe"]))
    check("QNAP: overdue although nothing failed",
          vendors["qnap"]["overdue"] and vendors["qnap"]["status"] == "partial"
          and any(p.startswith("QNAP: no successful run since") for p in problems))
    check("Cisco fine", vendors["cisco"]["status"] == "success" and not vendors["cisco"]["overdue"])
    error = vendors["qnap"]["error_message"] or ""
    check("credentials masked in error messages",
          "hunter2" not in error and "abc123def" not in error and "payload" not in error
          and "***" in error, error)
    check("backup: one problem, overdue and failed",
          [p for p in problems if p.startswith("Backup:")] ==
          ["Backup: no successful backup since 08-10-2026 11:03 (overdue); last run failed"],
          str(problems))
    check("backup: restore test not passed",
          data["backup"]["restore_test_passed"] is False and data["backup"]["overdue"])
    window_vendors = {v["slug"]: v for v in data["windows"][0]["vendors"]}
    check("window: killed vendor without counts, with its result",
          window_vendors["hpe"]["fetched"] is None
          and window_vendors["hpe"]["error_message"] == "failed (timed out, killed)")

    print("3b. Fallback runs (VMware's NVD fallback while Broadcom blocks it)")
    fresh_db()
    with SessionLocal() as db:
        old_success = NOW - timedelta(days=5)
        for name in ("Cisco", "QNAP"):
            db.add(CollectorRun(vendor=name, status="success", fetched_count=1, saved_count=1,
                                started_at=old_success, finished_at=old_success))
        window(db, at(8, 30), "partial", {
            "hpe": ("success", "ok", "success"),
            "cisco": ("partial", "ok", "partial", "Broadcom blocked; NVD fallback used"),
            "qnap": ("partial", "ok", "partial", "Broadcom blocked; NVD fallback used"),
        })
        # Cisco: the fallback read the whole window (8:30 today).
        db.query(CollectorRun).filter_by(vendor="Cisco", status="partial").update(
            {"fallback_complete": True})
        # QNAP: an older complete fallback run (30 h ago); today's didn't complete.
        db.add(CollectorRun(vendor="QNAP", status="partial", fetched_count=0, saved_count=0,
                            started_at=NOW - timedelta(hours=30),
                            finished_at=NOW - timedelta(hours=30), fallback_complete=True))
        db.commit()
        data = report(db)
    vendors = {v["slug"]: v for v in data["vendors"]}
    check("complete fallback 3.5 h ago: partial (amber), not overdue",
          vendors["cisco"]["status"] == "partial" and not vendors["cisco"]["overdue"],
          str(vendors["cisco"]))
    check("... last success stays the real one (5 days ago)",
          vendors["cisco"]["last_success_at"] == old_success, str(vendors["cisco"]["last_success_at"]))
    check("... no problem reported for it",
          not any(p.startswith("Cisco") for p in data["problems"]), str(data["problems"]))
    check("complete fallback only 30 h ago (today's incomplete): overdue",
          vendors["qnap"]["overdue"]
          and any(p.startswith("QNAP: no successful run since") for p in data["problems"]),
          str(vendors["qnap"]))

    print("4. Interrupted runs; no records yet")
    fresh_db()
    with SessionLocal() as db:
        window(db, at(8, 30), "running", {})  # 3.5 h, no end recorded
        data = report(db, names={})
    check("window running for 3.5 h -> interrupted",
          data["windows"][0]["status"] == "interrupted"
          and "no result recorded" in data["windows"][0]["summary"])
    check("reported, and it covers the 13:30 window (no 'didn't run')",
          data["problems"] == [
              "Collection window started 09-10-2026 10:30 never finished",
              "Backup: no successful backup recorded yet (overdue)",
          ], str(data["problems"]))
    fresh_db()
    with SessionLocal() as db:
        window(db, at(11, 0), "running", {}, job="catch-up")
        backup(db, at(2, 31), "ok")
        data = report(db, names={})
    check("catch-up running 1 h: running, no problem; covers the 13:30 window",
          data["windows"][0]["status"] == "running" and data["ok"], str(data["problems"]))
    fresh_db()
    with SessionLocal() as db:
        backup(db, at(2, 31), "ok")
        data = report(db, names={})
    check("no collection run recorded yet: no 'didn't run' from before job_runs existed",
          data["ok"], str(data["problems"]))

    check_recording()
    check_api()

    print()
    print("All passed" if FAILS == 0 else f"{FAILS} FAILED")
    return 1 if FAILS else 0


def check_recording() -> None:
    from app.collectors.base import BaseCollector
    from app.db.base import Base
    from app.db.models import CollectorRun, JobRun
    from app.db.session import SessionLocal, engine
    from app.scripts import collect
    from app.services import job_runs
    from app.services.collector_runner import run_collector

    print("5. collect.py records its runs")
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    state = TMP / "state"

    def fake_vendor_command(slug, since, product_sync, fail=()):
        code = 1 if slug in fail else 0
        return [sys.executable, "-c", f"import sys; sys.exit({code})"]

    original_command = collect.vendor_command
    original_lanes = collect.run_lanes
    original_start = job_runs.start_job_run
    try:
        collect.vendor_command = lambda s, d, p: fake_vendor_command(s, d, p, fail={"qnap"})
        rc = collect.main(["--since-days", "2", "--vendor", "cisco", "--vendor", "qnap",
                           "--state-dir", str(state)])
        with SessionLocal() as db:
            run = db.query(JobRun).order_by(JobRun.id.desc()).first()
        check("exit code unchanged (1: a vendor failed)", rc == 1)
        check("window recorded: partial, finished",
              run.job == "collection-window" and run.status == "partial" and run.finished_at)
        check("summary names the failed vendor",
              run.summary == "2 vendors: 1 ok, 1 failed (qnap)", run.summary)
        check("each vendor's result",
              [(v["slug"], v["status"], v["result"]) for v in run.details["vendors"]]
              == [("cisco", "success", "ok"), ("qnap", "failed", "failed")],
              str(run.details))

        collect.vendor_command = fake_vendor_command
        collect.main(["--catch-up", "--vendor", "cisco", "--state-dir", str(state)])
        with SessionLocal() as db:
            run = db.query(JobRun).order_by(JobRun.id.desc()).first()
        check("catch-up recorded as such, ok", run.job == "catch-up" and run.status == "ok",
              f"{run.job} {run.status}")

        def broken_lanes(*args, **kwargs):
            raise RuntimeError("boom")

        collect.run_lanes = broken_lanes
        try:
            collect.main(["--since-days", "2", "--vendor", "cisco", "--state-dir", str(state)])
            raised = False
        except RuntimeError:
            raised = True
        with SessionLocal() as db:
            run = db.query(JobRun).order_by(JobRun.id.desc()).first()
        check("a crash is recorded as failed (and still raised)",
              raised and run.status == "failed" and run.summary == "run stopped: RuntimeError",
              f"{run.status} {run.summary}")
        collect.run_lanes = original_lanes

        def broken_start(*args, **kwargs):
            raise RuntimeError("database unavailable")

        job_runs.start_job_run = broken_start
        with SessionLocal() as db:
            before = db.query(JobRun).count()
        rc = collect.main(["--since-days", "2", "--vendor", "cisco", "--state-dir", str(state)])
        with SessionLocal() as db:
            after = db.query(JobRun).count()
        check("recording fails -> collection still runs, exit 0, nothing recorded",
              rc == 0 and after == before)
    finally:
        collect.vendor_command = original_command
        collect.run_lanes = original_lanes
        job_runs.start_job_run = original_start

    class FakeCollector(BaseCollector):
        vendor = "Fake Health"

        def fetch(self):
            return []

    with SessionLocal() as db:
        job_run_id = job_runs.start_job_run(db, job_runs.COLLECTION_WINDOW,
                                            started_at=datetime.now(UTC))
    run_collector(FakeCollector(), job_run_id=job_run_id)
    run_collector(FakeCollector())
    with SessionLocal() as db:
        linked = [r.job_run_id for r in db.query(CollectorRun).filter_by(vendor="Fake Health")
                  .order_by(CollectorRun.id)]
        statuses = job_runs.collector_run_statuses(db, job_run_id)
    check("collector_runs carry the window's id (None when run by hand)",
          linked == [job_run_id, None], str(linked))
    check("window's collector run statuses", statuses == {"Fake Health": "success"})

    check("vendor status: exit 0 + partial run -> partial",
          job_runs.vendor_status(0, "partial") == "partial")
    check("vendor status: product sync failed (3) -> partial",
          job_runs.vendor_status(3, "success") == "partial")
    check("vendor status: killed (None) -> failed", job_runs.vendor_status(None, None) == "failed")
    check("all vendors failed -> window failed",
          job_runs.collection_outcome([{"slug": "a", "status": "failed"}])[0] == "failed")


def check_api() -> None:
    from fastapi.testclient import TestClient

    from app.db.session import SessionLocal
    from app.main import app
    from app.services.auth import create_user

    print("6. API")
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)

    anonymous = TestClient(app)
    for path in ("/api/system-health/", "/api/system-health/summary"):
        status = anonymous.get(path).status_code
        check(f"GET {path} without login -> 401", status == 401, f"-> {status}")

    user = TestClient(app)
    response = user.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                         follow_redirects=False)
    check("login", response.status_code == 303)
    response = user.get("/api/system-health/")
    body = response.json() if response.status_code == 200 else {}
    check("GET /api/system-health/ with login -> 200",
          response.status_code == 200, f"-> {response.status_code} {response.text[:300]}")
    check("every vendor listed",
          len(body.get("vendors", [])) == 16, str(len(body.get("vendors", []))))
    check("all sections present",
          {"ok", "problems", "windows", "vendors", "backup", "schedule"} <= set(body))
    summary = user.get("/api/system-health/summary")
    check("summary count matches the page",
          summary.status_code == 200
          and summary.json()["problem_count"] == len(body.get("problems", [])))


if __name__ == "__main__":
    sys.exit(main())
