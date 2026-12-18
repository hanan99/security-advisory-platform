"""
Audit log: the go-live reset (app/scripts/audit_log_reset.py) and the
nightly retention (app/scripts/audit_retention.py).

- reset dry run: counts (total, per entity type), nothing deleted, no
  entry's contents printed
- reset: cancelled unless "yes" is typed; then every entry deleted and
  one "Audit log reset before go-live: N test entries deleted" entry as
  "system"
- retention: the 7-day boundary (7 days + 1 min deleted, 7 days - 1 min
  kept), the summary entry only when something was deleted, the dry run,
  AUDIT_RETENTION_DAYS (1 works; 0 and "abc" fail, nothing deleted),
  each real run in job_runs
- System Health: ok / overdue (also never run) / failed
- permissions: the app's role (table owner) is the only one that may
  delete from audit_logs; the collector role can't read or delete
- neither command needs the client-data keys

Runs against a throwaway PostgreSQL instance (started and stopped by the
test, in a temporary folder) with fake data only.

    .venv/bin/python tests/test_audit_retention.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402

MARK = "ZZAUDITMARK"  # in every fake entry's changes; must never be printed


def main() -> int:
    tmp = temp_dir("auditret-")
    url, stop = start_postgres(tmp)
    try:
        return run(url)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str) -> int:
    os.environ["DATABASE_URL"] = url
    os.environ.pop("CLIENT_DATA_KEY_DIR", None)
    os.environ.pop("AUDIT_RETENTION_DAYS", None)
    sys.path.insert(0, str(REPO))
    port = urlparse(url.replace("postgresql+psycopg", "postgresql")).port

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def command(*args: str, stdin: str = "", env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", *args], cwd=REPO,
                              env={**os.environ, **(env or {})}, input=stdin,
                              capture_output=True, text=True)

    def reset(*args: str, stdin: str = "") -> subprocess.CompletedProcess:
        return command("-m", "app.scripts.audit_log_reset", *args, stdin=stdin)

    def retention(*args: str, days: str | None = None) -> subprocess.CompletedProcess:
        return command("-m", "app.scripts.audit_retention", *args,
                       env={"AUDIT_RETENTION_DAYS": days} if days is not None else None)

    result = command("-m", "alembic", "upgrade", "head")
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "postgres", "-d", "security_monitor", "-f", str(REPO / "deploy/db/collector_role.sql")],
                   check=True, capture_output=True)

    from sqlalchemy import create_engine, text

    from app.services import system_health as sh

    engine = create_engine(url)
    collector = create_engine(url.replace("//security_monitor@", "//security_monitor_collector@"))

    def sql(statement: str, **params):
        with engine.begin() as connection:
            return connection.execute(text(statement), params)

    def add(entity_type: str, age: timedelta, username: str = "analyst") -> None:
        sql("INSERT INTO audit_logs (username, action, entity_type, entity_id, changes, created_at) "
            "VALUES (:u, 'UPDATE', :t, '1', CAST(:c AS json), now() - :age)",
            u=username, t=entity_type, c=f'{{"note": "{MARK}"}}', age=age)

    def count(where: str = "true", **params) -> int:
        return sql(f"SELECT count(*) FROM audit_logs WHERE {where}", **params).scalar()

    def runs() -> list:
        return sql("SELECT status, summary FROM job_runs WHERE job = 'audit-retention' ORDER BY id").all()

    # ------------------------------------------------------------------
    print("Reset")
    for _ in range(3):
        add("CLIENT", timedelta(days=2))
    add("ADVISORY_WORKFLOW", timedelta(days=30))
    add("USER", timedelta(hours=1))

    result = reset("--dry-run")
    out = result.stdout
    check("dry run: counts", result.returncode == 0 and "Audit log entries: 5" in out
          and "  CLIENT: 3" in out and "  ADVISORY_WORKFLOW: 1" in out and "  USER: 1" in out
          and "Dry run: nothing deleted (5 entries would be)." in out, out + result.stderr[-800:])
    check("dry run: nothing deleted", count() == 5)
    check("dry run: no entry contents printed", MARK not in out and "analyst" not in out)

    result = reset(stdin="no\n")
    check("anything but yes: cancelled", result.returncode == 1 and "Cancelled" in result.stdout
          and count() == 5, result.stdout)

    result = reset(stdin="yes\n")
    out = result.stdout
    check("reset: exits 0, verified", result.returncode == 0
          and "Saved: 5 entries deleted; verified 1 entry left (the reset entry)." in out,
          out + result.stderr[-800:])
    entry = sql("SELECT username, user_id, action, entity_type, changes::text AS c FROM audit_logs").one()
    check("reset: one entry as system with the message",
          entry.username == "system" and entry.user_id is None and entry.action == "AUDIT_LOG_RESET"
          and entry.entity_type == "AUDIT_LOG"
          and "Audit log reset before go-live: 5 test entries deleted" in entry.c, str(entry))
    check("reset: no entry contents printed", MARK not in out)

    # ------------------------------------------------------------------
    print("Retention")
    sql("DELETE FROM audit_logs")
    add("CLIENT", timedelta(days=30))
    add("USER", timedelta(days=7, minutes=1))       # just older than 7 days: deleted
    add("CLIENT", timedelta(days=7) - timedelta(minutes=1))  # just inside: kept
    add("USER", timedelta(days=1))

    result = retention("--dry-run")
    check("dry run: count only", result.returncode == 0
          and "Dry run: 2 entries older than" in result.stdout and "would be deleted" in result.stdout
          and MARK not in result.stdout, result.stdout + result.stderr[-800:])
    check("dry run: nothing deleted or recorded", count() == 4 and runs() == [])

    result = retention()
    out = result.stdout
    check("default 7 days: exits 0", result.returncode == 0 and "2 entries older than" in out
          and "deleted (keeping 7 days)" in out, out + result.stderr[-800:])
    check("boundary: 7 days + 1 min deleted, 7 days - 1 min kept",
          count("username = 'analyst'") == 2
          and count("created_at < now() - interval '7 days'") == 0
          and count("created_at > now() - interval '7 days'") == 3)
    summary = sql("SELECT username, user_id, action, entity_type, changes::text AS c FROM audit_logs "
                  "WHERE entity_type = 'AUDIT_LOG'").all()
    cutoff_label = (datetime.now(timezone.utc) - timedelta(days=7)).astimezone(sh.ZoneInfo("Europe/Rome"))
    check("summary entry as system",
          len(summary) == 1 and summary[0].username == "system" and summary[0].user_id is None
          and summary[0].action == "AUDIT_RETENTION"
          and "Retention: 2 entries older than " in summary[0].c
          and cutoff_label.strftime("%d-%m-%Y") in summary[0].c, str(summary))
    check("recorded in job_runs: ok", [r.status for r in runs()] == ["ok"]
          and "2 entries older than" in runs()[0].summary, str(runs()))

    result = retention()
    check("nothing to delete: no summary entry", result.returncode == 0
          and "0 entries older than" in result.stdout and count("entity_type = 'AUDIT_LOG'") == 1,
          result.stdout)

    for bad in ("0", "-3", "abc"):
        before = count()
        add("USER", timedelta(days=10))
        result = retention(days=bad)
        check(f"AUDIT_RETENTION_DAYS={bad}: refused, nothing deleted, run failed",
              result.returncode == 2 and count() == before + 1 and runs()[-1].status == "failed",
              result.stdout)
    result = retention(days="1")
    check("AUDIT_RETENTION_DAYS=1: deletes everything older than a day",
          result.returncode == 0 and count("created_at < now() - interval '1 day'") == 0
          and count("username = 'analyst'") == 0 and "(keeping 1 days)" in result.stdout,
          result.stdout + result.stderr[-800:])

    # ------------------------------------------------------------------
    print("System Health")
    from sqlalchemy.orm import Session

    names = {"cisco": "Cisco"}
    with Session(engine) as db:
        report = sh.build_report(db, names=names)
    ar = report["audit_retention"]
    check("ran just now: ok, not overdue", ar["status"] == "ok" and not ar["overdue"]
          and not any(p.startswith("Audit log retention") for p in report["problems"]), str(ar))
    check("next run from the repo's timer (05:30 Rome)",
          report["schedule"]["next_audit_retention_at"] is not None
          and report["schedule"]["next_audit_retention_at"].astimezone(sh.ZoneInfo("Europe/Rome"))
          .strftime("%H:%M") == "05:30", str(report["schedule"]))
    with Session(engine) as db:
        report = sh.build_report(db, names=names, now=datetime.now(timezone.utc) + timedelta(hours=51))
    check("no success for ~2 days: overdue",
          report["audit_retention"]["overdue"]
          and any(p.startswith("Audit log retention: no successful run since") for p in report["problems"]),
          str(report["problems"]))
    sql("DELETE FROM job_runs WHERE job = 'audit-retention'")
    with Session(engine) as db:
        report = sh.build_report(db, names=names)
    check("never ran: overdue (timer not installed)",
          report["audit_retention"]["status"] == "never" and report["audit_retention"]["overdue"])
    retention(days="0")
    with Session(engine) as db:
        report = sh.build_report(db, names=names)
    check("failed run shown", report["audit_retention"]["status"] == "failed"
          and any("last run failed" in p for p in report["problems"] if p.startswith("Audit log")))

    # ------------------------------------------------------------------
    print("Permissions")
    may_delete = [row.rolname for row in sql(
        "SELECT rolname FROM pg_roles WHERE NOT rolsuper AND rolname NOT LIKE 'pg\\_%' "
        "AND has_table_privilege(oid, 'public.audit_logs', 'DELETE') ORDER BY rolname"
    )]
    check("only the app's role (owner) may delete", may_delete == ["security_monitor"], str(may_delete))
    for statement in ("DELETE FROM audit_logs", "SELECT count(*) FROM audit_logs"):
        try:
            with collector.begin() as connection:
                connection.execute(text(statement))
            denied = False
        except Exception as exc:
            denied = "permission denied" in str(exc)
        check(f"collector role: {statement.split()[0]} refused", denied)
    collector.dispose()
    engine.dispose()

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
