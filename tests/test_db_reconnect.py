"""
The app's database engine survives a PostgreSQL restart (pool_pre_ping).

Production bug: after PostgreSQL restarted, pooled connections were dead
and the next requests failed with "AdminShutdown: terminating connection
due to administrator command" (Internal Server Error on login).

On a throwaway PostgreSQL instance (started, restarted and stopped by the
test, in a temporary folder that is removed afterwards; the real server
is never touched):

- a connection is put in the pool of app.db.session's engine and of a
  control engine without pool_pre_ping
- the server is restarted ("fast" shutdown, as on a restart or upgrade)
- the app's engine works on the next query; the control engine fails
  with AdminShutdown, so the test really reproduces the bug

    .venv/bin/python tests/test_db_reconnect.py
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402


def main() -> int:
    tmp = temp_dir("db-reconnect-")
    try:
        url, stop = start_postgres(tmp)
        try:
            return run(url, stop)
        finally:
            subprocess.run(stop, capture_output=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run(url: str, stop: list[str]) -> int:
    os.environ["DATABASE_URL"] = url
    sys.path.insert(0, str(REPO))

    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import OperationalError

    from app.db.session import SessionLocal, engine

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    if engine.url.port is None or str(engine.url.port) not in url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the throwaway server.")
        return 2

    control = create_engine(url)  # no pool_pre_ping: the old behaviour

    def query(session_or_engine) -> int:
        if session_or_engine is SessionLocal:
            with SessionLocal() as db:
                return db.execute(text("SELECT 1")).scalar()
        with session_or_engine.connect() as conn:
            return conn.execute(text("SELECT 1")).scalar()

    check("app engine checks connections before use", engine.pool._pre_ping is True)

    # One pooled connection each, before the restart.
    check("app engine works before the restart", query(SessionLocal) == 1)
    check("control engine works before the restart", query(control) == 1)
    check("connections are pooled", engine.pool.checkedin() >= 1 and control.pool.checkedin() >= 1)

    # Same command as stop, but "restart": uses the server's saved options.
    # With a log file, so the restarted server doesn't keep our captured
    # output pipe open (subprocess.run would wait for it forever).
    data_dir = stop[stop.index("-D") + 1]
    log_file = str(Path(data_dir).parent / "pg.log")
    subprocess.run([stop[0], "-D", data_dir, "-l", log_file, "-m", "fast", "-w", "restart"],
                   check=True, capture_output=True, timeout=60)
    print("  ..  server restarted (fast shutdown)")

    try:
        check("app engine works right after the restart", query(SessionLocal) == 1)
    except OperationalError as exc:
        check("app engine works right after the restart", False, type(exc.orig).__name__)

    try:
        query(control)
        check("control engine fails after the restart (bug reproduced)", False, "it worked")
    except OperationalError as exc:
        check("control engine fails after the restart (bug reproduced)",
              "AdminShutdown" in type(exc.orig).__name__ or "terminating connection" in str(exc),
              type(exc.orig).__name__)

    control.dispose()
    engine.dispose()

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
