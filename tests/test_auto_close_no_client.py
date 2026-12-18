"""
"Not applicable when no client has the vendor" (migration d9e4b2c7a1f3,
app/scripts/auto_close_no_client.py).

- switch off (the default): a new advisory stays New; nothing changes
- switch on: an advisory first collected (as the collector role) for a
  vendor no client has -> Not applicable, marked, no audit entry (not in
  Recent Changes; migration c4e8a1f6d3b9), one workflow_history row as
  "system", not counted as reviewed; a vendor a client has -> stays New
- the check failing never fails the collection: the advisory is saved
  New
- vendor update: reopens only if a client now has the vendor
- a client gets the vendor (new client, or vendor added to a client):
  the auto-closed ones detected in the last reopen-days days reopen,
  older ones stay closed
- a person's status is never overridden (and clears the mark)
- Today's CVEs / Last 7 days still show them
- apply-existing: dry run, refused while off, untouched New ones only
- the collector role still can't read client tables, the settings or
  the audit log, nor call the functions; no client value in output or
  audit log
- the advisory page's flag (auto_closed), cleared by a status change
- downgrade and upgrade again (c4e8a1f6d3b9 down: the audit entry is back)

Runs against a throwaway PostgreSQL instance with fake data and
throwaway keys only.

    .venv/bin/python tests/test_auto_close_no_client.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import write_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402

MARK = "ZZCLIENTMARK"  # in every fake client value; must never be printed or audited
CLOSED = ("NOT_APPLICABLE", True)
NEW = ("NEW", False)


def main() -> int:
    tmp = temp_dir("autoclose-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    os.environ["CLIENT_DATA_KEY_DIR"] = str(write_keys(tmp / "keys"))
    sys.path.insert(0, str(REPO))
    port = urlparse(url.replace("postgresql+psycopg", "postgresql")).port

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def command(*args: str, stdin: str = "") -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", *args], cwd=REPO, env=dict(os.environ),
                              input=stdin, capture_output=True, text=True)

    def switch(*args: str, stdin: str = "") -> subprocess.CompletedProcess:
        return command("-m", "app.scripts.auto_close_no_client", *args, stdin=stdin)

    def superuser(statement: str) -> None:
        subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                        "-U", "postgres", "-d", "security_monitor", "-c", statement],
                       check=True, capture_output=True)

    result = command("-m", "alembic", "upgrade", "head")
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2
    check("migration: counts only, switch off",
          "auto_closed_at added, 0 existing rows unmarked; auto_close_settings: switch off, reopen_days 90"
          "; 3 auto-close triggers created" in result.stdout, result.stdout[-400:])
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "postgres", "-d", "security_monitor", "-f", str(REPO / "deploy/db/collector_role.sql")],
                   check=True, capture_output=True)

    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session

    from app.db.models import AdvisoryNote, Client, ClientVendor, Vendor
    from app.services.advisory_events import advisory_ids_detected_between, local_day_bounds
    from app.services.advisory_tracking import set_advisory_status

    engine = create_engine(url)
    collector = create_engine(url.replace("//security_monitor@", "//security_monitor_collector@"))

    def sql(statement: str, **params):
        with engine.begin() as connection:
            return connection.execute(text(statement), params)

    vendors: dict[str, int] = {}
    with Session(engine) as db:
        for name in ("Alpha", "Beta", "Gamma", "Delta"):
            vendor = Vendor(name=name)
            db.add(vendor)
            db.flush()
            vendors[name] = vendor.id
        db.commit()

    ids: dict[str, int] = {}

    def collect(key: str, vendor: str, detected: datetime | None = None) -> None:
        """A first collection, as the collector writes it (its own role,
        advisory and "created" event in one transaction)."""
        with collector.begin() as connection:
            ids[key] = connection.execute(text(
                "INSERT INTO advisories (vendor_id, advisory_id, title, source_url, source_type, "
                "collected_at, created_at) VALUES (:v, :k, :k, 'https://x.invalid', 'test', now(), now()) "
                "RETURNING id"
            ), {"v": vendors[vendor], "k": key}).scalar_one()
            connection.execute(text(
                "INSERT INTO advisory_events (advisory_id, event_type, detected_at, visible_change) "
                "VALUES (:a, 'created', COALESCE(:d, now()), true)"
            ), {"a": ids[key], "d": detected})

    def vendor_update(key: str) -> None:
        with collector.begin() as connection:
            connection.execute(text(
                "INSERT INTO advisory_events (advisory_id, event_type, detected_at, changes, visible_change) "
                "VALUES (:a, 'updated', now(), CAST(:c AS json), true)"
            ), {"a": ids[key], "c": '{"title": {"old": "a", "new": "b"}}'})

    def status(key: str) -> tuple[str, bool]:
        row = sql("SELECT status, auto_closed_at IS NOT NULL AS marked FROM advisory_tracking "
                  "WHERE advisory_id = :a", a=ids[key]).one_or_none()
        return (row.status, row.marked) if row else NEW

    def audit(reason: str, key: str | None = None) -> int:
        return sql("SELECT count(*) FROM audit_logs WHERE username = 'system' AND user_id IS NULL "
                   "AND entity_type = 'ADVISORY_WORKFLOW' AND changes::text LIKE :r"
                   + (" AND entity_id = :e" if key else ""),
                   r=f"%{reason}%", e=str(ids[key]) if key else None).scalar()

    def closed_quietly(key: str, actor: str = "system") -> bool:
        """Auto-closed: no audit entry, one history row, not reviewed."""
        return (audit("auto: no client has this vendor", key) == 0
                and sql("SELECT actor_name, old_status, new_status FROM workflow_history "
                        "WHERE kind = 'advisory_status' AND advisory_id = :a", a=ids[key]).all()
                == [(actor, "NEW", "NOT_APPLICABLE")]
                and sql("SELECT first_reviewed_at FROM advisory_tracking WHERE advisory_id = :a",
                        a=ids[key]).scalar() is None)

    def add_client(name: str, *vendor_names: str) -> int:
        with Session(engine) as db:
            client = Client(name=f"{name} {MARK}")
            db.add(client)
            db.flush()
            for vendor in vendor_names:
                db.add(ClientVendor(client_id=client.id, vendor_id=vendors[vendor],
                                    remediation_notes=f"notes {MARK}"))
            db.commit()
            return client.id

    def add_vendor(client_id: int, vendor: str) -> None:
        with Session(engine) as db:
            db.add(ClientVendor(client_id=client_id, vendor_id=vendors[vendor]))
            db.commit()

    # ------------------------------------------------------------------
    print("Switch off (default)")
    out = switch("status").stdout
    check("status: OFF, 90 days", "OFF" in out and "last 90 days" in out, out)
    collect("off-alpha", "Alpha")
    check("no client, switch off: stays New, no tracking row, no audit",
          status("off-alpha") == NEW and audit("auto:") == 0
          and sql("SELECT count(*) FROM advisory_tracking").scalar() == 0)

    # ------------------------------------------------------------------
    print("Switch on")
    result = switch("on")
    check("on: saved, audit entry as system", result.returncode == 0 and "ON" in result.stdout
          and sql("SELECT count(*) FROM audit_logs WHERE entity_type = 'SETTING' AND username = 'system' "
                  "AND changes::text LIKE '%Auto-close (no client has the vendor): on%'").scalar() == 1,
          result.stdout + result.stderr[-600:])
    client_beta = add_client("Client B", "Beta")
    collect("alpha-1", "Alpha")
    check("no client has the vendor: Not applicable, marked", status("alpha-1") == CLOSED)
    check("... no audit entry; workflow_history as system; not reviewed", closed_quietly("alpha-1"))
    check("... reviewed_at set like a status change",
          sql("SELECT reviewed_at IS NOT NULL FROM advisory_tracking WHERE advisory_id = :a",
              a=ids["alpha-1"]).scalar())
    collect("beta-1", "Beta")
    check("a client has the vendor: stays New", status("beta-1") == NEW and audit("auto:", "beta-1") == 0)
    check("switching on doesn't touch existing advisories", status("off-alpha") == NEW)
    with Session(engine) as db:
        start, end = local_day_bounds()
        today = set(db.scalars(advisory_ids_detected_between(start, end)))
        week = set(db.scalars(advisory_ids_detected_between(start - timedelta(days=6), end)))
    check("Today's CVEs and Last 7 days still show it", ids["alpha-1"] in today and ids["alpha-1"] in week)

    # ------------------------------------------------------------------
    print("The check failing never fails the collection")
    superuser("ALTER TABLE client_vendors RENAME TO client_vendors_away")
    try:
        collect("broken-check", "Gamma")
        saved = True
    except Exception as exc:
        saved = False
        print(f"    {exc}")
    finally:
        superuser("ALTER TABLE client_vendors_away RENAME TO client_vendors")
    check("advisory saved, left New, no audit entry",
          saved and status("broken-check") == NEW and audit("auto:", "broken-check") == 0)
    collect("after-broken", "Gamma")
    check("next collection auto-closes again", status("after-broken") == CLOSED)

    # ------------------------------------------------------------------
    print("Vendor updates")
    vendor_update("alpha-1")
    check("no client yet: stays Not applicable", status("alpha-1") == CLOSED)

    # ------------------------------------------------------------------
    print("A client gets the vendor")
    collect("alpha-old", "Alpha", datetime.now(timezone.utc) - timedelta(days=200))
    collect("alpha-recent", "Alpha", datetime.now(timezone.utc) - timedelta(days=30))
    collect("alpha-person", "Alpha")
    with Session(engine) as db:
        set_advisory_status(db, advisory_id=ids["alpha-person"], status="NOT_APPLICABLE")
        db.commit()
    check("a person's Not applicable clears the mark", status("alpha-person") == ("NOT_APPLICABLE", False))
    add_vendor(client_beta, "Alpha")
    check("vendor added to a client: recent auto-closed reopen",
          status("alpha-1") == NEW and status("alpha-recent") == NEW, str({k: status(k) for k in ids}))
    check("... with an audit entry as system each",
          audit("reopened: client now has this vendor", "alpha-1") == 1
          and audit("reopened: client now has this vendor", "alpha-recent") == 1)
    check("... older than 90 days: stays closed", status("alpha-old") == CLOSED)
    check("... a person's status untouched", status("alpha-person") == ("NOT_APPLICABLE", False))
    check("... other vendors untouched", status("after-broken") == CLOSED)

    switch("reopen-days", "365")
    add_client("Client G", "Gamma")
    check("new client with the vendor: its auto-closed reopen", status("after-broken") == NEW)

    # Vendor update once a client has the vendor.
    sql("DELETE FROM client_vendors WHERE vendor_id = :v", v=vendors["Alpha"])
    collect("alpha-2", "Alpha")
    check("(setup) auto-closed again", status("alpha-2") == CLOSED)
    superuser(f"ALTER TABLE client_vendors DISABLE TRIGGER trg_client_vendors_reopen_auto_closed")
    add_vendor(client_beta, "Alpha")
    superuser(f"ALTER TABLE client_vendors ENABLE TRIGGER trg_client_vendors_reopen_auto_closed")
    vendor_update("alpha-2")
    check("vendor update while a client has the vendor: reopens, audit entry",
          status("alpha-2") == NEW and audit("reopened: vendor update, a client has this vendor", "alpha-2") == 1)

    # ------------------------------------------------------------------
    print("Switch off again")
    switch("off")
    collect("delta-off", "Delta")
    check("off: new advisory stays New", status("delta-off") == NEW)
    switch("on")
    sql("DELETE FROM client_vendors WHERE vendor_id = :v", v=vendors["Gamma"])
    collect("gamma-closed", "Gamma")
    switch("off")
    add_client("Client G2", "Gamma")
    check("off: a client getting the vendor reopens nothing", status("gamma-closed") == CLOSED)

    # ------------------------------------------------------------------
    print("apply-existing")
    result = switch("apply-existing", "--dry-run")
    check("refused while off", result.returncode == 1 and "switch is off" in result.stdout, result.stdout)
    switch("on")
    # Delta: no client. delta-off untouched; delta-note has a note; delta-reviewing a status.
    sql("DELETE FROM client_vendors WHERE vendor_id = :v", v=vendors["Delta"])
    switch("off")
    collect("delta-note", "Delta")
    collect("delta-reviewing", "Delta")
    with Session(engine) as db:
        db.add(AdvisoryNote(advisory_id=ids["delta-note"], text="looked at it", created_by="analyst"))
        set_advisory_status(db, advisory_id=ids["delta-reviewing"], status="REVIEWING")
        db.commit()
    switch("on")
    result = switch("apply-existing", "--dry-run")
    out = result.stdout
    # off-alpha (Alpha has a client now) is not a candidate; delta-off is.
    check("dry run: counts per vendor, nothing saved",
          result.returncode == 0 and "no client has the vendor: 1 advisories (would be" in out
          and "Delta: 1" in out and status("delta-off") == NEW, out + result.stderr[-600:])
    result = switch("apply-existing", stdin="no\n")
    check("anything but yes: cancelled", result.returncode == 1 and status("delta-off") == NEW, result.stdout)
    result = switch("apply-existing", stdin="yes\n")
    check("real run: closed, marked, verified",
          result.returncode == 0 and "Saved: 1 advisories set to Not applicable; verified 1 marked." in result.stdout
          and status("delta-off") == CLOSED and closed_quietly("delta-off"),
          result.stdout + result.stderr[-600:])
    check("touched ones left alone", status("delta-note") == NEW
          and status("delta-reviewing") == ("REVIEWING", False) and status("off-alpha") == NEW)

    # ------------------------------------------------------------------
    print("Privacy")
    for statement in ("SELECT count(*) FROM client_vendors", "SELECT count(*) FROM clients",
                      "SELECT count(*) FROM auto_close_settings", "SELECT count(*) FROM audit_logs",
                      "UPDATE auto_close_settings SET enabled = false",
                      "SELECT public.reopen_auto_closed_for_client_vendor()"):
        try:
            with collector.begin() as connection:
                connection.execute(text(statement))
            denied = False
        except Exception as exc:
            denied = "permission denied" in str(exc)
        check(f"collector role refused: {statement}", denied)
    printed = "".join(switch(*args).stdout for args in (("status",), ("apply-existing", "--dry-run")))
    check("no client value in the command output", MARK not in printed)
    check("no client value in the audit log",
          sql("SELECT count(*) FROM audit_logs WHERE changes::text LIKE :m", m=f"%{MARK}%").scalar() == 0)
    collector.dispose()

    # ------------------------------------------------------------------
    print("Advisory page flag")
    from fastapi.testclient import TestClient

    from app.main import app
    from app.services.auth import create_user

    with Session(engine) as db:
        create_user(db, username="Fake Analyst", password="correct horse battery staple 42")
    analyst = TestClient(app)
    analyst.post("/api/auth/login", data={"username": "Fake Analyst",
                                          "password": "correct horse battery staple 42"}, follow_redirects=False)
    detail = analyst.get(f"/api/advisories/{ids['delta-off']}")
    check("auto-closed: auto_closed true", detail.status_code == 200 and detail.json()["auto_closed"] is True,
          detail.text[:200])
    check("a never-closed one: false", analyst.get(f"/api/advisories/{ids['beta-1']}").json()["auto_closed"] is False)
    analyst.put(f"/api/advisories/{ids['delta-off']}/tracking", json={"status": "NOT_APPLICABLE"})
    check("set by a person (same status): flag cleared",
          analyst.get(f"/api/advisories/{ids['delta-off']}").json()["auto_closed"] is False)

    # ------------------------------------------------------------------
    print("Rollback")
    result = command("-m", "alembic", "downgrade", "b9f3d7a2c6e4")
    sql("INSERT INTO vendors (name) VALUES ('Epsilon')")
    vendors["Epsilon"] = sql("SELECT id FROM vendors WHERE name = 'Epsilon'").scalar()
    collect("eps-1", "Epsilon")
    check("c4e8a1f6d3b9 downgrade: audit entry per auto-close again", result.returncode == 0
          and status("eps-1") == CLOSED and audit("auto: no client has this vendor", "eps-1") == 1,
          (result.stdout + result.stderr)[-400:])
    result = command("-m", "alembic", "upgrade", "head")
    collect("eps-2", "Epsilon")
    check("... upgrade again: none", result.returncode == 0 and status("eps-2") == CLOSED
          and closed_quietly("eps-2"), (result.stdout + result.stderr)[-400:])
    # Past the workflow history (b9f3d7a2c6e4), which stops while it has rows.
    os.environ["WORKFLOW_HISTORY_DROP"] = "yes"
    result = command("-m", "alembic", "downgrade", "b8d2f4a6c1e9")
    check("downgrade: triggers, functions, table, column gone; counts only",
          result.returncode == 0 and "marked rows stay Not applicable" in result.stdout
          and sql("SELECT count(*) FROM pg_trigger WHERE tgname LIKE '%auto_close%'").scalar() == 0
          and sql("SELECT to_regclass('auto_close_settings') IS NULL").scalar(),
          (result.stdout + result.stderr)[-600:])
    result = command("-m", "alembic", "upgrade", "head")
    check("upgrade again", result.returncode == 0, result.stderr[-400:])
    engine.dispose()

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
