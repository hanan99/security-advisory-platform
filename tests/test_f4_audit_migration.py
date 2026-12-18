"""
F4 migration (alembic c5d8e2f1a9b4): sensitive values in existing client
audit entries are redacted.

On a throwaway PostgreSQL instance (started and stopped by the test, in
a temporary folder; the real database server is never touched), with
the schema built by the project's own migrations up to the revision
before it, fake old-format audit rows of every shape
(created/deleted snapshots with contacts and vendor links, old/new
changes, already-redacted rows, client CVE tracking, non-client rows)
are inserted; then the migration runs through Alembic:

- no fake sensitive value is left in audit_logs
- field names, who, which client, and the non-sensitive values stay
- rows that need no change (and non-client rows) are left exactly as
  they were; only counts are printed, never a value
- running it again changes nothing; downgrade changes nothing
- the migration's frozen rule matches app/services/audit.py today

    .venv/bin/python tests/test_f4_audit_migration.py
"""

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
REVISION = "c5d8e2f1a9b4"
PREVIOUS = "7c3e91a2d4b5"


def start_postgres(tmp: Path) -> tuple[str, list[str]]:
    """A throwaway server: (database URL, command that stops it)."""
    bins = sorted(Path("/usr/lib/postgresql").glob("*/bin"), key=lambda p: int(p.parent.name))
    bin_dir = Path(os.environ.get("PG_BIN") or (bins[-1] if bins else ""))
    if not (bin_dir / "initdb").exists():
        raise SystemExit("initdb not found; set PG_BIN")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    data = tmp / "data"
    subprocess.run([bin_dir / "initdb", "-D", data, "-U", "postgres", "--auth=trust"],
                   check=True, capture_output=True)
    subprocess.run([bin_dir / "pg_ctl", "-D", data, "-l", tmp / "pg.log", "-w", "-o",
                    f"-p {port} -k {tmp} -c listen_addresses=127.0.0.1", "start"],
                   check=True, capture_output=True)
    stop = [str(bin_dir / "pg_ctl"), "-D", str(data), "-m", "fast", "stop"]
    for sql in ("CREATE ROLE security_monitor LOGIN",
                "CREATE DATABASE security_monitor OWNER security_monitor"):
        subprocess.run(["psql", "-X", "-q", "-h", "127.0.0.1", "-p", str(port), "-U", "postgres",
                        "-d", "postgres", "-c", sql], check=True, capture_output=True)
    return f"postgresql+psycopg://security_monitor@127.0.0.1:{port}/security_monitor", stop


def main() -> int:
    tmp = temp_dir("f4mig-")
    url, stop = start_postgres(tmp)
    try:
        return run(url)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str) -> int:
    env = {**os.environ, "DATABASE_URL": url}

    def alembic(*args: str) -> str:
        result = subprocess.run(
            [sys.executable, "-W", "ignore", "-m", "alembic", *args],
            cwd=REPO, env=env, capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise SystemExit(f"alembic {' '.join(args)} failed:\n{result.stderr[-2000:]}")
        return result.stdout + result.stderr

    os.environ["DATABASE_URL"] = url
    sys.path.insert(0, str(REPO))
    from sqlalchemy import create_engine, text

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    alembic("upgrade", PREVIOUS)
    engine = create_engine(url)

    marker_count = 0
    markers: list[str] = []

    def secret() -> str:
        nonlocal marker_count
        marker_count += 1
        value = f"SECRET-{marker_count:03d}"
        markers.append(value)
        return value

    def snapshot() -> dict:
        return {
            "name": secret(), "contract_number": secret(), "annual_contract_fee": secret(),
            "contract_start": "2026-01-01", "contract_end": None, "contract_type": secret(),
            "priority": "HIGH", "contact_name": secret(), "contact_email": secret(),
            "contact_phone": None, "notes": secret(),
            "contacts": [{"id": 7, "name": secret(), "email": secret(), "phone": None}],
            "vendors": [{"vendor_id": 3, "analysis_enabled": True, "remediation_enabled": False,
                         "remediation_notes": secret(), "sla_remediation": secret()}],
        }

    # (entity_type, action, changes, should change)
    rows = [
        ("CLIENT", "CREATE", {"created": snapshot()}, True),
        ("CLIENT", "DELETE", {"deleted": snapshot()}, True),
        ("CLIENT", "UPDATE", {"name": {"old": secret(), "new": secret()},
                              "priority": {"old": "HIGH", "new": "LOW"}}, True),
        ("CLIENT", "UPDATE", {"notes": {"old": None, "new": secret()}}, True),
        ("CLIENT", "UPDATE", {"contacts": {"old": [], "new": [{"id": 9, "name": secret(),
                                                               "email": None, "phone": None}]}}, True),
        ("CLIENT_VENDOR", "CREATE", {"created": {"analysis_enabled": True, "remediation_enabled": True,
                                                 "remediation_notes": secret(), "sla_remediation": None}}, True),
        ("CLIENT_VENDOR", "DELETE", {"deleted": {"vendor_id": 3, "vendor_name": "Cisco",
                                                 "remediation_notes": secret()}}, True),
        ("CLIENT", "UPDATE", {"priority": {"old": "HIGH", "new": "LOW"}}, False),
        ("CLIENT", "UPDATE", {"name": {"old": "[redacted]", "new": "[redacted]"}}, False),
        ("CLIENT_VENDOR", "UPDATE", {"analysis_enabled": {"old": True, "new": False}}, False),
        ("CLIENT_CVE_TRACKING", "UPDATE", {"status": {"old": "PENDING_REVIEW", "new": "REVIEWING"},
                                           "is_affected": {"old": False, "new": True}}, False),
        ("CLIENT", "UPDATE", None, False),
        # Not a client entry: never touched, whatever it holds.
        ("ADVISORY_WORKFLOW", "UPDATE", {"notes": {"old": "NOT-CLIENT-1", "new": "NOT-CLIENT-2"}}, False),
    ]
    expected_changed = sum(1 for r in rows if r[3])

    with engine.begin() as c:
        for i, (etype, action, changes, _) in enumerate(rows, start=1):
            c.execute(
                text("INSERT INTO audit_logs (id, username, action, entity_type, entity_id, changes, created_at) "
                     "VALUES (:id, 'tester', :a, :e, :eid, CAST(:ch AS json), CURRENT_TIMESTAMP)"),
                {"id": i, "a": action, "e": etype, "eid": f"{40 + i}",
                 "ch": None if changes is None else json.dumps(changes)},
            )

    def load() -> dict[int, dict]:
        with engine.connect() as c:
            return {
                r.id: {"username": r.username, "entity_id": r.entity_id, "entity_type": r.entity_type,
                       "changes": r.changes}
                for r in c.execute(text("SELECT * FROM audit_logs ORDER BY id"))
            }

    before = load()

    print("Upgrade")
    output = alembic("upgrade", REVISION)
    after = load()
    reported = [line for line in output.splitlines() if line.startswith("F4:")]
    client_rows = sum(1 for r in rows if r[0].startswith("CLIENT") and r[2] is not None)
    check("reports counts", reported == [f"F4: {client_rows} client audit rows checked, "
                                         f"{expected_changed} redacted"], str(reported))
    check("output holds no value", not any(m in output for m in markers))

    text_after = json.dumps(after)
    check(f"none of the {len(markers)} fake sensitive values left",
          not any(m in text_after for m in markers))
    check("rows that need no change are untouched",
          all(after[i]["changes"] == before[i]["changes"]
              for i, r in enumerate(rows, start=1) if not r[3]))
    check("non-client row untouched", "NOT-CLIENT-1" in text_after)
    check("who and which client unchanged",
          all(after[i]["username"] == before[i]["username"] and after[i]["entity_id"] == before[i]["entity_id"]
              for i in after))

    created = after[1]["changes"]["created"]
    check("field names kept, values redacted",
          created["name"] == "[redacted]" and created["contacts"][0]["email"] == "[redacted]"
          and created["vendors"][0]["sla_remediation"] == "[redacted]")
    check("non-sensitive values kept",
          created["contract_start"] == "2026-01-01" and created["priority"] == "HIGH"
          and created["contacts"][0]["id"] == 7 and created["vendors"][0]["analysis_enabled"] is True)
    check("empty values stay empty", created["contract_end"] is None and created["contacts"][0]["phone"] is None)
    check("update keeps its shape",
          after[3]["changes"] == {"name": {"old": "[redacted]", "new": "[redacted]"},
                                  "priority": {"old": "HIGH", "new": "LOW"}})
    check("set-from-empty stays visible", after[4]["changes"] == {"notes": {"old": None, "new": "[redacted]"}})

    print("Rerun and downgrade")
    output = alembic("downgrade", PREVIOUS)
    check("downgrade changes nothing", load() == after)
    output = alembic("upgrade", REVISION)
    check("running it again redacts nothing",
          f"{client_rows} client audit rows checked, 0 redacted" in output and load() == after)

    print("Frozen rule matches the app's")
    import importlib.util

    from app.services import audit

    spec = importlib.util.spec_from_file_location(
        "f4_migration", REPO / "alembic/versions" / f"{REVISION}_redact_client_audit_values.py")
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    # Fields added to the app's allowlist later, for fields that didn't
    # exist when the migration ran (so no old entry has them).
    added_later = {
        "is_primary",
        # Client work assignments (CLIENT_ASSIGNMENT): ids and the stage.
        "advisory_id", "client_id", "assignee_id", "stage",
        # Planned patch dates (CLIENT_PATCH_SCHEDULE, trial).
        "starts_at", "ends_at", "note_changed", "cancelled",
        # ...their 2-hour slots (start times only; migration f3b8d2a6c9e1).
        "slots",
        # Time spent per client + CVE (CLIENT_CVE_TIME): CVE id, minutes.
        "minutes", "cve_id",
        # Client CVE marked Not affected (CLIENT_CVE_TRACKING).
        "not_affected",
        # Notes per client + advisory + CVE (CLIENT_CVE_VERSION_NOTE).
        "cleared",
        # A status set on every CVE of an advisory at once
        # (CLIENT_ITEM_STATUS): how many CVEs changed.
        "cve_count",
    }
    check("same safe fields (plus those added later)",
          migration.SAFE_FIELDS | added_later == audit.CLIENT_SAFE_FIELDS
          and not migration.SAFE_FIELDS & added_later)
    check("same structure keys", migration.STRUCTURE_KEYS == audit.CLIENT_STRUCTURE_KEYS)
    check("same result on every test row",
          all(migration.redact(r[2]) == audit.redact_client_changes(r[2])
              for r in rows if r[2] is not None and r[0].startswith("CLIENT")))

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
