"""
One remediation time per client + advisory (migration e6b2d9f4a8c1).

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), with fake data and throwaway
keys only:

- dry run: counts only (per-CVE times, item times after, the sum of
  minutes, items over 99h 59m, items recorded on different days), no
  names
- upgrade: per-CVE times added up per client + advisory (a sum over 99h
  59m kept), recorded_at / recorded_by = the latest; advisory work rows
  unchanged; the sum of all client minutes unchanged; originals in the
  backup table (the collector role can't read it); no workflow history
  written; prints counts only; the new
  constraints (one per client + advisory, no CVE on a client row)
- reports after it: remediation per client = the old per-CVE sum
  (+ the advisory work share), Analysis only clients 0 and no share;
  vendor totals the same as the per-CVE sums
- downgrade: unchanged items get their per-CVE rows back exactly, a time
  changed after the upgrade goes on the item's first CVE; the backup
  table dropped; refused (nothing changed) for a later time over 99h 59m;
  upgrade again

    .venv/bin/python tests/test_item_time_per_item_migration.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "d2a7f4c9e1b6"
MARK = "ZZ-ITEM-TIME-7731"


def main() -> int:
    tmp = temp_dir("item-time-")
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

    def python(*args: str) -> tuple[int, str]:
        result = subprocess.run([sys.executable, "-W", "ignore", *args],
                                cwd=REPO, env=os.environ, capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    code, output = python("-m", "alembic", "upgrade", BEFORE)
    if code:
        print(output[-2000:])
        return 2

    from sqlalchemy import create_engine, select, text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, Client, ClientCVETracking, ClientItemTime, ClientVendor, User, Vendor,
    )
    from app.db.session import SessionLocal
    from app.services import reports
    from app.services.auth import create_user

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc)
    T1 = now - timedelta(days=3)
    T2 = now - timedelta(days=1)

    # Fake data at the revision before (the models match it apart from the
    # constraints this migration changes). K1: remediation contract; K2:
    # "Analisi" (Analysis only, an old time); K3: no contract type.
    with SessionLocal() as db:
        create_user(db, username="Fake Analyst", password="correct horse battery staple 42")
        vendor = Vendor(name="Fake Vendor")
        db.add(vendor)
        db.flush()
        cves = [CVE(cve_id=f"CVE-2026-7100{i}") for i in range(1, 5)]
        db.add_all(cves)
        a1 = Advisory(vendor_id=vendor.id, advisory_id="FV-1", title="Advisory FV-1", cvss=8.0, severity="High",
                      published_at=now - timedelta(days=4), updated_at=now, source_url="https://example.invalid/1",
                      source_type="html", collected_at=now)
        a2 = Advisory(vendor_id=vendor.id, advisory_id="FV-2", title="Advisory FV-2", cvss=6.0, severity="Medium",
                      published_at=now - timedelta(days=4), updated_at=now, source_url="https://example.invalid/2",
                      source_type="html", collected_at=now)
        k1 = Client(name=f"Fake K1 {MARK}", contract_type="Analisi+Remediation")
        k2 = Client(name=f"Fake K2 {MARK}", contract_type=" analisi ")
        k3 = Client(name=f"Fake K3 {MARK}")
        db.add_all([a1, a2, k1, k2, k3])
        db.flush()
        c1, c2, c3, c4 = cves
        db.add_all([AdvisoryCVE(advisory_id=a1.id, cve_id=c.id) for c in (c1, c2, c3)]
                   + [AdvisoryCVE(advisory_id=a2.id, cve_id=c4.id)]
                   + [ClientVendor(client_id=k.id, vendor_id=vendor.id) for k in (k1, k2, k3)])
        db.flush()
        for client, adv, cve in ((k1, a1, c1), (k1, a1, c2), (k1, a1, c3), (k1, a2, c4), (k2, a1, c1), (k3, a1, c1)):
            db.add(ClientCVETracking(client_id=client.id, advisory_id=adv.id, cve_id=cve.id, is_affected=True,
                                     status="UPDATED"))
        db.flush()

        def time(client, adv, cve, minutes, at, by):
            db.add(ClientItemTime(advisory_id=adv.id, client_id=client.id, cve_id=cve.id, minutes=minutes,
                                  recorded_by_name=by, recorded_at=at))

        time(k1, a1, c1, 90, T1, "first")
        time(k1, a1, c2, 4000, T2, "second")       # the latest: its date and name are kept
        time(k1, a1, c3, 2500, T1, "third")         # K1 / FV-1: 6590 min, over 99h 59m, two days
        time(k1, a2, c4, 30, T2, "fourth")
        time(k2, a1, c1, 45, T2, "fifth")           # Analysis only: stays stored, counts 0
        time(k3, a1, c1, 15, T2, "sixth")
        db.add(ClientItemTime(advisory_id=a1.id, minutes=60, recorded_by_name="Fake Analyst", recorded_at=T2))
        db.commit()
        K1, K2, K3, A1, A2 = k1.id, k2.id, k3.id, a1.id, a2.id
        C1 = c1.id

    def client_rows():
        return sorted(tuple(r) for r in sql(
            "SELECT client_id, advisory_id, cve_id, minutes, recorded_by_name FROM client_item_times "
            "WHERE client_id IS NOT NULL"))

    before_rows = client_rows()
    history = sql("SELECT count(*) FROM workflow_history").scalar()

    print("Dry run")
    code, output = python("-m", "app.scripts.item_time_per_item_dry_run")
    counts = {line[10:]: int(line[:8]) for line in output.splitlines() if line[:8].strip().isdigit()}
    check("dry run: counts only", code == 0 and counts == {
        "per-CVE client times now": 6,
        "item times after the migration (one per client + advisory)": 4,
        "sum of client minutes (unchanged by the migration)": 6680,
        "items over 99h 59m after adding up": 1,
        "items with times recorded on different days (count on the latest)": 1,
    }, output)
    check("dry run: no names", MARK not in output and "first" not in output, output)

    # The collector role as production has it (before the upgrade): the
    # new backup table must not be readable by it without re-running
    # the script.
    port = urlparse(url.replace("postgresql+psycopg", "postgresql")).port
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "postgres", "-d", "security_monitor", "-f", str(REPO / "deploy/db/collector_role.sql")],
                   check=True, capture_output=True)

    print("Upgrade")
    code, output = python("-m", "alembic", "upgrade", "head")
    check("upgrade runs", code == 0, output[-1500:])
    check("prints counts only", "6 per-CVE times -> 4 item times (sum of minutes unchanged); 1 item(s) over 99h 59m; "
          "1 item(s) with times recorded on different days" in output and MARK not in output, output[-800:])
    rows = client_rows()
    check("one time per client + advisory, added up, no CVE; the latest recorder kept",
          rows == sorted([(K1, A1, None, 6590, "second"), (K1, A2, None, 30, "fourth"), (K2, A1, None, 45, "fifth"),
                          (K3, A1, None, 15, "sixth")]), str(rows))
    latest = sql("SELECT recorded_at FROM client_item_times WHERE client_id = :c AND advisory_id = :a",
                 c=K1, a=A1).scalar()
    check("recorded_at = the latest of the item's times", latest == T2, str(latest))
    check("sum of client minutes unchanged",
          sql("SELECT SUM(minutes) FROM client_item_times WHERE client_id IS NOT NULL").scalar() == 6680)
    check("advisory work unchanged", sql("SELECT minutes FROM client_item_times WHERE client_id IS NULL").scalar() == 60)
    backup = sorted(tuple(r) for r in sql(
        "SELECT client_id, advisory_id, cve_id, minutes, recorded_by_name FROM client_item_times_per_cve_backup"))
    check("the original per-CVE rows kept in the backup table", backup == before_rows, str(backup))
    check("no workflow history written by the conversion",
          sql("SELECT count(*) FROM workflow_history").scalar() == history)
    collector = create_engine(url.replace("//security_monitor@", "//security_monitor_collector@"))
    try:
        with collector.connect() as connection:
            connection.execute(text("SELECT count(*) FROM client_item_times_per_cve_backup"))
        denied = False
    except Exception as exc:
        denied = "permission denied" in str(exc)
    collector.dispose()
    check("the collector role can't read the backup table", denied)

    def refused(statement: str, **params) -> bool:
        try:
            sql(statement, **params)
        except Exception:
            return True
        return False

    check("one time per client + advisory (a second row refused)", refused(
        "INSERT INTO client_item_times (advisory_id, client_id, minutes, recorded_by_name, recorded_at) "
        "VALUES (:a, :c, 5, 'x', now())", a=A1, c=K1))
    check("a client row with a CVE refused", refused(
        "INSERT INTO client_item_times (advisory_id, client_id, cve_id, minutes, recorded_by_name, recorded_at) "
        "VALUES (:a, :c, :v, 5, 'x', now())", a=A2, c=K3, v=C1))

    code, output = python("-m", "app.scripts.item_time_per_item_dry_run")
    check("dry run after: what is there", code == 0 and "4  item times now" in output
          and "6  per-CVE times kept in the backup" in output, output)

    print("Reports after the upgrade")
    start = (now - timedelta(days=10)).date().isoformat()
    end = now.date().isoformat()
    with SessionLocal() as db:
        me = db.scalar(select(User).where(User.username == "Fake Analyst"))

        def summary(base, factors):
            request = reports.parse_request(base, [], start, end, "published", factors, [])
            built = reports.build(db, request, user=me, detail_limit=None)
            table = next(t for t in built["tables"] if t["key"] == "summary")
            labels = [c["label"] for c in table["columns"]]
            return {row[0]: dict(zip(labels, row)) for row in table["rows"]}

        clients = summary("client", ["remediation", "analysis"])
        vendors = summary("vendor", ["remediation", "analysis"])
    k1, k2, k3 = (clients.get(f"Fake {k} {MARK}", {}) for k in ("K1", "K2", "K3"))
    check("K1: its per-CVE sums (6590 + 30) + half the advisory work (K2 Analysis only doesn't share it)",
          k1.get("Remediation time") == 6590 + 30 + 30, str(k1))
    check("K3: 15 + the other half", k3.get("Remediation time") == 15 + 30, str(k3))
    check("K2 (Analysis only): remediation 0 though its old time stays stored; analysis as before",
          k2.get("Remediation time") == 0 and k2.get("Analysis time") == 120
          and sql("SELECT minutes FROM client_item_times WHERE client_id = :c", c=K2).scalar() == 45, str(k2))
    check("analysis: 2h per client + advisory, never per CVE (K1: 2 items = 4h)", k1.get("Analysis time") == 240)
    check("vendor: the same per-CVE sums (without Analysis only) + the advisory work",
          vendors.get("Fake Vendor", {}).get("Remediation time") == 6590 + 30 + 15 + 60, str(vendors))

    print("Downgrade")
    # K3's time changed after the upgrade (the pencil): goes on its first CVE.
    sql("UPDATE client_item_times SET minutes = 20, recorded_at = now() WHERE client_id = :c", c=K3)
    history = sql("SELECT count(*) FROM workflow_history").scalar()
    code, output = python("-m", "alembic", "downgrade", BEFORE)
    check("downgrade runs", code == 0, output[-1500:])
    check("downgrade prints counts", "3 item time(s) back to their per-CVE times, 1 put on the item's first CVE"
          in output, output[-600:])
    rows = client_rows()
    expected = sorted([r for r in before_rows if r[0] != K3] + [(K3, A1, C1, 20, "sixth")])
    check("unchanged items: their per-CVE rows back exactly; the changed one on its first CVE", rows == expected,
          str(rows))
    check("backup table dropped", "client_item_times_per_cve_backup" not in {
        r[0] for r in sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")})
    check("no history written by the downgrade", sql("SELECT count(*) FROM workflow_history").scalar() == history)

    print("Upgrade again; a later time over 99h 59m stops the downgrade")
    code, output = python("-m", "alembic", "upgrade", "head")
    check("upgrade again", code == 0 and len(client_rows()) == 4, output[-800:])
    sql("UPDATE client_item_times SET minutes = 7000, recorded_at = now() WHERE client_id = :c", c=K3)
    code, output = python("-m", "alembic", "downgrade", BEFORE)
    check("refused: a time entered after the upgrade over 99h 59m can't fit one CVE",
          code != 0 and "over 99h 59m" in output, output[-600:])
    check("...nothing changed (still one time per item, the backup there)", len(client_rows()) == 4
          and sql("SELECT count(*) FROM client_item_times_per_cve_backup").scalar() == 6)

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
