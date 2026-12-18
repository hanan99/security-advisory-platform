"""
One-off cleanup before go-live (app/scripts/bulk_close_new.py, migration
b8d2f4a6c1e9).

- dry run: counts only (to close, skipped per reason, per vendor),
  nothing saved
- the cutoff is midnight Europe/Rome; "first detected" is the "created"
  event
- skipped: already past New, an analyst's Not applicable, and New
  advisories with work on them (client status, assignment, note, CVSS
  override, product override, patch schedule)
- real run: the rest set to Not applicable, marked, one audit entry each
  as "system" with the reason, no client value in the audit log
- reopening (trigger, inserted as the collector role): a visible vendor
  update puts a marked advisory back to New with an audit entry; an
  invisible update doesn't; an analyst's Not applicable is never
  reopened, also after an analyst changed a marked one
- Today's CVEs still counts the vendor update
- undo: dry run first, then back to New; reopened / changed ones left
  alone
- downgrade drops the trigger and the column

Runs against a throwaway PostgreSQL instance (started and stopped by the
test, in a temporary folder) with fake data and throwaway keys only.

    .venv/bin/python tests/test_bulk_close_new.py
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

MARK = "ZZPLAINMARK"  # in every fake client value; must never reach the audit log
BEFORE = "2026-10-21"  # midnight Europe/Rome = 2026-10-20 22:00 UTC
OLD = datetime(2026, 10, 1, 9, 0, tzinfo=timezone.utc)
RECENT = datetime(2026, 10, 21, 9, 0, tzinfo=timezone.utc)


def main() -> int:
    tmp = temp_dir("bulkclose-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    keys = write_keys(tmp / "keys")
    os.environ["DATABASE_URL"] = url
    os.environ["CLIENT_DATA_KEY_DIR"] = str(keys)
    sys.path.insert(0, str(REPO))
    port = urlparse(url.replace("postgresql+psycopg", "postgresql")).port

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def command(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", *args], cwd=REPO, env=dict(os.environ),
                              capture_output=True, text=True)

    def cleanup(*args: str) -> subprocess.CompletedProcess:
        return command("-m", "app.scripts.bulk_close_new", *args)

    result = command("-m", "alembic", "upgrade", "head")
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2
    check("migration: counts only", "bulk_closed_at added, 0 existing rows unmarked" in result.stdout,
          result.stdout[-400:])
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "postgres", "-d", "security_monitor", "-f", str(REPO / "deploy/db/collector_role.sql")],
                   check=True, capture_output=True)

    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryEvent, AdvisoryNote, AdvisoryProductOverride,
        AdvisoryTracking, Client, ClientAssignment, ClientCVETracking, ClientVendor, PatchSchedule, Product,
        Vendor,
    )
    from app.services.advisory_events import advisory_ids_detected_between, local_day_bounds
    from app.services.advisory_tracking import set_advisory_status

    engine = create_engine(url)
    collector = create_engine(url.replace("//security_monitor@", "//security_monitor_collector@"))

    # ------------------------------------------------------------------
    ids: dict[str, int] = {}
    with Session(engine) as db:
        alpha, beta = Vendor(name="Alpha"), Vendor(name="Beta")
        db.add_all([alpha, beta])
        db.flush()
        client = Client(name=f"Client {MARK}")
        product = Product(vendor=alpha, name="Widget")
        db.add_all([client, product])
        db.flush()

        def advisory(key: str, vendor: Vendor, detected: datetime, status: str | None = None,
                     **tracking) -> Advisory:
            item = Advisory(vendor=vendor, advisory_id=key, title=key, source_url="https://x.invalid",
                            source_type="test", collected_at=detected, created_at=detected)
            item.events.append(AdvisoryEvent(event_type="created", detected_at=detected))
            if status or tracking:
                item.tracking = AdvisoryTracking(status=status or "NEW", **tracking)
            db.add(item)
            db.flush()
            ids[key] = item.id
            return item

        advisory("close-no-row", alpha, OLD)
        advisory("close-new-row", beta, OLD, "NEW")
        # 23:30 in Rome on the 20th: before the cutoff (21:30 UTC).
        advisory("close-late-evening", alpha, datetime(2026, 10, 20, 21, 30, tzinfo=timezone.utc))
        # 00:30 in Rome on the 21st (22:30 UTC on the 20th): not before it.
        advisory("after-midnight-rome", alpha, datetime(2026, 10, 20, 22, 30, tzinfo=timezone.utc))
        advisory("recent", beta, RECENT)
        advisory("reviewing", alpha, OLD, "REVIEWING")
        advisory("analyst-na", alpha, OLD, "NOT_APPLICABLE")
        advisory("cvss-override", alpha, OLD, "NEW", cvss_override=9.1)

        cve = CVE(cve_id="CVE-2026-0001")
        with_client = advisory("client-status", alpha, OLD)
        with_client.cve_links.append(AdvisoryCVE(cve=cve))
        # The client has the advisory's vendor (a status belongs to an
        # advisory of the client's vendors).
        db.add(ClientVendor(client_id=client.id, vendor_id=alpha.id))
        db.flush()
        db.add(ClientCVETracking(client_id=client.id, advisory_id=with_client.id, cve_id=cve.id,
                                 is_affected=False, status=None))
        db.add(ClientAssignment(advisory_id=advisory("assignment", beta, OLD).id,
                                client_id=client.id, stage="review"))
        db.add(AdvisoryNote(advisory_id=advisory("note", alpha, OLD).id, text="looked at it",
                            created_by="analyst"))
        db.add(AdvisoryProductOverride(advisory_id=advisory("product-override", alpha, OLD).id,
                                       product_id=product.id, hidden=True, updated_by="analyst"))
        db.add(PatchSchedule(advisory_id=advisory("patch-schedule", alpha, OLD).id, client_id=client.id,
                             starts_at=RECENT + timedelta(days=3), note=f"note {MARK}"))
        db.commit()

    def sql(statement: str, **params):
        with engine.begin() as connection:
            return connection.execute(text(statement), params)

    def status(key: str) -> tuple[str, bool]:
        row = sql("SELECT status, bulk_closed_at IS NOT NULL AS marked FROM advisory_tracking "
                  "WHERE advisory_id = :a", a=ids[key]).one_or_none()
        return (row.status, row.marked) if row else ("NEW", False)

    def audit_count(reason: str) -> int:
        return sql("SELECT count(*) FROM audit_logs WHERE username = 'system' "
                   "AND entity_type = 'ADVISORY_WORKFLOW' AND changes::text LIKE :r",
                   r=f"%{reason}%").scalar()

    def vendor_update(key: str, visible: bool = True) -> None:
        """What the collector writes for a vendor update, as its own role."""
        with collector.begin() as connection:
            connection.execute(text(
                "INSERT INTO advisory_events (advisory_id, event_type, detected_at, changes, visible_change) "
                "VALUES (:a, 'updated', now(), CAST(:c AS json), :v)"
            ), {"a": ids[key], "c": '{"title": {"old": "a", "new": "b"}}', "v": visible})

    closed = {"close-no-row", "close-new-row", "close-late-evening"}
    untouched = set(ids) - closed

    # ------------------------------------------------------------------
    print("Dry run")
    tracking_rows = sql("SELECT count(*) FROM advisory_tracking").scalar()
    result = cleanup("--before", BEFORE, "--dry-run")
    out = result.stdout
    check("dry run: exits 0", result.returncode == 0, out + result.stderr[-800:])
    check("dry run: counts",
          "First detected before 2026-10-21 00:00 (Europe/Rome): 11 advisories" in out
          and "already past New (left alone): 2" in out and "still New: 9" in out
          and "skipped, work on them: 6" in out and "would be set to Not applicable: 3" in out, out)
    check("dry run: skip reasons",
          all(f"{label}: 1" in out for label in (
              "a client status for one of its CVEs", "an assignment", "an analyst note",
              "a CVSS or severity set by hand", "a product override", "a patch schedule")), out)
    check("dry run: per vendor", "Per vendor, to close:\n  Alpha: 2\n  Beta: 1" in out
          and "Per vendor, skipped:\n  Alpha: 5\n  Beta: 1" in out, out)
    check("dry run: nothing saved",
          sql("SELECT count(*) FROM advisory_tracking").scalar() == tracking_rows
          and sql("SELECT count(*) FROM audit_logs").scalar() == 0
          and "Dry run: nothing saved." in out)
    check("no client value in the output", MARK not in out and MARK.lower() not in out)
    check("bad date refused", cleanup("--before", "21-10-2026", "--dry-run").returncode != 0)

    # ------------------------------------------------------------------
    print("Real run")
    result = cleanup("--before", BEFORE, "--yes")
    out = result.stdout
    check("real run: exits 0, verified", result.returncode == 0
          and "Saved: 3 advisories set to Not applicable; verified 3 marked." in out
          and "--undo --dry-run" in out, out + result.stderr[-800:])
    check("real run: the 3 closed and marked",
          all(status(key) == ("NOT_APPLICABLE", True) for key in closed),
          str({key: status(key) for key in closed}))
    check("real run: everything else unchanged",
          {key: status(key) for key in untouched} == {
              **{key: ("NEW", False) for key in untouched},
              "reviewing": ("REVIEWING", False), "analyst-na": ("NOT_APPLICABLE", False)},
          str({key: status(key) for key in untouched}))
    check("real run: reviewed_at set like an analyst's change",
          sql("SELECT count(*) FROM advisory_tracking WHERE bulk_closed_at IS NOT NULL "
              "AND reviewed_at IS NOT NULL").scalar() == 3)
    check("real run: one audit entry each, as system, with the reason",
          audit_count("bulk cleanup before go-live") == 3
          and sql("SELECT count(*) FROM audit_logs WHERE action = 'BULK_STATUS_CHANGE' "
                  "AND user_id IS NULL").scalar() == 3)
    check("no client value in the audit log",
          sql("SELECT count(*) FROM audit_logs WHERE changes::text LIKE :m", m=f"%{MARK}%").scalar() == 0)
    result = cleanup("--before", BEFORE, "--yes")
    check("second run: nothing to do", result.returncode == 0 and "Nothing to do." in result.stdout,
          result.stdout)

    # ------------------------------------------------------------------
    print("Reopening")
    vendor_update("close-new-row", visible=False)
    check("invisible update (source_data only): stays closed",
          status("close-new-row") == ("NOT_APPLICABLE", True))
    vendor_update("close-no-row")
    check("visible vendor update: back to New, mark cleared", status("close-no-row") == ("NEW", False))
    check("... reviewed_at cleared",
          sql("SELECT reviewed_at FROM advisory_tracking WHERE advisory_id = :a",
              a=ids["close-no-row"]).scalar() is None)
    check("... audit entry as system",
          audit_count("reopened: vendor update after bulk cleanup") == 1
          and sql("SELECT entity_id FROM audit_logs WHERE changes::text LIKE '%reopened%'").scalar()
          == str(ids["close-no-row"]))
    vendor_update("close-no-row")
    check("a second update: nothing more", audit_count("reopened") == 1)
    vendor_update("analyst-na")
    check("analyst's Not applicable: never reopened", status("analyst-na") == ("NOT_APPLICABLE", False))
    with Session(engine) as db:
        start, end = local_day_bounds()
        today = set(db.scalars(advisory_ids_detected_between(start, end)))
    check("Today's CVEs still shows the vendor update", ids["close-no-row"] in today, str(today))

    # ------------------------------------------------------------------
    print("Undo")
    result = cleanup("--undo", "--dry-run")
    out = result.stdout
    check("undo dry run: counts, nothing saved",
          result.returncode == 0 and "Still closed by the bulk cleanup: 2 advisories" in out
          and "reopened by a vendor update since: 1" in out and "Alpha: 1" in out and "Beta: 1" in out
          and status("close-new-row") == ("NOT_APPLICABLE", True), out)
    result = cleanup("--undo", "--yes")
    check("undo: back to New, verified",
          result.returncode == 0 and "Saved: 2 advisories set back to New; verified 0 still marked." in result.stdout
          and all(status(key) == ("NEW", False) for key in closed)
          and status("analyst-na") == ("NOT_APPLICABLE", False), result.stdout + result.stderr[-800:])
    check("undo: audit entries", audit_count("undo: bulk cleanup before go-live") == 2)

    # ------------------------------------------------------------------
    print("Analyst change after the cleanup")
    cleanup("--before", BEFORE, "--yes")
    with Session(engine) as db:
        set_advisory_status(db, advisory_id=ids["close-late-evening"], status="NOT_APPLICABLE")
        db.commit()
    check("an analyst setting the status clears the mark",
          status("close-late-evening") == ("NOT_APPLICABLE", False))
    vendor_update("close-late-evening")
    check("... and it isn't reopened", status("close-late-evening") == ("NOT_APPLICABLE", False))
    collector.dispose()

    # ------------------------------------------------------------------
    print("Rollback")
    # Past the workflow history (b9f3d7a2c6e4), which stops while it has rows.
    os.environ["WORKFLOW_HISTORY_DROP"] = "yes"
    os.environ["MANUAL_SEVERITY_DROP"] = "yes"
    result = command("-m", "alembic", "downgrade", "a6f3c8e2d9b5")
    check("downgrade: column and trigger dropped, counts only",
          result.returncode == 0 and "marked rows stay Not applicable" in result.stdout
          and sql("SELECT count(*) FROM pg_trigger WHERE tgname LIKE '%bulk_cleanup%'").scalar() == 0,
          (result.stdout + result.stderr)[-600:])
    result = command("-m", "alembic", "upgrade", "head")
    check("upgrade again", result.returncode == 0, result.stderr[-400:])
    engine.dispose()

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
