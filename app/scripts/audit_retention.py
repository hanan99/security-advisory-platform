"""Nightly audit log retention: delete entries older than AUDIT_RETENTION_DAYS.

On security-monitor-audit-retention.timer, as the service user with the
app's database login (/etc/security-monitor/backend.env). By hand:

    sudo bash deploy/release/run_as_service.sh audit-retention --dry-run
    sudo systemctl start security-monitor-audit-retention

AUDIT_RETENTION_DAYS (backend.env): whole days, default 7, at least 1; a
bad value fails the run (nothing deleted). Entries created before now
minus that many days are deleted in one transaction, and, when there
were any, one summary entry is written as "system": "Retention: N
entries older than <dd-mm-yyyy HH:MM> deleted". Each real run is
recorded in job_runs for the System Health page.

--dry-run: the count only; nothing deleted or recorded. Counts only: no
entry's contents are read or printed.
"""

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.services.audit import add_audit_log
from app.services.job_runs import AUDIT_RETENTION, finish_job_run, start_job_run

LOCAL_TZ = ZoneInfo("Europe/Rome")

SETTING = "AUDIT_RETENTION_DAYS"
DEFAULT_DAYS = 7
MINIMUM_DAYS = 1

ACTION = "AUDIT_RETENTION"
ENTITY_TYPE = "AUDIT_LOG"


def retention_days(value: str | None) -> int:
    """The setting's value; ValueError if it isn't a whole number >= 1."""
    if value is None or not value.strip():
        return DEFAULT_DAYS
    days = int(value.strip())
    if days < MINIMUM_DAYS:
        raise ValueError(f"must be at least {MINIMUM_DAYS}")
    return days


def local_label(moment: datetime) -> str:
    return moment.astimezone(LOCAL_TZ).strftime("%d-%m-%Y %H:%M")


def message_of(deleted: int, cutoff: datetime) -> str:
    return f"Retention: {deleted} entries older than {local_label(cutoff)} deleted"


def apply_retention(db: Session, *, days: int, now: datetime, dry_run: bool) -> tuple[int, str]:
    """(entries deleted -- or that would be --, summary line)."""
    cutoff = now - timedelta(days=days)
    if dry_run:
        count = db.scalar(
            text("SELECT count(*) FROM audit_logs WHERE created_at < :cutoff"), {"cutoff": cutoff}
        )
        return count, f"Dry run: {count} entries older than {local_label(cutoff)} would be deleted"

    deleted = db.execute(
        text("DELETE FROM audit_logs WHERE created_at < :cutoff"), {"cutoff": cutoff}
    ).rowcount
    if deleted:
        add_audit_log(
            db, user=None, action=ACTION, entity_type=ENTITY_TYPE, entity_id=None,
            changes={"message": message_of(deleted, cutoff), "deleted": deleted, "days": days},
        )
    db.commit()

    left = db.scalar(
        text("SELECT count(*) FROM audit_logs WHERE created_at < :cutoff"), {"cutoff": cutoff}
    )
    if left:
        raise RuntimeError(f"verification: {left} entries older than the cutoff still there")
    return deleted, f"{deleted} entries older than {local_label(cutoff)} deleted (keeping {days} days)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dry-run", action="store_true", help="count only, nothing deleted or recorded")
    args = parser.parse_args(argv)

    db = SessionLocal()
    job_run_id = None
    try:
        print(f"Database: {db.bind.url.database}")
        now = datetime.now(timezone.utc)
        if not args.dry_run:
            job_run_id = start_job_run(db, AUDIT_RETENTION, started_at=now)
        try:
            days = retention_days(os.environ.get(SETTING))
        except ValueError as exc:
            print(f"Error, nothing deleted: {SETTING}={os.environ.get(SETTING)!r}: {exc}")
            if job_run_id is not None:
                finish_job_run(db, job_run_id, status="failed", finished_at=datetime.now(timezone.utc),
                               summary=f"invalid {SETTING}; nothing deleted")
            return 2

        _, summary = apply_retention(db, days=days, now=now, dry_run=args.dry_run)
        print(summary)
        if job_run_id is not None:
            finish_job_run(db, job_run_id, status="ok", finished_at=datetime.now(timezone.utc),
                           summary=summary)
        return 0
    except Exception as exc:
        db.rollback()
        print(f"Error: {exc}")
        if job_run_id is not None:
            try:
                # No exception text in job_runs (it's shown on the page).
                finish_job_run(db, job_run_id, status="failed", finished_at=datetime.now(timezone.utc),
                               summary="failed (journalctl -u security-monitor-audit-retention)")
            except Exception:
                db.rollback()
        return 1
    finally:
        db.rollback()
        db.close()


if __name__ == "__main__":
    sys.exit(main())
