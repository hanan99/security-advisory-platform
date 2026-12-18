"""One-off reset before go-live: delete every audit log entry (test data).

    sudo bash deploy/release/run_as_service.sh audit-log-reset --dry-run
    sudo bash deploy/release/run_as_service.sh audit-log-reset

Take a backup first: this can't be undone except by restoring one.

--dry-run prints the counts (total, per entity type) and saves nothing.
The real run asks you to type yes, then in one transaction deletes every
audit_logs entry and writes one entry as "system": "Audit log reset
before go-live: N test entries deleted". New entries are held off for
those few moments (lock on audit_logs), never while waiting for "yes".

Counts only: no entry's contents are read or printed.
"""

import argparse
import sys

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.services.audit import add_audit_log

ACTION = "AUDIT_LOG_RESET"
ENTITY_TYPE = "AUDIT_LOG"


def message_of(deleted: int) -> str:
    return f"Audit log reset before go-live: {deleted} test entries deleted"


def print_counts(db: Session) -> int:
    total = db.scalar(text("SELECT count(*) FROM audit_logs"))
    print(f"Audit log entries: {total}")
    print("Per entity type:")
    rows = db.execute(text(
        "SELECT entity_type, count(*) AS n FROM audit_logs GROUP BY entity_type ORDER BY n DESC, entity_type"
    )).all()
    if not rows:
        print("  (none)")
    for row in rows:
        print(f"  {row.entity_type}: {row.n}")
    return total


def hold_off_new_entries(db: Session) -> None:
    """No new entries until commit (reads still work), so the count in
    the reset entry is exact and nothing written meanwhile is lost."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SET LOCAL lock_timeout = '30s'"))
        db.execute(text("LOCK TABLE audit_logs IN EXCLUSIVE MODE"))


def confirm(question: str) -> bool:
    return input(f"{question} Type yes to continue: ").strip().lower() == "yes"


def reset(db: Session, *, dry_run: bool, assume_yes: bool) -> int:
    total = print_counts(db)
    if dry_run:
        print(f"Dry run: nothing deleted ({total} entries would be).")
        return 0
    # Ends the read transaction: nothing is locked while waiting.
    db.rollback()
    if not assume_yes and not confirm(
        f"Delete all {total} audit log entries? Have you taken a backup?"
    ):
        print("Cancelled; nothing deleted.")
        return 1

    hold_off_new_entries(db)
    deleted = db.execute(text("DELETE FROM audit_logs")).rowcount
    entry = add_audit_log(
        db, user=None, action=ACTION, entity_type=ENTITY_TYPE, entity_id=None,
        changes={"message": message_of(deleted), "deleted": deleted},
    )
    db.flush()
    db.commit()

    # Entries written after the commit have higher ids.
    left = db.scalar(text("SELECT count(*) FROM audit_logs WHERE id <= :id"), {"id": entry.id})
    print(f"Saved: {deleted} entries deleted; verified {left} entry left (the reset entry).")
    return 0 if left == 1 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dry-run", action="store_true", help="counts only, nothing deleted")
    parser.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    args = parser.parse_args(argv)

    db = SessionLocal()
    try:
        print(f"Database: {db.bind.url.database}")
        return reset(db, dry_run=args.dry_run, assume_yes=args.yes)
    except Exception as exc:
        db.rollback()
        print(f"Error, nothing deleted: {exc}")
        return 1
    finally:
        db.rollback()
        db.close()


if __name__ == "__main__":
    sys.exit(main())
