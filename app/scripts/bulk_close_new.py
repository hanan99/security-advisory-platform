"""One-off cleanup before go-live: set untouched NEW advisories to Not applicable.

    sudo bash deploy/release/run_as_service.sh bulk-close-new --before 2026-10-21 --dry-run
    sudo bash deploy/release/run_as_service.sh bulk-close-new --before 2026-10-21
    sudo bash deploy/release/run_as_service.sh bulk-close-new --undo --dry-run
    sudo bash deploy/release/run_as_service.sh bulk-close-new --undo

Closes every advisory that is still NEW and was first detected before
--before (a date, midnight Europe/Rome), unless it has work on it: a
client status for one of its CVEs, an assignment, an analyst note, a
CVSS override, a product override or a patch schedule. Those are skipped
and counted per reason (an advisory can count under several).

The real run is one transaction: each closed advisory gets
advisory_tracking.bulk_closed_at (the mark) and one audit entry as
"system". Collection is held off meanwhile (lock on advisory_events), so
a vendor update can't slip in between. A later visible vendor update
reopens a marked advisory (trigger, migration b8d2f4a6c1e9); any status
change by a person clears the mark.

--undo sets the advisories still marked back to NEW. Prints counts only
(per vendor); never reads client values, only whether rows exist.
"""

import argparse
import sys
from collections import Counter
from datetime import date, datetime, time, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.models import AdvisoryTracking
from app.db.session import SessionLocal
from app.services.workflow_history import set_system_actor
from app.services.advisory_tracking import set_advisory_status
from app.services.audit import add_audit_log

LOCAL_TZ = ZoneInfo("Europe/Rome")

ACTION = "BULK_STATUS_CHANGE"
REASON = "bulk cleanup before go-live"
UNDO_REASON = "undo: bulk cleanup before go-live"

# Work on an advisory that keeps it out of the cleanup, as
# (key, label, SQL condition on advisory a / tracking t). Only whether a
# row exists: no client value is read.
WORK = (
    ("client_status", "a client status for one of its CVEs",
     "EXISTS (SELECT 1 FROM advisory_cves ac JOIN client_cve_tracking c"
     " ON c.cve_id = ac.cve_id AND c.advisory_id = ac.advisory_id WHERE ac.advisory_id = a.id)"),
    ("assignment", "an assignment",
     "EXISTS (SELECT 1 FROM client_assignments x WHERE x.advisory_id = a.id)"),
    ("note", "an analyst note",
     "EXISTS (SELECT 1 FROM advisory_notes x WHERE x.advisory_id = a.id)"),
    ("cvss_override", "a CVSS or severity set by hand",
     "(t.cvss_override IS NOT NULL OR t.cvss_na OR t.manual_severity IS NOT NULL)"),
    ("product_override", "a product override",
     "EXISTS (SELECT 1 FROM advisory_product_overrides x WHERE x.advisory_id = a.id)"),
    ("patch_schedule", "a patch schedule",
     "EXISTS (SELECT 1 FROM patch_schedules x WHERE x.advisory_id = a.id)"),
)

# First detected: the "created" event (what Today's CVEs calls New), else
# the row's creation time.
CANDIDATES = f"""
SELECT a.id, v.name AS vendor, COALESCE(t.status, 'NEW') AS status,
       {', '.join(f'({condition}) AS {key}' for key, _, condition in WORK)}
  FROM advisories a
  JOIN vendors v ON v.id = a.vendor_id
  LEFT JOIN advisory_tracking t ON t.advisory_id = a.id
 WHERE COALESCE(
           (SELECT min(e.detected_at) FROM advisory_events e
             WHERE e.advisory_id = a.id AND e.event_type = 'created'),
           a.created_at
       ) < :cutoff
 ORDER BY a.id
"""

MARKED = """
SELECT t.advisory_id AS id, v.name AS vendor
  FROM advisory_tracking t
  JOIN advisories a ON a.id = t.advisory_id
  JOIN vendors v ON v.id = a.vendor_id
 WHERE t.bulk_closed_at IS NOT NULL AND t.status = 'NOT_APPLICABLE'
 ORDER BY t.advisory_id
"""


def cutoff_of(value: str) -> datetime:
    """Midnight Europe/Rome at the start of that date, in UTC."""
    day = date.fromisoformat(value)
    return datetime.combine(day, time.min, tzinfo=LOCAL_TZ).astimezone(timezone.utc)


def hold_off_collection(db: Session) -> None:
    """No new advisory events until commit: a vendor update can't land
    between choosing the advisories and closing them."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SET LOCAL lock_timeout = '30s'"))
        db.execute(text("LOCK TABLE advisory_events IN SHARE MODE"))


def per_vendor(title: str, counts: Counter) -> None:
    print(f"{title}:")
    if not counts:
        print("  (none)")
    for vendor, count in sorted(counts.items(), key=lambda item: (-item[1], item[0].lower())):
        print(f"  {vendor}: {count}")


def confirm(question: str) -> bool:
    return input(f"{question} Type yes to continue: ").strip().lower() == "yes"


def close(db: Session, *, before: str, dry_run: bool, assume_yes: bool) -> int:
    cutoff = cutoff_of(before)
    if not dry_run:
        hold_off_collection(db)
    rows = db.execute(text(CANDIDATES), {"cutoff": cutoff}).all()

    new = [row for row in rows if row.status == "NEW"]
    skipped = [row for row in new if any(getattr(row, key) for key, _, _ in WORK)]
    to_close = [row for row in new if not any(getattr(row, key) for key, _, _ in WORK)]

    print(f"First detected before {before} 00:00 (Europe/Rome): {len(rows)} advisories")
    print(f"  already past New (left alone): {len(rows) - len(new)}")
    print(f"  still New: {len(new)}")
    print(f"  skipped, work on them: {len(skipped)}")
    for key, label, _ in WORK:
        count = sum(1 for row in skipped if getattr(row, key))
        if count:
            print(f"    {label}: {count}")
    print(f"  {'would be' if dry_run else 'to be'} set to Not applicable: {len(to_close)}")
    per_vendor("Per vendor, to close", Counter(row.vendor for row in to_close))
    per_vendor("Per vendor, skipped", Counter(row.vendor for row in skipped))

    if dry_run:
        print("Dry run: nothing saved.")
        return 0
    if not to_close:
        print("Nothing to do.")
        return 0
    if not assume_yes and not confirm(f"Set {len(to_close)} advisories to Not applicable?"):
        print("Cancelled; nothing saved.")
        return 1

    now = datetime.now(timezone.utc)
    for row in to_close:
        tracking = set_advisory_status(db, advisory_id=row.id, status="NOT_APPLICABLE")
        tracking.bulk_closed_at = now
        add_audit_log(
            db, user=None, action=ACTION, entity_type="ADVISORY_WORKFLOW", entity_id=row.id,
            changes={"status": {"old": "NEW", "new": "NOT_APPLICABLE"}, "reason": REASON},
        )
    db.commit()

    marked = db.scalar(text(
        "SELECT count(*) FROM advisory_tracking WHERE bulk_closed_at = :now"
    ), {"now": now})
    print(f"Saved: {len(to_close)} advisories set to Not applicable; verified {marked} marked.")
    print("To undo (dry run first):")
    print("  sudo bash deploy/release/run_as_service.sh bulk-close-new --undo --dry-run")
    print("  sudo bash deploy/release/run_as_service.sh bulk-close-new --undo")
    return 0 if marked == len(to_close) else 1


def undo(db: Session, *, dry_run: bool, assume_yes: bool) -> int:
    if not dry_run:
        hold_off_collection(db)
    rows = db.execute(text(MARKED)).all()
    reopened = db.scalar(text(
        "SELECT count(DISTINCT entity_id) FROM audit_logs WHERE entity_type = 'ADVISORY_WORKFLOW'"
        " AND username = 'system' AND changes::text LIKE '%vendor update after bulk cleanup%'"
    ))

    print(f"Still closed by the bulk cleanup: {len(rows)} advisories "
          f"({'would be' if dry_run else 'to be'} set back to New)")
    print(f"  (reopened by a vendor update since: {reopened}; "
          "changed by a person: not marked any more, left alone)")
    per_vendor("Per vendor", Counter(row.vendor for row in rows))

    if dry_run:
        print("Dry run: nothing saved.")
        return 0
    if not rows:
        print("Nothing to do.")
        return 0
    if not assume_yes and not confirm(f"Set {len(rows)} advisories back to New?"):
        print("Cancelled; nothing saved.")
        return 1

    for row in rows:
        set_advisory_status(db, advisory_id=row.id, status="NEW")
        add_audit_log(
            db, user=None, action=ACTION, entity_type="ADVISORY_WORKFLOW", entity_id=row.id,
            changes={"status": {"old": "NOT_APPLICABLE", "new": "NEW"}, "reason": UNDO_REASON},
        )
    db.commit()

    left = db.scalar(text("SELECT count(*) FROM advisory_tracking WHERE bulk_closed_at IS NOT NULL"))
    print(f"Saved: {len(rows)} advisories set back to New; verified {left} still marked.")
    return 0 if left == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--before", metavar="YYYY-MM-DD",
                      help="close New advisories first detected before this date (Europe/Rome)")
    what.add_argument("--undo", action="store_true",
                      help="set the advisories still closed by the cleanup back to New")
    parser.add_argument("--dry-run", action="store_true", help="counts only, nothing saved")
    parser.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    args = parser.parse_args(argv)

    if args.before is not None:
        try:
            cutoff_of(args.before)
        except ValueError:
            parser.error("--before: a date as YYYY-MM-DD, e.g. 2026-10-21")

    db = SessionLocal()
    # Its status changes are in the workflow history as "system".
    set_system_actor(db)
    try:
        print(f"Database: {db.bind.url.database}")
        if args.undo:
            return undo(db, dry_run=args.dry_run, assume_yes=args.yes)
        return close(db, before=args.before, dry_run=args.dry_run, assume_yes=args.yes)
    except Exception as exc:
        db.rollback()
        print(f"Error, nothing saved: {exc}")
        return 1
    finally:
        # A dry run (or a cancelled run) leaves nothing behind.
        db.rollback()
        db.close()


if __name__ == "__main__":
    sys.exit(main())
