"""One-off: Fortinet "updated" events from re-fetched CVRFs that Fortinet
didn't revise (since the bf71ca8 deploy, 09.11.2026 15:34 Italian time)
become invisible, so they leave Today's CVEs / Last 7 days.

    sudo bash deploy/release/run_as_service.sh fortinet-unrevised-events --dry-run
    sudo bash deploy/release/run_as_service.sh fortinet-unrevised-events
    sudo bash deploy/release/run_as_service.sh fortinet-unrevised-events --undo ID,ID,...

An event qualifies when: vendor Fortinet, event_type "updated",
visible_change true, detected at or after the deploy, and its only changed
fields are products and/or source_data (so the vendor's updated date
didn't change). Only advisory_events.visible_change is set to false, in
one transaction; nothing else changes (the triggers on advisory_events
fire on INSERT only). --dry-run prints counts and changes nothing. The
real run prints the --undo command with the event IDs: the rollback.
"""

import argparse
import sys
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Advisory, AdvisoryEvent, Vendor
from app.db.session import SessionLocal

VENDOR = "Fortinet"
# bf71ca8 deployed 09.11.2026 15:34 Europe/Rome (CET, UTC+1).
SINCE = datetime(2026, 11, 9, 14, 34, tzinfo=timezone.utc)
ONLY_FIELDS = frozenset({"products", "source_data"})


def qualifies(event: AdvisoryEvent) -> bool:
    fields = set(event.changes or {})
    return bool(fields) and fields <= ONLY_FIELDS


def candidates(db: Session) -> list[AdvisoryEvent]:
    """Every visible Fortinet "updated" event since the deploy (locked)."""
    return db.scalars(
        select(AdvisoryEvent)
        .join(Advisory, Advisory.id == AdvisoryEvent.advisory_id)
        .join(Vendor, Vendor.id == Advisory.vendor_id)
        .where(
            Vendor.name == VENDOR,
            AdvisoryEvent.event_type == "updated",
            AdvisoryEvent.visible_change.is_(True),
            AdvisoryEvent.detected_at >= SINCE,
        )
        .order_by(AdvisoryEvent.id)
        .with_for_update(of=AdvisoryEvent)
    ).all()


def hide(db: Session, *, dry_run: bool) -> int:
    events = candidates(db)
    matching = [e for e in events if qualifies(e)]
    print(f"Visible Fortinet 'updated' events since {SINCE.isoformat()}: {len(events)}")
    print(f"  only products/source_data changed (to hide): {len(matching)}")
    print(f"  other fields changed too (kept visible):    {len(events) - len(matching)}")

    if dry_run:
        db.rollback()
        print("Dry run: nothing changed.")
        return 0
    if not matching:
        db.rollback()
        print("Nothing to change.")
        return 0

    ids = [e.id for e in matching]
    for event in matching:
        event.visible_change = False
    db.commit()

    left = sum(1 for e in candidates(db) if qualifies(e))
    db.rollback()
    print(f"Committed: {len(ids)} events set to visible_change = false. "
          f"Verified: {left} such visible events left.")
    print("Rollback: sudo bash deploy/release/run_as_service.sh "
          f"fortinet-unrevised-events --undo {','.join(map(str, ids))}")
    return 0 if left == 0 else 1


def undo(db: Session, ids: list[int], *, dry_run: bool) -> int:
    events = db.scalars(
        select(AdvisoryEvent)
        .join(Advisory, Advisory.id == AdvisoryEvent.advisory_id)
        .join(Vendor, Vendor.id == Advisory.vendor_id)
        .where(
            AdvisoryEvent.id.in_(ids),
            Vendor.name == VENDOR,
            AdvisoryEvent.event_type == "updated",
            AdvisoryEvent.visible_change.is_(False),
        )
        .with_for_update(of=AdvisoryEvent)
    ).all()
    print(f"Undo: {len(ids)} IDs given, {len(events)} invisible Fortinet 'updated' events found")
    if dry_run:
        db.rollback()
        print("Dry run: nothing changed.")
        return 0
    for event in events:
        event.visible_change = True
    db.commit()
    back = db.scalars(
        select(AdvisoryEvent.id).where(
            AdvisoryEvent.id.in_(ids), AdvisoryEvent.visible_change.is_(True)
        )
    ).all()
    print(f"Committed. Verified: {len(back)} of {len(ids)} visible again.")
    return 0 if len(back) == len(events) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print counts, change nothing")
    parser.add_argument("--undo", metavar="IDS", help="comma-separated event IDs to make visible again")
    args = parser.parse_args()
    with SessionLocal() as db:
        database = db.bind.url
        print(f"Database: {database.get_backend_name()} {database.database}"
              + (" (dry run)" if args.dry_run else ""))
        try:
            if args.undo:
                ids = [int(part) for part in args.undo.split(",") if part.strip()]
                return undo(db, ids, dry_run=args.dry_run)
            return hide(db, dry_run=args.dry_run)
        except Exception as exc:
            db.rollback()
            print(f"ERROR, nothing changed: {exc}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    sys.exit(main())
