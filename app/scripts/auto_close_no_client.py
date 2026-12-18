"""The switch for "Not applicable when no client has the vendor", and a one-off apply.

    sudo bash deploy/release/run_as_service.sh auto-close-no-client status
    sudo bash deploy/release/run_as_service.sh auto-close-no-client on
    sudo bash deploy/release/run_as_service.sh auto-close-no-client off
    sudo bash deploy/release/run_as_service.sh auto-close-no-client reopen-days 90
    sudo bash deploy/release/run_as_service.sh auto-close-no-client apply-existing --dry-run
    sudo bash deploy/release/run_as_service.sh auto-close-no-client apply-existing

While on, the database triggers of migration d9e4b2c7a1f3 close a newly
collected advisory whose vendor no client has, and reopen it when a
client gets the vendor (within reopen-days) or a vendor update comes
while a client has it. Off: they do nothing. Each change of the setting
is in the audit log as "system".

apply-existing (switch on only): the same for advisories already there.
Closes those still New that nobody touched -- no tracking row, no note,
assignment, product override or patch schedule -- whose vendor no client
has. Same mark as the trigger; like the trigger, no audit entry per
advisory (migration c4e8a1f6d3b9): each one is in workflow_history as
"system". Collection and client
vendor changes are held off while it saves (locks), never while waiting
for "yes". Prints counts only (per vendor); never reads client values,
only whether a client has a vendor.
"""

import argparse
import sys
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.models import AdvisoryTracking, AutoCloseSettings
from app.db.session import SessionLocal
from app.services.workflow_history import set_system_actor
from app.scripts.bulk_close_new import WORK, confirm, per_vendor
from app.services.audit import add_audit_log


# Never touched by a person: no tracking row (status, CVSS override or
# anything else) and none of the bulk cleanup's kinds of work. The
# client-status check isn't needed: it implies a client with the vendor.
UNTOUCHED = " AND ".join(
    f"NOT {condition}" for key, _, condition in WORK
    if key not in ("client_status", "cvss_override")
)
CANDIDATES = f"""
SELECT a.id, v.name AS vendor
  FROM advisories a
  JOIN vendors v ON v.id = a.vendor_id
  LEFT JOIN advisory_tracking t ON t.advisory_id = a.id
 WHERE t.id IS NULL
   AND NOT EXISTS (SELECT 1 FROM client_vendors cv WHERE cv.vendor_id = a.vendor_id)
   AND {UNTOUCHED}
 ORDER BY a.id
"""


def settings(db: Session) -> AutoCloseSettings:
    row = db.get(AutoCloseSettings, 1)
    if row is None:
        raise RuntimeError("auto_close_settings has no row: run the migrations (d9e4b2c7a1f3)")
    return row


def show(row: AutoCloseSettings) -> None:
    print(f"Auto-close (no client has the vendor): {'ON' if row.enabled else 'OFF'}")
    print(f"Reopen when a client gets the vendor: advisories detected in the last {row.reopen_days} days")


def change(db: Session, *, enabled: bool | None = None, reopen_days: int | None = None) -> int:
    row = settings(db)
    old = {"enabled": row.enabled, "reopen_days": row.reopen_days}
    if enabled is not None:
        row.enabled = enabled
    if reopen_days is not None:
        row.reopen_days = reopen_days
    new = {"enabled": row.enabled, "reopen_days": row.reopen_days}
    if new == old:
        show(row)
        print("No change.")
        return 0
    add_audit_log(
        db, user=None, action="UPDATE", entity_type="SETTING", entity_id="auto_close_no_client",
        changes={
            **{key: {"old": old[key], "new": new[key]} for key in new if new[key] != old[key]},
            "message": (
                f"Auto-close (no client has the vendor): {'on' if row.enabled else 'off'}, "
                f"reopen window {row.reopen_days} days"
            ),
        },
    )
    db.commit()
    db.refresh(row)
    show(row)
    print("Saved.")
    return 0


def hold_off(db: Session) -> None:
    """No new advisory events and no client vendor changes until commit."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SET LOCAL lock_timeout = '30s'"))
        db.execute(text("LOCK TABLE advisory_events IN SHARE MODE"))
        db.execute(text("LOCK TABLE client_vendors IN SHARE MODE"))


def apply_existing(db: Session, *, dry_run: bool, assume_yes: bool) -> int:
    row = settings(db)
    show(row)
    if not row.enabled:
        print("The switch is off: turn it on first (auto-close-no-client on). Nothing saved.")
        return 1

    rows = db.execute(text(CANDIDATES)).all()
    print(f"New, untouched, and no client has the vendor: {len(rows)} advisories "
          f"({'would be' if dry_run else 'to be'} set to Not applicable)")
    per_vendor("Per vendor", Counter(r.vendor for r in rows))
    if dry_run:
        print("Dry run: nothing saved.")
        return 0
    if not rows:
        print("Nothing to do.")
        return 0
    db.rollback()
    if not assume_yes and not confirm(f"Set {len(rows)} advisories to Not applicable?"):
        print("Cancelled; nothing saved.")
        return 1

    # Again under the locks: a client may have got a vendor meanwhile.
    hold_off(db)
    rows = db.execute(text(CANDIDATES)).all()
    now = datetime.now(timezone.utc)
    for item in rows:
        db.add(AdvisoryTracking(
            advisory_id=item.id, status="NOT_APPLICABLE", reviewed_at=now, auto_closed_at=now,
        ))
    db.commit()

    marked = db.scalar(text(
        "SELECT count(*) FROM advisory_tracking WHERE auto_closed_at = :now"
    ), {"now": now})
    print(f"Saved: {len(rows)} advisories set to Not applicable; verified {marked} marked.")
    return 0 if marked == len(rows) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="show the setting")
    commands.add_parser("on", help="turn auto-close on")
    commands.add_parser("off", help="turn auto-close off")
    days = commands.add_parser("reopen-days", help="the reopen window, in days (at least 1)")
    days.add_argument("days", type=int)
    apply = commands.add_parser("apply-existing", help="close existing untouched New advisories too")
    apply.add_argument("--dry-run", action="store_true", help="counts only, nothing saved")
    apply.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    args = parser.parse_args(argv)

    if args.command == "reopen-days" and args.days < 1:
        parser.error("reopen-days: at least 1")

    db = SessionLocal()
    # Its status changes are in the workflow history as "system".
    set_system_actor(db)
    try:
        print(f"Database: {db.bind.url.database}")
        if args.command == "status":
            show(settings(db))
            return 0
        if args.command in ("on", "off"):
            return change(db, enabled=args.command == "on")
        if args.command == "reopen-days":
            return change(db, reopen_days=args.days)
        return apply_existing(db, dry_run=args.dry_run, assume_yes=args.yes)
    except Exception as exc:
        db.rollback()
        print(f"Error, nothing saved: {exc}")
        return 1
    finally:
        db.rollback()
        db.close()


if __name__ == "__main__":
    sys.exit(main())
