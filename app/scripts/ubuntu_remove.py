"""One-off removal of the Ubuntu vendor and all its data.

    sudo bash deploy/release/run_as_service.sh ubuntu-remove --dry-run
    sudo bash deploy/release/run_as_service.sh ubuntu-remove

Take a backup first: this can't be undone except by restoring one. Run it
only after the release that stops collecting Ubuntu is installed (it
refuses while Ubuntu is still in app/services/scheduled_collection.JOBS).

Deletes Ubuntu's advisories with everything attached to them (product
links, product overrides, CVE links, events, tracking, notes,
assignments, patch schedules and their notes, recorded times), its
products (and their monitoring), the clients' links to the vendor, and
the vendor itself. A CVE goes only if no other vendor's advisory links
it. Client statuses and recorded times (per client + advisory + CVE) of
Ubuntu's advisories go with them; shared CVEs and the other advisories'
client statuses stay.

workflow_history is never touched by this script: its rows stay
(permanent, ids only), and its triggers add a "deleted" row as "system"
for each tracking row, client status, assignment, recorded time and
patch schedule deleted here.

--dry-run prints the counts per table and deletes nothing. The real run
asks you to type yes, then in one transaction (collection held off)
deletes, writes one audit entry as "system": "Ubuntu removed: N
advisories deleted", commits and checks that nothing of Ubuntu is left.
Counts only: no row's contents are read or printed.
"""

import argparse
import sys

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.services.audit import add_audit_log
from app.services.workflow_history import set_system_actor

VENDOR = "Ubuntu"
SLUG = "ubuntu"
ACTION = "VENDOR_REMOVED"
ENTITY_TYPE = "VENDOR"

# Built at the start of each transaction (dropped at its end): the
# vendor's advisories and products, and the CVEs only its advisories link.
SETS = (
    "CREATE TEMP TABLE rm_advisories ON COMMIT DROP AS"
    " SELECT id FROM advisories WHERE vendor_id = :vendor_id",
    "CREATE TEMP TABLE rm_products ON COMMIT DROP AS"
    " SELECT id FROM products WHERE vendor_id = :vendor_id",
    "CREATE TEMP TABLE rm_cves ON COMMIT DROP AS"
    " SELECT DISTINCT ac.cve_id AS id FROM advisory_cves ac"
    " WHERE ac.advisory_id IN (SELECT id FROM rm_advisories)"
    " AND NOT EXISTS (SELECT 1 FROM advisory_cves o JOIN advisories oa ON oa.id = o.advisory_id"
    " WHERE o.cve_id = ac.cve_id AND oa.vendor_id <> :vendor_id)",
)

A = "advisory_id IN (SELECT id FROM rm_advisories)"
P = "product_id IN (SELECT id FROM rm_products)"
C = "cve_id IN (SELECT id FROM rm_cves)"

# (table, label, rows deleted), children first, so each count is the
# table's own (nothing is left for ON DELETE CASCADE).
STEPS = (
    ("client_vendors", "clients' links to Ubuntu", "vendor_id = :vendor_id"),
    ("patch_schedule_notes", "patch schedule notes", A),
    ("patch_schedules", "patch schedules", A),
    ("client_item_times", "recorded times", f"{A} OR {C}"),
    ("client_assignments", "assignments", A),
    ("client_cve_tracking", "client statuses in Ubuntu advisories", f"{A} OR {C}"),
    ("advisory_notes", "advisory notes", A),
    ("advisory_tracking", "advisory tracking", A),
    ("advisory_events", "advisory events", A),
    ("advisory_product_overrides", "product overrides", f"{A} OR {P}"),
    ("advisory_products", "advisory-product links", f"{A} OR {P}"),
    ("advisory_cves", "advisory-CVE links", A),
    ("cves", "CVEs linked to no other vendor", "id IN (SELECT id FROM rm_cves)"),
    ("monitored_products", "monitored products", P),
    ("advisories", "advisories", "id IN (SELECT id FROM rm_advisories)"),
    ("products", "products", "id IN (SELECT id FROM rm_products)"),
    ("vendors", "the Ubuntu vendor", "id = :vendor_id"),
)

SHARED_CVES = (
    "SELECT count(DISTINCT cve_id) FROM advisory_cves"
    f" WHERE {A} AND cve_id NOT IN (SELECT id FROM rm_cves)"
)
SHARED_STATUSES = (
    "SELECT count(*) FROM client_cve_tracking WHERE cve_id IN"
    f" (SELECT cve_id FROM advisory_cves WHERE {A}) AND NOT ({C}) AND NOT ({A})"
)
# Other vendors' products first found in an Ubuntu advisory: they stay,
# their "added from" link is cleared (ON DELETE SET NULL).
FOUND_IN_UBUNTU = (
    "SELECT count(*) FROM products"
    " WHERE added_from_advisory_id IN (SELECT id FROM rm_advisories) AND vendor_id <> :vendor_id"
)


def message_of(advisories: int) -> str:
    return f"Ubuntu removed: {advisories} advisories deleted"


def vendor_id_of(db: Session, *, lock: bool) -> int | None:
    sql = "SELECT id FROM vendors WHERE name = :name" + (" FOR UPDATE" if lock else "")
    return db.scalar(text(sql), {"name": VENDOR})


def build_sets(db: Session, vendor_id: int) -> None:
    for sql in SETS:
        db.execute(text(sql), {"vendor_id": vendor_id})


def counts(db: Session, vendor_id: int) -> dict[str, int]:
    return {
        table: db.scalar(text(f"SELECT count(*) FROM {table} WHERE {where}"), {"vendor_id": vendor_id})
        for table, _, where in STEPS
    }


def print_counts(title: str, numbers: dict[str, int]) -> None:
    print(f"{title}:")
    for table, label, _ in STEPS:
        print(f"  {table} ({label}): {numbers[table]}")


def print_kept(db: Session, vendor_id: int) -> None:
    params = {"vendor_id": vendor_id}
    print("Kept:")
    print(f"  shared CVEs (also another vendor's): {db.scalar(text(SHARED_CVES))}")
    print(f"  client statuses on shared CVEs, in other advisories (kept): {db.scalar(text(SHARED_STATUSES))}")
    print(f"  other vendors' products found in an Ubuntu advisory (link cleared): "
          f"{db.scalar(text(FOUND_IN_UBUNTU), params)}")
    print("  workflow_history: unchanged (deleted work is added to it as \"system\")")


def hold_off_collection(db: Session) -> None:
    """No new advisory events, and no new client-vendor links, until
    commit."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SET LOCAL lock_timeout = '30s'"))
        db.execute(text("LOCK TABLE advisory_events IN SHARE MODE"))
        db.execute(text("LOCK TABLE client_vendors IN SHARE ROW EXCLUSIVE MODE"))


def confirm(question: str) -> bool:
    return input(f"{question} Type yes to continue: ").strip().lower() == "yes"


def remove(db: Session, *, dry_run: bool, assume_yes: bool) -> int:
    vendor_id = vendor_id_of(db, lock=False)
    if vendor_id is None:
        print("No Ubuntu vendor: nothing to do.")
        return 0
    build_sets(db, vendor_id)
    shown = counts(db, vendor_id)
    print_counts("To delete" if not dry_run else "Would delete", shown)
    print_kept(db, vendor_id)
    if dry_run:
        print("Dry run: nothing deleted.")
        return 0
    # Ends the read transaction: nothing is locked while waiting.
    db.rollback()
    if not assume_yes and not confirm(
        f"Delete Ubuntu and its {shown['advisories']} advisories? Have you taken a backup?"
    ):
        print("Cancelled; nothing deleted.")
        return 1

    hold_off_collection(db)
    vendor_id = vendor_id_of(db, lock=True)
    if vendor_id is None:
        print("No Ubuntu vendor any more: nothing to do.")
        return 0
    build_sets(db, vendor_id)
    deleted = {
        table: db.execute(text(f"DELETE FROM {table} WHERE {where}"), {"vendor_id": vendor_id}).rowcount
        for table, _, where in STEPS
    }
    add_audit_log(
        db, user=None, action=ACTION, entity_type=ENTITY_TYPE, entity_id=vendor_id,
        changes={"message": message_of(deleted["advisories"]), "deleted": deleted},
    )
    db.commit()

    print_counts("Deleted", deleted)
    left = {
        "vendor": db.scalar(text("SELECT count(*) FROM vendors WHERE name = :name"), {"name": VENDOR}),
        "advisories": db.scalar(text("SELECT count(*) FROM advisories WHERE vendor_id = :id"),
                                {"id": vendor_id}),
        "products": db.scalar(text("SELECT count(*) FROM products WHERE vendor_id = :id"), {"id": vendor_id}),
        "client links": db.scalar(text("SELECT count(*) FROM client_vendors WHERE vendor_id = :id"),
                                  {"id": vendor_id}),
    }
    entry = db.scalar(text(
        "SELECT count(*) FROM audit_logs WHERE action = :action AND entity_id = :id"
    ), {"action": ACTION, "id": str(vendor_id)})
    print("Verified left: " + ", ".join(f"{name} {n}" for name, n in left.items())
          + f"; audit entry written: {entry}")
    return 0 if not any(left.values()) and entry == 1 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dry-run", action="store_true", help="counts only, nothing deleted")
    parser.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    args = parser.parse_args(argv)

    from app.services.scheduled_collection import JOBS
    if SLUG in JOBS:
        print("Ubuntu is still collected (scheduled_collection.JOBS): install the release that "
              "stops it first. Nothing deleted.")
        return 1

    db = SessionLocal()
    if db.bind.dialect.name != "postgresql":
        print(f"Refusing: {db.bind.dialect.name} database, not PostgreSQL. Nothing deleted.")
        db.close()
        return 1
    # Deleted work is in the workflow history as "system".
    set_system_actor(db)
    try:
        print(f"Database: {db.bind.url.database}")
        return remove(db, dry_run=args.dry_run, assume_yes=args.yes)
    except Exception as exc:
        db.rollback()
        print(f"Error, nothing deleted: {exc}")
        return 1
    finally:
        # A dry run (or a cancelled run) leaves nothing behind.
        db.rollback()
        db.close()


if __name__ == "__main__":
    sys.exit(main())
