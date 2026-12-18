"""One-off: save the Fortinet advisories of the last 365 days that we never
collected (docs/collectors.md, Fortinet). The RSS feed leaves some
advisories out (2026-11-10: FG-IR-26-270, -272, -273, -274 ...), and the
ID scan only looks above the highest known ID, so they were missed
(CVE-2026-126258, FG-IR-26-272). The collector now reads the PSIRT
listing every run; this reads it back 365 days once.

    sudo bash deploy/release/run_as_service.sh fortinet-catch-up --dry-run
    sudo bash deploy/release/run_as_service.sh fortinet-catch-up

Reads the feed, up to LISTING_PAGES listing pages (until past the
window) and the CVRF document of every listed advisory that is neither
saved nor in the feed (paced 1-2 s like the collector; a slow or failed
fortiguard answer stops it -- run it again later for the rest). Saves
only those missing advisories, in one transaction, the same way a
collection run does: each one is a new advisory ("created", in Today's
CVEs). Saved advisories aren't touched (the scheduled runs keep them up
to date). --dry-run fetches the same but saves nothing: it lists the
missing IDs with their CVEs and dates. Nothing to undo but the new
advisories themselves (their IDs are printed). One audit entry as
"system", counts only.
"""

import argparse
import sys

from sqlalchemy import select

from app.collectors.fortinet import FortinetCollector
from app.db.models import Advisory, Vendor
from app.db.session import SessionLocal
from app.services.advisory_persistence import save_advisory_records
from app.services.audit import add_audit_log

ACTION = "fortinet_catch_up"
LISTING_PAGES = 30  # 15 per page; stops earlier once past the 365-day window
MAX_CVRF = 200


def saved_ids(db) -> set[str]:
    return set(db.scalars(
        select(Advisory.advisory_id).join(Advisory.vendor).where(Vendor.name == "Fortinet")
    ))


def catch_up(*, dry_run: bool, collector: FortinetCollector | None = None) -> int:
    collector = collector or FortinetCollector(listing_pages=LISTING_PAGES, max_cvrf=MAX_CVRF)
    with SessionLocal() as db:
        database = db.bind.url
        print(f"Database: {database.get_backend_name()} {database.database}"
              + (" (dry run)" if dry_run else ""))
        before = saved_ids(db)

    records = collector.fetch()
    missing = [r for r in records if r.advisory_id not in before]
    found = {r.advisory_id for r in missing}
    not_fetched = [i for i in collector.listing_missing if i not in found]

    print(f"Listed, in the window, neither saved nor in the feed: {len(collector.listing_missing)}")
    print(f"To save (CVRF fetched): {len(missing)}")
    for record in sorted(missing, key=lambda r: r.advisory_id):
        print(f"  {record.advisory_id}  published {record.published_at:%Y-%m-%d}  "
              f"{record.severity or '-'} {record.cvss if record.cvss is not None else '-'}  "
              + " ".join(record.cves))
    if not_fetched:
        print(f"Not fetched this time (run again later): {', '.join(not_fetched)}")
    for issue in collector.issues:
        print(f"  issue: {issue.item_id or '-'}: {issue.message}")

    if dry_run or not missing:
        print("Dry run: nothing saved." if dry_run else "Nothing to save.")
        return 0

    with SessionLocal() as db:
        save_advisory_records(db, missing)
        add_audit_log(db, user=None, action=ACTION, entity_type="vendor", entity_id="Fortinet",
                      changes={"saved": len(missing), "not_fetched": len(not_fetched)})
        db.commit()
        now_saved = saved_ids(db)
    left = sorted(found - now_saved)
    print(f"Committed. Verified: {len(found) - len(left)} of {len(found)} now saved"
          + (f"; NOT saved: {', '.join(left)}" if left else "."))
    return 1 if left else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="fetch and list, save nothing")
    args = parser.parse_args()
    try:
        return catch_up(dry_run=args.dry_run)
    except Exception as exc:
        print(f"ERROR, nothing saved: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
