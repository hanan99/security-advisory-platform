"""One-off: recompute the severity of every Microsoft advisory from its
CVSS base score (collector rule app.collectors.microsoft.microsoft_severity:
CVSS band; MSRC's own rating only without a score).

    sudo bash deploy/release/run_as_service.sh microsoft-severity --dry-run
    sudo bash deploy/release/run_as_service.sh microsoft-severity
    sudo bash deploy/release/run_as_service.sh microsoft-severity --undo [--dry-run]

Updates advisories.severity and advisory_cves.severity only, in one
transaction, directly: no advisory events are written, so nothing shows
up as "Updated" or in Today's CVEs / Last 7 days, and the advisories'
dates stay. Analysts' CVSS overrides (advisory_tracking) aren't touched
and keep winning. --dry-run prints the counts per old -> new severity and
changes nothing. --undo puts back the old rule (MSRC's rating first, CVSS
only without one): the rollback. Counts only; one audit entry as "system".
"""

import argparse
import sys
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.collectors.microsoft import SEVERITY_MAP, _severity_from_cvss, microsoft_severity
from app.db.models import Advisory, Vendor
from app.db.session import SessionLocal
from app.services.audit import add_audit_log

VENDOR = "Microsoft"
ACTION = "microsoft_severity_recomputed"


def old_rule(cvss: float | None, msrc: str | None) -> str | None:
    """The collector's rule before this change."""
    return SEVERITY_MAP.get((msrc or "").strip().lower()) or _severity_from_cvss(cvss)


def recompute(db: Session, *, dry_run: bool, undo: bool) -> int:
    rule = old_rule if undo else microsoft_severity
    database = db.bind.url
    print(f"Database: {database.get_backend_name()} {database.database}"
          + (" (dry run)" if dry_run else "") + (" (undo: old rule)" if undo else ""))

    advisories = db.scalars(
        select(Advisory)
        .join(Advisory.vendor)
        .where(Vendor.name == VENDOR)
        .options(selectinload(Advisory.cve_links))
        .with_for_update(of=Advisory)
    ).all()

    changes: Counter[tuple[str, str]] = Counter()
    cve_changes = 0
    for advisory in advisories:
        msrc = (advisory.source_data or {}).get("msrc_severity")
        new = rule(advisory.cvss, msrc)
        if new is not None and new != advisory.severity:
            changes[(advisory.severity or "-", new)] += 1
            advisory.severity = new
        for link in advisory.cve_links:
            new_cve = rule(link.cvss, msrc)
            if new_cve is not None and new_cve != link.severity:
                cve_changes += 1
                link.severity = new_cve

    print(f"Microsoft advisories: {len(advisories)}; severity changes: {sum(changes.values())}; "
          f"CVE-link severity changes: {cve_changes}")
    for (old, new), count in sorted(changes.items(), key=lambda item: -item[1]):
        print(f"  {old:>8} -> {new:<8} {count}")

    if dry_run:
        db.rollback()
        print("Dry run: nothing changed.")
        return 0

    add_audit_log(
        db, user=None, action=ACTION, entity_type="vendor", entity_id=VENDOR,
        changes={"undo": undo, "advisories": sum(changes.values()), "cve_links": cve_changes},
    )
    db.commit()

    # Verify: every Microsoft advisory now follows the rule.
    left = sum(
        1
        for advisory in db.scalars(select(Advisory).join(Advisory.vendor).where(Vendor.name == VENDOR))
        if (expected := rule(advisory.cvss, (advisory.source_data or {}).get("msrc_severity"))) is not None
        and advisory.severity != expected
    )
    print(f"Committed. Verified: {left} Microsoft advisories differ from the rule.")
    return 0 if left == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print counts, change nothing")
    parser.add_argument("--undo", action="store_true", help="put back the old rule (MSRC rating first)")
    args = parser.parse_args()
    with SessionLocal() as db:
        try:
            return recompute(db, dry_run=args.dry_run, undo=args.undo)
        except Exception as exc:
            db.rollback()
            print(f"ERROR, nothing changed: {exc}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    sys.exit(main())
