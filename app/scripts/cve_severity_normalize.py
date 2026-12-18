"""One-off: per-CVE severities already stored as the five words, the same
rule the collectors now follow (app/collectors/cvss.py normalize_severity,
docs/collectors.md problem 5), for advisories not collected again since.

    sudo bash deploy/release/run_as_service.sh cve-severity [--dry-run]
    sudo bash deploy/release/run_as_service.sh cve-severity
    sudo bash deploy/release/run_as_service.sh cve-severity --undo [--dry-run]

- every vendor: a stored word that isn't Critical / High / Medium / Low /
  None is mapped ("Important" -> High, "Moderate" -> Medium, "HIGH" ->
  High, "Informational" -> None); an unknown word -> the CVE's score band,
  else empty
- Citrix: an empty per-CVE severity with a score -> its band (the Citrix
  collector now sets it); other vendors' empty ones stay empty (their
  collectors leave them empty, so filling them would flip back)

Only advisory_cves.severity changes, in one transaction, directly: no
advisory events (nothing "Updated", dates kept). The old values are kept
in the advisory's source_data (cve_severity_before: {CVE: old}) for
--undo, which puts them back (until the advisory is collected again,
which rewrites source_data). --dry-run prints counts per vendor and
old -> new, changes nothing. One audit entry as "system", counts only.
Advisories' own severity is not touched.
"""

import argparse
import sys
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.collectors.cvss import SEVERITIES, normalize_severity
from app.db.models import Advisory, AdvisoryCVE
from app.db.session import SessionLocal
from app.services.audit import add_audit_log

ACTION = "cve_severity_normalized"
BEFORE_KEY = "cve_severity_before"
FILL_EMPTY_VENDORS = {"CITRIX"}


def new_severity(link: AdvisoryCVE, vendor: str) -> str | None:
    """The normalised value (the current one when nothing changes)."""
    if link.severity is None:
        return normalize_severity(None, link.cvss) if vendor in FILL_EMPTY_VENDORS else None
    if link.severity in SEVERITIES:
        return link.severity
    return normalize_severity(link.severity, link.cvss)


def recompute(db: Session, *, dry_run: bool, undo: bool) -> int:
    database = db.bind.url
    print(f"Database: {database.get_backend_name()} {database.database}"
          + (" (dry run)" if dry_run else "") + (" (undo)" if undo else ""))

    advisories = db.scalars(
        select(Advisory)
        .options(selectinload(Advisory.vendor), selectinload(Advisory.cve_links).selectinload(AdvisoryCVE.cve))
        .with_for_update(of=Advisory)
    ).all()

    changes: Counter[tuple[str, str, str]] = Counter()
    links = advisories_changed = 0
    for advisory in advisories:
        vendor = advisory.vendor.name
        data = dict(advisory.source_data or {})
        if undo:
            before = data.pop(BEFORE_KEY, None)
            if not isinstance(before, dict):
                continue
            plan = {link: before[link.cve.cve_id] for link in advisory.cve_links if link.cve.cve_id in before}
        else:
            plan = {
                link: value
                for link in advisory.cve_links
                if (value := new_severity(link, vendor)) != link.severity
            }
            if not plan:
                continue
            before = dict(data.get(BEFORE_KEY) or {})
            for link in plan:
                before.setdefault(link.cve.cve_id, link.severity)
            data[BEFORE_KEY] = before
        advisories_changed += 1
        for link, value in plan.items():
            if value != link.severity:
                links += 1
                changes[(vendor, link.severity or "-", value or "-")] += 1
                link.severity = value
        advisory.source_data = data

    print(f"Advisories: {len(advisories)}; changed: {advisories_changed}; CVE links changed: {links}")
    for (vendor, old, new), count in sorted(changes.items(), key=lambda item: (item[0][0], -item[1])):
        print(f"  {vendor:<20} {old:>12} -> {new:<8} {count}")

    if dry_run or advisories_changed == 0:
        db.rollback()
        print("Dry run: nothing changed." if dry_run else "Nothing to change.")
        return 0

    add_audit_log(
        db, user=None, action=ACTION, entity_type="advisory_cves", entity_id="per-CVE severity",
        changes={"undo": undo, "advisories": advisories_changed, "cve_links": links},
    )
    db.commit()

    # Verify: nothing left to do in this direction.
    left = 0
    for advisory in db.scalars(select(Advisory).options(selectinload(Advisory.vendor))):
        if undo:
            left += isinstance((advisory.source_data or {}).get(BEFORE_KEY), dict)
        else:
            left += any(new_severity(link, advisory.vendor.name) != link.severity for link in advisory.cve_links)
    print(f"Committed. Verified: {left} advisories left to change.")
    return 0 if left == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print counts, change nothing")
    parser.add_argument("--undo", action="store_true", help="put the old per-CVE severities back")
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
