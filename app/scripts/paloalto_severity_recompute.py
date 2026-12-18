"""One-off: store the score and severity Palo Alto's advisory page shows
(CVSS-BT: the v4.0 threat score, base + Exploit Maturity) instead of the
CVSS-B base score, for every Palo Alto advisory already collected; the
base score is kept in source_data (cvss_base / severity_base) and shown
beside it on the advisory page. Rule of the collector:
app.collectors.paloalto.score_from_metrics.

    sudo bash deploy/release/run_as_service.sh paloalto-severity --dry-run
    sudo bash deploy/release/run_as_service.sh paloalto-severity
    sudo bash deploy/release/run_as_service.sh paloalto-severity --undo [--dry-run]

No network: the page's score is already stored (source_data.cvss_bt /
severity_bt, the listing table's badge, the same CVSS-BT score); the
current cvss / severity become the base score. Advisories without a
badge keep their score (base = shown). Updates advisories.cvss / severity
/ source_data and advisory_cves.cvss / severity, in one transaction,
directly: no advisory events, so nothing shows up as "Updated" or in
Today's CVEs, and the dates stay. The values match what the next
collection run writes, so that run doesn't see a change either.
Analysts' overrides (advisory_tracking) aren't touched and keep winning.
--dry-run prints counts per old -> new severity and changes nothing.
--undo puts the base score back as the score and drops cvss_base /
severity_base (the rollback; deploy the old collector with it). Counts
only; one audit entry as "system".
"""

import argparse
import sys
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.collectors.paloalto import _severity_from_cvss
from app.db.models import Advisory, Vendor
from app.db.session import SessionLocal
from app.services.audit import add_audit_log

VENDOR = "Palo Alto Networks"
ACTION = "paloalto_severity_recomputed"
BASE_KEYS = ("cvss_base", "severity_base")


def new_values(advisory: Advisory) -> tuple[float | None, str | None, dict] | None:
    """(cvss, severity, source_data) after the change; None if already done."""
    data = dict(advisory.source_data or {})
    if "cvss_base" in data:
        return None
    shown, shown_severity = advisory.cvss, advisory.severity
    if data.get("cvss_bt") is not None:
        shown = float(data["cvss_bt"])
        shown_severity = data.get("severity_bt") or _severity_from_cvss(shown)
    data["cvss_base"], data["severity_base"] = advisory.cvss, advisory.severity
    return shown, shown_severity, data


def old_values(advisory: Advisory) -> tuple[float | None, str | None, dict] | None:
    """(cvss, severity, source_data) before the change; None if never done."""
    data = dict(advisory.source_data or {})
    if "cvss_base" not in data:
        return None
    cvss, severity = data.pop("cvss_base"), data.pop("severity_base", None)
    return cvss, severity, data


def recompute(db: Session, *, dry_run: bool, undo: bool) -> int:
    rule = old_values if undo else new_values
    database = db.bind.url
    print(f"Database: {database.get_backend_name()} {database.database}"
          + (" (dry run)" if dry_run else "") + (" (undo: base score)" if undo else ""))

    advisories = db.scalars(
        select(Advisory)
        .join(Advisory.vendor)
        .where(Vendor.name == VENDOR)
        .options(selectinload(Advisory.cve_links))
        .with_for_update(of=Advisory)
    ).all()

    changes: Counter[tuple[str, str]] = Counter()
    rewritten = score_changes = cve_changes = 0
    for advisory in advisories:
        result = rule(advisory)
        if result is None:
            continue
        cvss, severity, data = result
        rewritten += 1
        if (cvss, severity) != (advisory.cvss, advisory.severity):
            score_changes += 1
        changes[(advisory.severity or "-", severity or "-")] += 1
        advisory.cvss, advisory.severity, advisory.source_data = cvss, severity, data
        for link in advisory.cve_links:
            if (link.cvss, link.severity) != (cvss, severity):
                cve_changes += 1
                link.cvss, link.severity = cvss, severity

    print(f"Palo Alto advisories: {len(advisories)}; rewritten: {rewritten} "
          f"(score changed: {score_changes}); CVE-link changes: {cve_changes}")
    for (old, new), count in sorted(changes.items(), key=lambda item: (-item[1], item[0])):
        print(f"  {old:>8} -> {new:<8} {count}")

    if dry_run or rewritten == 0:
        db.rollback()
        print("Dry run: nothing changed." if dry_run else "Nothing to change.")
        return 0

    add_audit_log(
        db, user=None, action=ACTION, entity_type="vendor", entity_id=VENDOR,
        changes={"undo": undo, "advisories": rewritten, "score_changed": score_changes, "cve_links": cve_changes},
    )
    db.commit()

    # Verify: nothing left to do in this direction.
    left = sum(
        1
        for advisory in db.scalars(select(Advisory).join(Advisory.vendor).where(Vendor.name == VENDOR))
        if rule(advisory) is not None
    )
    print(f"Committed. Verified: {left} Palo Alto advisories left to change.")
    return 0 if left == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print counts, change nothing")
    parser.add_argument("--undo", action="store_true", help="put the base score back as the score")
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
