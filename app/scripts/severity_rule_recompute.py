"""One-off: advisories already stored get the one severity rule the
collectors now follow (app/collectors/cvss.py apply_severity_rule,
docs/collectors.md problem 6), every vendor:

- advisory severity = the CVSS band of its stored score (0.1-3.9 Low,
  4.0-6.9 Medium, 7.0-8.9 High, 9.0-10 Critical); no score or 0.0 -> the
  vendor's word, else empty
- per-CVE severity = the band of the CVE's score; no score -> its current
  word
- the vendor's word is kept in source_data (vendor_severity) and shown
  next to ours ("Cisco: High"), for the vendors that give one

    sudo bash deploy/release/run_as_service.sh severity-rule --dry-run
    sudo bash deploy/release/run_as_service.sh severity-rule
    sudo bash deploy/release/run_as_service.sh severity-rule --undo [--dry-run]

The vendor's word of an advisory collected before: from the raw value the
collector kept (Citrix vendor_bulletin_severity, ManageEngine
manageengine_severity, VMware's "Advisory Severity", HPE page_risk /
index_severity), else the stored severity (Cisco, Commvault, Nutanix,
QNAP, Veeam: their word, or the band where they had none).

Only advisories not already under the new rules (source_data
collector_rules != RULES_VERSION). In one transaction, directly:
advisories.severity, advisory_cves.severity, source_data (vendor_severity,
the rules stamp) -- no advisory events (nothing "Updated", dates kept), so
the next collection run doesn't see a change either. The old values are
kept in source_data (severity_rule_before) for --undo, which puts them
back; an advisory collected again since has new source_data and is only
counted (the old release puts its values back when it collects it).
Analysts' overrides (advisory_tracking) aren't touched and keep winning.
--dry-run prints counts per vendor old -> new, changes nothing. One audit
entry as "system", counts only.
"""

import argparse
import sys
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.collectors.cvss import VENDOR_SEVERITY_KEY, severity_rule, stored_word, vendor_word
from app.db.models import Advisory, AdvisoryCVE
from app.db.session import SessionLocal
from app.services.advisory_persistence import RULES_KEY, RULES_VERSION
from app.services.audit import add_audit_log

ACTION = "severity_rule_recomputed"
BEFORE_KEY = "severity_rule_before"

# Vendors whose collector now stores their own word (vendor_severity).
WORD_VENDORS = {"Cisco", "CITRIX", "Commvault", "HPE", "ManageEngine", "Nutanix", "QNAP", "Veeam", "VMware"}


def stored_vendor_word(vendor: str, data: dict, severity: str | None) -> str | None:
    """The vendor's word of an advisory collected under the old rules."""
    if VENDOR_SEVERITY_KEY in data:
        # stored_word: QNAP's "Not affected" is kept (never a severity).
        return stored_word(data[VENDOR_SEVERITY_KEY])
    if vendor == "CITRIX" and "vendor_bulletin_severity" in data:
        return vendor_word(data.get("vendor_bulletin_severity"))
    if vendor == "ManageEngine" and "manageengine_severity" in data:
        return vendor_word(data.get("manageengine_severity"))
    if vendor == "VMware" and isinstance(data.get("metadata"), dict):
        return vendor_word(data["metadata"].get("Advisory Severity"))
    if vendor == "HPE" and ("page_risk" in data or "index_severity" in data):
        return vendor_word(data.get("page_risk") or data.get("index_severity"))
    return vendor_word(severity)


def recompute(db: Session, *, dry_run: bool, undo: bool) -> int:
    database = db.bind.url
    print(f"Database: {database.get_backend_name()} {database.database}"
          + (" (dry run)" if dry_run else "") + (" (undo)" if undo else ""))

    advisories = db.scalars(
        select(Advisory)
        .options(selectinload(Advisory.vendor), selectinload(Advisory.cve_links).selectinload(AdvisoryCVE.cve))
        .order_by(Advisory.id)
        .with_for_update(of=Advisory)
    ).all()

    changes: Counter[tuple[str, str, str]] = Counter()
    cve_changes: Counter[str] = Counter()
    rewritten = changed = not_undone = 0
    for advisory in advisories:
        vendor = advisory.vendor.name
        data = dict(advisory.source_data or {})
        links = {link.cve.cve_id: link for link in advisory.cve_links}

        if undo:
            before = data.pop(BEFORE_KEY, None)
            if not isinstance(before, dict):
                if data.get(RULES_KEY) == RULES_VERSION:
                    not_undone += 1
                continue
            new_severity = before.get("severity")
            new_links = before.get("cves") or {}
            if before.get("had_word"):
                data[VENDOR_SEVERITY_KEY] = before.get("word")
            else:
                data.pop(VENDOR_SEVERITY_KEY, None)
            if before.get("rules") is None:
                data.pop(RULES_KEY, None)
            else:
                data[RULES_KEY] = before["rules"]
        else:
            if data.get(RULES_KEY) == RULES_VERSION:
                continue
            word = stored_vendor_word(vendor, data, advisory.severity)
            new_severity = severity_rule(advisory.cvss, word)
            new_links = {cve: severity_rule(link.cvss, link.severity) for cve, link in links.items()}
            data[BEFORE_KEY] = {
                "severity": advisory.severity,
                "cves": {cve: link.severity for cve, link in links.items()},
                "had_word": VENDOR_SEVERITY_KEY in data,
                "word": data.get(VENDOR_SEVERITY_KEY),
                "rules": data.get(RULES_KEY),
            }
            if vendor in WORD_VENDORS:
                data[VENDOR_SEVERITY_KEY] = word
            data[RULES_KEY] = RULES_VERSION

        rewritten += 1
        if new_severity != advisory.severity:
            changed += 1
            changes[(vendor, advisory.severity or "-", new_severity or "-")] += 1
        for cve, severity in new_links.items():
            link = links.get(cve)
            if link is not None and link.severity != severity:
                cve_changes[vendor] += 1
                link.severity = severity
        advisory.severity, advisory.source_data = new_severity, data

    print(f"Advisories rewritten: {rewritten}; severity changed: {changed}; "
          f"CVE-link severities changed: {sum(cve_changes.values())}")
    if undo and not_undone:
        print(f"  not undone (collected again since): {not_undone}")
    print("Per vendor, old -> new (advisories):")
    for (vendor, old, new), count in sorted(changes.items()):
        print(f"  {vendor:<20} {old:>8} -> {new:<8} {count}")
    if cve_changes:
        print("CVE links changed per vendor: "
              + ", ".join(f"{vendor} {count}" for vendor, count in sorted(cve_changes.items())))

    if dry_run or rewritten == 0:
        db.rollback()
        print("Dry run: nothing changed." if dry_run else "Nothing to change.")
        return 0

    add_audit_log(
        db, user=None, action=ACTION, entity_type="advisory", entity_id=None,
        changes={"undo": undo, "advisories": rewritten, "severity_changed": changed,
                 "cve_links": sum(cve_changes.values())},
    )
    db.commit()

    left = sum(
        1 for advisory in db.scalars(select(Advisory)).all()
        if (BEFORE_KEY in (advisory.source_data or {})) == undo
        and (undo or (advisory.source_data or {}).get(RULES_KEY) != RULES_VERSION)
    )
    db.rollback()
    print(f"Committed. Verified: {left} advisories left to change.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print counts, change nothing")
    parser.add_argument("--undo", action="store_true", help="put the old severities back")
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
