"""One-off: HPE advisories already collected get the score and severity
the fixed collector gives (app/collectors/hpe.py normalize_hpe_bulletin):

- each CVE's score: the newest CVSS version HPE lists for it (v4.0 in the
  References list over the v3.1 table); per-CVE severity: its band
- advisory CVSS: the highest; severity: the page's overall risk (its "CVSS
  Severity from NVD" panel, the highest severity in it), else the band of
  the highest score

    sudo bash deploy/release/run_as_service.sh hpe-severity --dry-run
    sudo bash deploy/release/run_as_service.sh hpe-severity
    sudo bash deploy/release/run_as_service.sh hpe-severity --undo [--dry-run]

Needs the network: reads each bulletin's document and risk panel from
support.hpe.com (two requests per advisory, 1 s apart; ~5 minutes for 150).
Every page is read before anything changes; one that can't be read stops
the run with nothing changed (run it again later). Then, in one
transaction, directly: advisories.cvss / severity and advisory_cves.cvss /
severity -- no advisory events (nothing "Updated"), dates and CVE lists
kept. The old values are kept in source_data (hpe_before) for --undo,
which puts them back; once a collection run has replaced source_data,
--undo rebuilds them from the stored scores by the old rules (first
v3.x score per CVE, the search index's rating). Advisories already
under the new rules (cvss_scores in source_data: recomputed, or
collected by the fixed collector) are skipped, so a second run reads
and changes only what is left. Analysts'
overrides (advisory_tracking) aren't touched and keep winning.
--dry-run reads the pages, prints counts per old -> new severity, changes
nothing. One audit entry as "system", counts only.
"""

import argparse
import sys
import time
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.collectors.hpe import (
    HPECollector,
    _severity_from_cvss,
    normalize_hpe_bulletin,
    parse_hpe_bulletin,
)
from app.collectors.cvss import apply_severity_rule
from app.db.models import Advisory, AdvisoryCVE, Vendor
from app.db.session import SessionLocal
from app.services.advisory_persistence import RULES_KEY, RULES_VERSION
from app.services.audit import add_audit_log

VENDOR = "HPE"
ACTION = "hpe_severity_recomputed"
BEFORE_KEY = "hpe_before"
REQUEST_GAP = 1.0
# Written by the new rules; their presence marks an advisory as already
# done (by this script or a collection run). cvss_vectors existed before.
NEW_KEYS = ("cvss_scores", "page_risk", "index_severity")
COPIED_KEYS = ("cvss_vectors", "vendor_severity", *NEW_KEYS)


def _is_new(data: dict) -> bool:
    return "cvss_scores" in data


def old_values(data: dict, cves: list[str]) -> tuple[float | None, str | None, dict]:
    """The old rules' values, rebuilt from what the new rules store
    (cvss_scores, index_severity) -- for --undo once a collection run has
    dropped hpe_before. Per CVE the first v3.x / v2.0 score HPE lists (its
    BACKGROUND table; v4.0 wasn't read), its band, else the index's
    rating; advisory: highest score; severity: the index's rating, "None"
    or missing -> the highest score's band."""
    index = data.get("index_severity")
    scores = data.get("cvss_scores") or {}
    links = {}
    for cve in cves:
        old = next((s for v, s in (scores.get(cve) or {}).items() if not v.startswith("4")), None)
        links[cve] = (old, _severity_from_cvss(old) or index)
    found = [score for score, _ in links.values() if score is not None]
    severity = index
    if severity in (None, "None") and found:
        severity = _severity_from_cvss(max(found))
    return (max(found) if found else None), severity, links


def _advisories(db: Session, *, lock: bool):
    query = (
        select(Advisory)
        .join(Advisory.vendor)
        .where(Vendor.name == VENDOR)
        .options(selectinload(Advisory.cve_links).selectinload(AdvisoryCVE.cve))
        .order_by(Advisory.id)
    )
    return db.scalars(query.with_for_update(of=Advisory) if lock else query).all()


def read_pages(db: Session, collector: HPECollector, sleep=time.sleep) -> dict[int, object]:
    """advisory id -> the fixed collector's record, from HPE's pages.
    Raises on the first page that can't be read."""
    targets = [
        (a.id, a.advisory_id, (a.source_data or {}), [l.cve.cve_id for l in a.cve_links], a.severity)
        for a in _advisories(db, lock=False)
        if not _is_new(a.source_data or {})
    ]
    db.rollback()
    records = {}
    with collector._client() as client:
        for index, (advisory_pk, advisory_id, data, cves, severity) in enumerate(targets):
            doc_id = data.get("doc_id")
            if not doc_id:
                raise RuntimeError(f"{advisory_id}: no doc_id in source_data")
            if index:
                sleep(REQUEST_GAP)
            html = collector._fetch_document(client, doc_id)
            summary = collector._fetch_risk(client, doc_id)
            if collector._risk_failures:
                raise RuntimeError(f"{advisory_id}: risk panel not read")
            raw = {
                "kmdocid": doc_id,
                "kmdocfulltitle": data.get("full_title") or advisory_id,
                "kmdoccveids": " ".join(cves),
                "kmdoccvesecurity": [severity] if severity else [],
            }
            record = normalize_hpe_bulletin(raw, parse_hpe_bulletin(html), summary)
            if record is not None:
                # What save_advisory_record stores: the one severity rule
                # (band of the score; HPE's word kept as vendor_severity).
                records[advisory_pk] = apply_severity_rule(record)
            print(f"  read {index + 1}/{len(targets)} {advisory_id}", flush=True)
    return records


def recompute(db: Session, *, dry_run: bool, undo: bool, records: dict | None = None) -> int:
    database = db.bind.url
    print(f"Database: {database.get_backend_name()} {database.database}"
          + (" (dry run)" if dry_run else "") + (" (undo)" if undo else ""))

    if not undo and records is None:
        collector = HPECollector()
        collector._risk_failures = []
        records = read_pages(db, collector)

    changes: Counter[tuple[str, str]] = Counter()
    rewritten = score_changes = link_changes = 0
    for advisory in _advisories(db, lock=True):
        data = dict(advisory.source_data or {})
        links = {link.cve.cve_id: link for link in advisory.cve_links}
        if undo:
            if not _is_new(data):
                continue
            before = data.pop(BEFORE_KEY, None)
            if isinstance(before, dict):
                new_cvss, new_severity = before.get("cvss"), before.get("severity")
                new_links = {cve: tuple(value) for cve, value in (before.get("cves") or {}).items()}
            else:
                # Collected again since the run: rebuilt from the scores.
                new_cvss, new_severity, new_links = old_values(data, list(links))
            for key in (*NEW_KEYS, "vendor_severity"):
                data.pop(key, None)
        else:
            record = (records or {}).get(advisory.id)
            if record is None or _is_new(data):
                continue
            details = {d.cve_id: (d.cvss, d.severity) for d in record.cve_details}
            new_cvss, new_severity = record.cvss, record.severity
            new_links = {cve: details[cve] for cve in links if cve in details}
            data[BEFORE_KEY] = {
                "cvss": advisory.cvss,
                "severity": advisory.severity,
                "cves": {cve: [link.cvss, link.severity] for cve, link in links.items()},
            }
            for key in COPIED_KEYS:
                data[key] = (record.source_data or {}).get(key)
            data[RULES_KEY] = RULES_VERSION
        rewritten += 1
        if (new_cvss, new_severity) != (advisory.cvss, advisory.severity):
            score_changes += 1
        changes[(advisory.severity or "-", new_severity or "-")] += 1
        advisory.cvss, advisory.severity, advisory.source_data = new_cvss, new_severity, data
        for cve, (cvss, severity) in new_links.items():
            link = links.get(cve)
            if link is not None and (link.cvss, link.severity) != (cvss, severity):
                link_changes += 1
                link.cvss, link.severity = cvss, severity

    print(f"HPE advisories rewritten: {rewritten} (score or severity changed: {score_changes}); "
          f"CVE-link changes: {link_changes}")
    for (old, new), count in sorted(changes.items(), key=lambda item: (-item[1], item[0])):
        print(f"  {old:>8} -> {new:<8} {count}")

    if dry_run or rewritten == 0:
        db.rollback()
        print("Dry run: nothing changed." if dry_run else "Nothing to change.")
        return 0

    add_audit_log(
        db, user=None, action=ACTION, entity_type="vendor", entity_id=VENDOR,
        changes={"undo": undo, "advisories": rewritten, "score_changed": score_changes, "cve_links": link_changes},
    )
    db.commit()

    left = sum(
        1 for advisory in _advisories(db, lock=False)
        if _is_new(advisory.source_data or {}) == undo
    )
    db.rollback()
    print(f"Committed. Verified: {left} HPE advisories left to change"
          + ("." if not left else " (without a readable page, or new since; run again)."))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="read the pages, print counts, change nothing")
    parser.add_argument("--undo", action="store_true", help="put the old scores and severities back")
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
