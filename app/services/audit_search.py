"""
Recent Changes: search by CVE number (GET /api/audit-logs/?cve=...).

What is typed ("CVE-2026-12345", "cve-2026-12345 ", "2026-12345", part
of it) is matched, not case-sensitive, against the CVE ids we have
(table cves). An entry shows when it is about:

- one of those CVEs itself: client status, time spent, version note
  (entity id "<client id>:<advisory id>:CVE-..."), in any advisory;
- an advisory that contains one of them: advisory status, CVSS,
  severity, advisory work, bulk marking (entity id = the advisory id);
  assignments, Done on, planned dates, products ("<advisory id>:...");
  planned-date notes (the advisory id in the entry's details); bulk
  status changes (through advisory_bulk_action_items).

Only CVE ids and advisory ids are used: no client value is searched (the
audit log has none for clients). Runs in the database with the page's
other filters and paging. No index needed: the audit log keeps 7 days,
and cves is the advisory side (thousands of rows).
"""

import re

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.db.models import CVE, AdvisoryBulkActionItem, AdvisoryCVE, AuditLog

# Entries about one client CVE in one advisory: "<client>:<advisory>:CVE-...".
CVE_TYPES = ("CLIENT_CVE_TRACKING", "CLIENT_CVE_TIME", "CLIENT_CVE_VERSION_NOTE")
# Entries whose id is the advisory's id.
ADVISORY_TYPES = ("ADVISORY_WORKFLOW", "ADVISORY_CVSS", "ADVISORY_SEVERITY", "ADVISORY_WORK_TIME",
                  "ADVISORY_CLIENT_MARKING")
# Entries whose id starts with "<advisory id>:".
ADVISORY_PREFIX_TYPES = ("CLIENT_ASSIGNMENT", "CLIENT_DONE_ON", "CLIENT_PATCH_SCHEDULE", "ADVISORY_PRODUCT",
                         "CLIENT_ITEM_TIME", "CLIENT_ITEM_STATUS")
# The advisory id in the entry's details.
NOTE_TYPE = "CLIENT_PATCH_SCHEDULE_NOTE"
BULK_TYPE = "ADVISORY_WORKFLOW_BULK"

MIN_DIGITS = 4
# More advisories than this contain a matching CVE: too broad.
MAX_ADVISORIES = 300

_ALLOWED = re.compile(r"^[0-9-]+$")


class CveSearchError(ValueError):
    """What was typed can't be searched (400)."""


def normalize(text: str | None) -> str:
    """"cve-2026-12345 " -> "2026-12345": the part after "CVE-", upper
    case, spaces removed. Digits and dashes only, at least 4 digits."""
    value = re.sub(r"\s+", "", str(text or "")).upper()
    value = re.sub(r"^CVE-?", "", value)
    if not value or not _ALLOWED.match(value):
        raise CveSearchError("Type a CVE number, e.g. CVE-2026-12345 or 2026-12345")
    if sum(ch.isdigit() for ch in value) < MIN_DIGITS:
        raise CveSearchError(f"Type at least {MIN_DIGITS} digits of the CVE number")
    return value


def cve_filter(db: Session, text: str):
    """The WHERE condition for audit_logs (CveSearchError when what was
    typed isn't a CVE number or matches too many advisories)."""
    core = normalize(text)
    pattern = f"%{core}%"
    advisory_ids = sorted(db.scalars(
        select(AdvisoryCVE.advisory_id).join(CVE, CVE.id == AdvisoryCVE.cve_id)
        .where(func.upper(CVE.cve_id).like(pattern)).distinct()
    ))
    if len(advisory_ids) > MAX_ADVISORIES:
        raise CveSearchError(f"More than {MAX_ADVISORIES} advisories contain a matching CVE: type more of the number")
    # The CVE itself: the part after the last ":" of the entity id.
    conditions = [AuditLog.entity_type.in_(CVE_TYPES) & func.upper(AuditLog.entity_id).like(f"%:CVE-%{core}%")]
    if advisory_ids:
        ids = [str(a) for a in advisory_ids]
        conditions += [
            AuditLog.entity_type.in_(ADVISORY_TYPES) & AuditLog.entity_id.in_(ids),
            AuditLog.entity_type.in_(ADVISORY_PREFIX_TYPES) & or_(*[AuditLog.entity_id.like(f"{a}:%") for a in ids]),
            (AuditLog.entity_type == NOTE_TYPE) & AuditLog.changes["advisory_id"].as_integer().in_(advisory_ids),
            (AuditLog.entity_type == BULK_TYPE) & AuditLog.entity_id.in_(
                select(cast(AdvisoryBulkActionItem.action_id, String))
                .where(AdvisoryBulkActionItem.advisory_id.in_(advisory_ids))
            ),
        ]
    return or_(*conditions)
