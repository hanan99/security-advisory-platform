from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.collectors.cvss import is_not_affected
from app.db.models import (
    Advisory,
    AdvisoryTracking,
)


# Advisory workflow. An advisory without a tracking row is NEW.
VALID_STATUSES = {
    "NEW",
    "REVIEWING",
    "APPLICABLE",
    "NOT_APPLICABLE",
    "COMPLETED",
}

DEFAULT_STATUS = "NEW"

# What an analyst can set as an advisory's severity by hand.
MANUAL_SEVERITIES = ("Critical", "High", "Medium", "Low", "None")

CVSS_NA = "N/A"

# Microsoft's own rating ("Important") on our scale; our severity for
# Microsoft follows the CVSS score (app/collectors/microsoft.py).
MICROSOFT = "Microsoft"
MICROSOFT_RATINGS = {
    "critical": "Critical",
    "important": "High",
    "high": "High",
    "moderate": "Medium",
    "medium": "Medium",
    "low": "Low",
}


# --------------------------------------------------
# Effective CVSS / severity of one advisory. The SQL
# twins (filters, sorting) are in advisory_relevance.
# --------------------------------------------------

def is_cvss_na(advisory) -> bool:
    tracking = advisory.tracking
    return tracking is not None and bool(tracking.cvss_na)


def cvss_is_manual(advisory) -> bool:
    tracking = advisory.tracking
    return tracking is not None and (
        tracking.cvss_override is not None
        or bool(tracking.cvss_na)
    )


def effective_cvss(advisory) -> float | None:
    """The analyst's CVSS, else the collected one; None with CVSS N/A."""
    tracking = advisory.tracking

    if tracking is not None:
        if tracking.cvss_na:
            return None

        if tracking.cvss_override is not None:
            return tracking.cvss_override

    return advisory.cvss


def vendor_rating(advisory) -> str | None:
    """The vendor's own rating: MSRC's for Microsoft, the vendor's word
    (source_data vendor_severity) for vendors that give one -- the
    collected severity is the band of the score (one rule, 2026-11-13) --
    else the collected severity."""
    data = advisory.source_data or {}
    if advisory.vendor is not None and advisory.vendor.name == MICROSOFT:
        rating = str(data.get("msrc_severity") or "").strip().lower()
        return MICROSOFT_RATINGS.get(rating)

    if "vendor_severity" in data:
        # QNAP's "Not affected" is shown as its word, never a severity
        # (with CVSS N/A the advisory is then "None").
        rating = data.get("vendor_severity") or None
        return None if is_not_affected(rating) else rating

    return advisory.severity or None


def effective_severity(advisory) -> str | None:
    """Manual severity, always first. Then with CVSS N/A: the vendor's own
    rating, else "None"; with a CVSS override: its severity; else the
    collected severity."""
    tracking = advisory.tracking

    if tracking is not None:
        if tracking.manual_severity is not None:
            return tracking.manual_severity

        if tracking.cvss_na:
            return vendor_rating(advisory) or "None"

        if tracking.severity_override is not None:
            return tracking.severity_override

    return advisory.severity


def cvss_label(advisory) -> float | str | None:
    """For the audit log: a number, "N/A", or None (the collected one)."""
    tracking = advisory.tracking

    if tracking is None:
        return None

    return CVSS_NA if tracking.cvss_na else tracking.cvss_override


def _severity_from_cvss(
    cvss: float,
) -> str:
    if cvss >= 9.0:
        return "Critical"

    if cvss >= 7.0:
        return "High"

    if cvss >= 4.0:
        return "Medium"

    if cvss > 0:
        return "Low"

    return "None"


def set_advisory_status(
    db: Session,
    *,
    advisory_id: int,
    status: str,
) -> AdvisoryTracking:
    status = status.strip().upper()

    if status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid advisory status: {status}"
        )

    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    tracking = advisory.tracking

    if tracking is None:
        tracking = AdvisoryTracking(
            advisory=advisory,
            status=status,
        )

        db.add(tracking)

    else:
        tracking.status = status

    # Any status change after the bulk cleanup is somebody's decision:
    # the advisory is no longer "closed by the cleanup".
    tracking.bulk_closed_at = None
    # Same for "closed because no client has the vendor".
    tracking.auto_closed_at = None

    # Leaving NEW means somebody has
    # actually reviewed/started processing it.
    if (
        status != DEFAULT_STATUS
        and tracking.reviewed_at is None
    ):
        tracking.reviewed_at = datetime.now(
            timezone.utc
        )

    # If explicitly moved back to NEW,
    # treat it as needing review again.
    if status == DEFAULT_STATUS:
        tracking.reviewed_at = None

    db.flush()

    return tracking


def _tracking_for_update(
    db: Session,
    advisory_id: int,
) -> AdvisoryTracking:
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    tracking = advisory.tracking

    if tracking is None:
        tracking = AdvisoryTracking(
            advisory=advisory,
            status=DEFAULT_STATUS,
        )

        db.add(tracking)

    return tracking


def set_cvss_override(
    db: Session,
    *,
    advisory_id: int,
    cvss: float | None,
    set_by: str,
) -> AdvisoryTracking:
    """A score by hand, or None for "CVSS N/A" (no score). A manual
    severity, if any, stays and still wins."""
    if cvss is not None and not 0 <= cvss <= 10:
        raise ValueError(
            "cvss must be between 0 and 10"
        )

    tracking = _tracking_for_update(db, advisory_id)

    tracking.cvss_override = cvss
    tracking.cvss_na = cvss is None
    # With N/A there is no score to take a severity from: see
    # effective_severity.
    tracking.severity_override = (
        _severity_from_cvss(cvss)
        if cvss is not None
        else None
    )
    tracking.cvss_override_set_by = set_by
    tracking.cvss_override_set_at = (
        datetime.now(timezone.utc)
    )

    db.flush()

    return tracking


def clear_cvss_override(
    db: Session,
    *,
    advisory_id: int,
) -> AdvisoryTracking:
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    tracking = advisory.tracking

    if tracking is None:
        raise ValueError(
            f"Advisory {advisory_id} has no tracking record"
        )

    tracking.cvss_override = None
    tracking.cvss_na = False
    tracking.severity_override = None
    tracking.cvss_override_set_by = None
    tracking.cvss_override_set_at = None

    db.flush()

    return tracking


def set_manual_severity(
    db: Session,
    *,
    advisory_id: int,
    severity: str,
    set_by: str,
) -> AdvisoryTracking:
    if severity not in MANUAL_SEVERITIES:
        raise ValueError(
            "severity must be one of: "
            + ", ".join(MANUAL_SEVERITIES)
        )

    tracking = _tracking_for_update(db, advisory_id)

    tracking.manual_severity = severity
    tracking.manual_severity_set_by = set_by
    tracking.manual_severity_set_at = (
        datetime.now(timezone.utc)
    )

    db.flush()

    return tracking


def clear_manual_severity(
    db: Session,
    *,
    advisory_id: int,
) -> AdvisoryTracking:
    """Back to the calculated / vendor severity."""
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    tracking = advisory.tracking

    if tracking is None:
        raise ValueError(
            f"Advisory {advisory_id} has no tracking record"
        )

    tracking.manual_severity = None
    tracking.manual_severity_set_by = None
    tracking.manual_severity_set_at = None

    db.flush()

    return tracking