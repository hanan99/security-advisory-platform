from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import (
    Session,
    joinedload,
    selectinload,
)

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    AdvisoryEvent,
    AdvisoryTracking,
    MonitoredProduct,
)
from app.services.advisory_products import effective_products


def list_advisory_events(
    db: Session,
    *,
    event_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    vendor: str | None = None,
    relevant_only: bool = False,
    min_cvss: float | None = None,
) -> list[AdvisoryEvent]:
    if event_type not in {
        None,
        "created",
        "updated",
    }:
        raise ValueError(
            "event_type must be created or updated"
        )

    if min_cvss is not None and not 0 <= min_cvss <= 10:
        raise ValueError(
            "min_cvss must be between 0 and 10"
        )

    statement = (
        select(AdvisoryEvent)
        .join(
            Advisory,
            Advisory.id
            == AdvisoryEvent.advisory_id,
        )
        .options(
            joinedload(
                AdvisoryEvent.advisory
            ).joinedload(
                Advisory.vendor
            ),
            joinedload(
                AdvisoryEvent.advisory
            ).selectinload(
                Advisory.cve_links
            ).joinedload(
                AdvisoryCVE.cve
            ),
        )
    )

    if event_type is not None:
        statement = statement.where(
            AdvisoryEvent.event_type
            == event_type
        )

    if since is not None:
        statement = statement.where(
            AdvisoryEvent.detected_at
            >= since
        )

    if until is not None:
        statement = statement.where(
            AdvisoryEvent.detected_at
            <= until
        )


    if vendor is not None:
        vendor_name = vendor.strip()

        if vendor_name:
            statement = statement.where(
                Advisory.vendor.has(
                    name=vendor_name
                )
            )
            
    if min_cvss is not None:
        # The effective CVSS (analyst's, none with CVSS N/A), as on the
        # Advisories page. Imported here: advisory_relevance imports
        # this module.
        from app.services.advisory_relevance import EFFECTIVE_CVSS

        statement = statement.outerjoin(
            AdvisoryTracking,
            AdvisoryTracking.advisory_id == Advisory.id,
        ).where(
            EFFECTIVE_CVSS.is_not(None),
            EFFECTIVE_CVSS >= min_cvss,
        )

    if relevant_only:
        statement = statement.where(
            AdvisoryEvent.advisory_id.in_(
                monitored_advisory_ids()
            )
        )

    statement = statement.order_by(
        AdvisoryEvent.detected_at.desc(),
        AdvisoryEvent.id.desc(),
    )

    return list(
        db.scalars(statement)
        .unique()
        .all()
    )



# "Today" on the dashboard is the calendar day in Italy.
LOCAL_TZ = ZoneInfo("Europe/Rome")


@dataclass(frozen=True)
class TodayAdvisory:
    advisory: Advisory
    # "New" if our system first saw it today, otherwise "Updated".
    label: str
    # Its latest event today.
    detected_at: datetime


def local_day_bounds(
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    """Start and end (exclusive) of the current Europe/Rome calendar day,
    in UTC -- 23 or 25 hours long on daylight-saving days."""
    now = now or datetime.now(timezone.utc)
    day = now.astimezone(LOCAL_TZ).date()
    start = datetime.combine(day, time.min, tzinfo=LOCAL_TZ)
    end = datetime.combine(day + timedelta(days=1), time.min, tzinfo=LOCAL_TZ)
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


def local_days_bounds(
    days: int,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    """Start and end (exclusive), in UTC, of the last `days` calendar
    days in Europe/Rome: today and the days-1 before it (days=1: today,
    as local_day_bounds)."""
    now = now or datetime.now(timezone.utc)
    today = now.astimezone(LOCAL_TZ).date()
    start = datetime.combine(today - timedelta(days=days - 1), time.min, tzinfo=LOCAL_TZ)
    end = datetime.combine(today + timedelta(days=1), time.min, tzinfo=LOCAL_TZ)
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


def local_last_days(
    days: int,
    now: datetime | None = None,
) -> tuple[date, date]:
    """(from, to) dates for "Last N days": today (Europe/Rome) and the
    N-1 days before it, both included. The one definition behind the
    dashboard's "Advisories (last 30 days)" card and the Advisories
    page's "Last 7/30 days" presets (GET /api/advisories/?last_days=N)."""
    now = now or datetime.now(timezone.utc)
    today = now.astimezone(LOCAL_TZ).date()
    return today - timedelta(days=days - 1), today


# A change people can see: the advisory is new, or an update changed more
# than the vendor's raw source_data -- title, description, CVSS, severity,
# dates, CVEs, or products (affected / not-affected versions, remediation,
# status). Updates of source_data alone (e.g. Ubuntu's raw per-release
# package text) stay in the advisory's history but don't make it "updated
# today". Decided when the event is written (AdvisoryEvent.visible_change).
REAL_CHANGE = and_(
    AdvisoryEvent.event_type.in_(("created", "updated")),
    AdvisoryEvent.visible_change.is_(True),
)


@dataclass(frozen=True)
class HistoryEntry:
    detected_at: datetime
    event_type: str  # "created" or "updated"
    # The fields an update changed (title, cvss, updated_at, products,
    # source_data, ...), in a fixed order; empty for "created".
    fields: list[str]
    # Counts as a change in Today's CVEs (AdvisoryEvent.visible_change):
    # False when only the vendor's raw source_data changed.
    counted: bool
    # "BROADCOM-38288 → VMSA-2026-0007" when the update renamed the
    # advisory (AdvisoryRecord.replaces_advisory_id), else None.
    renamed: str | None = None


# The order fields are listed in: what people see first.
HISTORY_FIELD_ORDER = (
    "advisory_id", "title", "description", "cvss", "severity", "published_at",
    "updated_at", "cves", "products", "source_data",
)


def advisory_history(
    db: Session,
    advisory_id: int,
) -> list[HistoryEntry]:
    """Every change our system detected on one advisory, latest first."""
    events = db.scalars(
        select(AdvisoryEvent)
        .where(AdvisoryEvent.advisory_id == advisory_id)
        .order_by(AdvisoryEvent.detected_at.desc(), AdvisoryEvent.id.desc())
    )
    rank = {field: index for index, field in enumerate(HISTORY_FIELD_ORDER)}
    return [
        HistoryEntry(
            detected_at=event.detected_at,
            event_type=event.event_type,
            fields=sorted(
                event.changes or {},
                key=lambda field: (rank.get(field, len(rank)), field),
            ),
            counted=bool(event.visible_change),
            renamed=_rename_label((event.changes or {}).get("advisory_id")),
        )
        for event in events
    ]


def _rename_label(change) -> str | None:
    if not isinstance(change, dict) or not change.get("old") or not change.get("new"):
        return None
    return f"{change['old']} → {change['new']}"


def _detected_between(
    start: datetime,
    end: datetime,
) -> tuple:
    """Conditions on AdvisoryEvent: a real change detected in [start, end)."""
    return (
        REAL_CHANGE,
        AdvisoryEvent.detected_at >= start,
        AdvisoryEvent.detected_at < end,
    )


def advisory_ids_detected_between(
    start: datetime,
    end: datetime,
):
    """Ids of advisories our system created or really updated in
    [start, end): the one definition of "detected today", used by the
    dashboard's Today's CVEs and the Advisories page's "Detected today"
    filter."""
    return (
        select(AdvisoryEvent.advisory_id)
        .where(*_detected_between(start, end))
        .distinct()
    )


def last_detected_between(
    db: Session,
    advisory_ids: list[int],
    start: datetime,
    end: datetime,
) -> dict[int, datetime]:
    """advisory id -> its latest real change detected in [start, end),
    for those of advisory_ids that have one (as Today's CVEs shows)."""
    if not advisory_ids:
        return {}
    rows = db.execute(
        select(
            AdvisoryEvent.advisory_id,
            func.max(AdvisoryEvent.detected_at),
        )
        .where(
            *_detected_between(start, end),
            AdvisoryEvent.advisory_id.in_(advisory_ids),
        )
        .group_by(AdvisoryEvent.advisory_id)
    ).all()
    return {advisory_id: detected_at for advisory_id, detected_at in rows}


def last_detected_at(
    db: Session,
    advisory_ids: list[int],
) -> dict[int, datetime]:
    """advisory id -> its latest real change (created, or an update that
    counts), else when it was created: the "Detected date" the
    Advisories page sorts by (advisory_relevance.LAST_DETECTED_AT)."""
    if not advisory_ids:
        return {}
    latest = dict(db.execute(
        select(AdvisoryEvent.advisory_id, func.max(AdvisoryEvent.detected_at))
        .where(REAL_CHANGE, AdvisoryEvent.advisory_id.in_(advisory_ids))
        .group_by(AdvisoryEvent.advisory_id)
    ).all())
    created = dict(db.execute(
        select(Advisory.id, Advisory.created_at).where(Advisory.id.in_(advisory_ids))
    ).all())
    return {
        advisory_id: latest.get(advisory_id) or created[advisory_id]
        for advisory_id in created
    }


def monitored_advisory_ids():
    """Ids of advisories that concern a monitored product (enabled, and
    not marked not_affected): the one definition of "Monitoring
    products", used by the Advisories page's filter, the dashboard's
    Today's CVEs and the Priority Queue."""
    # Effective products: the vendor's, corrected by analysts
    # (app/services/advisory_products.py).
    products = effective_products()
    return (
        select(products.c.advisory_id)
        .join(
            MonitoredProduct,
            MonitoredProduct.product_id == products.c.product_id,
        )
        .where(
            MonitoredProduct.enabled.is_(True),
            products.c.status != "not_affected",
        )
        .distinct()
    )


def list_todays_advisories(
    db: Session,
    *,
    now: datetime | None = None,
    limit: int | None = None,
    relevant_only: bool = False,
) -> tuple[int, list[TodayAdvisory]]:
    """Advisories created or updated today (by when our system detected
    it, not the vendor's dates), each once, latest change first. With
    relevant_only, only those for monitored products.

    Returns (how many there are in all, the first `limit` of them; all
    when limit is None)."""
    return list_detected_advisories(
        db,
        *local_day_bounds(now),
        limit=limit,
        relevant_only=relevant_only,
    )


def list_detected_advisories(
    db: Session,
    start: datetime,
    end: datetime,
    *,
    limit: int | None = None,
    relevant_only: bool = False,
) -> tuple[int, list[TodayAdvisory]]:
    """Today's CVEs' rules for any [start, end): advisories our system
    created or really updated then, each once, latest change first;
    "New" if created in it, else "Updated". Grouped in the database, so
    a busy period stays fast when only a few rows are shown."""

    detected = advisory_ids_detected_between(start, end)
    if relevant_only:
        detected = detected.where(
            AdvisoryEvent.advisory_id.in_(monitored_advisory_ids())
        )

    total = db.scalar(
        select(func.count()).select_from(detected.subquery())
    ) or 0

    last_detected = func.max(AdvisoryEvent.detected_at)
    created_today = func.max(
        case((AdvisoryEvent.event_type == "created", 1), else_=0)
    )
    grouped = (
        select(
            AdvisoryEvent.advisory_id,
            last_detected.label("last_detected"),
            created_today.label("created_today"),
        )
        .where(*_detected_between(start, end))
        .group_by(AdvisoryEvent.advisory_id)
        .order_by(last_detected.desc(), AdvisoryEvent.advisory_id.desc())
    )
    if relevant_only:
        grouped = grouped.where(
            AdvisoryEvent.advisory_id.in_(monitored_advisory_ids())
        )
    if limit is not None:
        grouped = grouped.limit(limit)
    rows = db.execute(grouped).all()

    advisories = {
        advisory.id: advisory
        for advisory in db.scalars(
            select(Advisory)
            .where(Advisory.id.in_([row.advisory_id for row in rows]))
            .options(
                joinedload(Advisory.vendor),
                joinedload(Advisory.tracking),
                selectinload(Advisory.cve_links).joinedload(AdvisoryCVE.cve),
            )
        ).unique()
    }

    return total, [
        TodayAdvisory(
            advisory=advisories[row.advisory_id],
            label="New" if row.created_today else "Updated",
            detected_at=row.last_detected,
        )
        for row in rows
    ]
