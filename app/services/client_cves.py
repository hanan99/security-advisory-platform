"""
The client page's "Recent related CVEs": every CVE of every advisory of
the client's vendors (one row per advisory + CVE), with the client's
status for it in that advisory (a CVE in two advisories can differ) and who is on the advisory's work for this client (review
and update stages, app/services/assignments.py).

Filtering, sorting, counting and paging are one SQL query over ALL the
client's related CVEs, not only the most recent ones, so the list, the
count and the pages agree.

- Client status: "NOT_CHECKED" is a CVE nobody has decided on for this
  client (no client_cve_tracking row, or one neither affected nor Not
  affected); "NOT_AFFECTED" one marked Not affected.
- Order: rows marked Not affected always come last (below the others,
  each group in the chosen order).
- Severity: the CVE's own, else the advisory's (as shown); "UNKNOWN"
  matches neither being set.
- CVSS: the CVE's own, else the advisory's; a minimum leaves out rows
  without one.
- Last change: the latest of the client status change and the two
  assignments (as on the Workflow page).
- Assignee filters: a user id, or "unassigned" (nobody on that stage).
"""

from dataclasses import dataclass
from datetime import date

from sqlalchemy import and_, case, distinct, func, or_, select
from sqlalchemy.orm import Session, aliased

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    ClientAssignment,
    ClientCVETracking,
    ClientVendor,
    CVE,
    User,
    Vendor,
)
from app.services.advisory_relevance import _date_range

NOT_CHECKED = "NOT_CHECKED"
NOT_AFFECTED = "NOT_AFFECTED"
CLIENT_STATUSES = ("REVIEWING", "SCHEDULED", "UPDATED")
STATUS_FILTERS = (*CLIENT_STATUSES, NOT_CHECKED, NOT_AFFECTED)
UNKNOWN_SEVERITY = "UNKNOWN"
UNASSIGNED = "unassigned"

SORT_KEYS = (
    "cve", "vendor", "cvss", "severity", "affected", "status",
    "published", "updated", "last_change", "review", "update", "advisory",
)
# The block's order before anyone sorts: the newest advisories first.
DEFAULT_SORT = "published"
DEFAULT_ORDER = "desc"

_SEVERITY_RANK = {"low": 0, "medium": 1, "moderate": 1, "high": 2, "important": 2, "critical": 3}


@dataclass
class ClientCVEFilters:
    statuses: list[str] | None = None
    affected: bool | None = None
    vendors: list[str] | None = None
    severities: list[str] | None = None
    min_cvss: float | None = None
    published_from: date | None = None
    published_to: date | None = None
    updated_from: date | None = None
    updated_to: date | None = None
    changed_from: date | None = None
    changed_to: date | None = None
    # A user id (as text or int) or "unassigned".
    review_assignee: str | int | None = None
    update_assignee: str | int | None = None


def _latest(*values):
    """The latest of the dates, ignoring NULLs (NULL if all are); CASE,
    not GREATEST: SQLite has none."""
    result = values[0]
    for value in values[1:]:
        result = case(
            (result.is_(None), value),
            (value.is_(None), result),
            (value > result, value),
            else_=result,
        )
    return result


def _rows(client_id: int):
    """Every related CVE of the client with what the table shows (a
    subquery)."""
    review = aliased(ClientAssignment, name="review")
    update = aliased(ClientAssignment, name="upd")
    review_user = aliased(User, name="review_user")
    update_user = aliased(User, name="update_user")
    not_affected_user = aliased(User, name="not_affected_user")

    return (
        select(
            Advisory.id.label("advisory_id"),
            Advisory.advisory_id.label("advisory_reference"),
            Advisory.title.label("advisory_title"),
            Advisory.source_url.label("source_url"),
            Advisory.published_at.label("published_at"),
            Advisory.updated_at.label("updated_at"),
            Vendor.name.label("vendor_name"),
            CVE.id.label("cve_db_id"),
            CVE.cve_id.label("cve_id"),
            func.coalesce(AdvisoryCVE.cvss, Advisory.cvss).label("cvss"),
            func.coalesce(func.nullif(AdvisoryCVE.severity, ""), func.nullif(Advisory.severity, "")).label("severity"),
            ClientVendor.analysis_enabled.label("analysis_enabled"),
            ClientVendor.remediation_enabled.label("remediation_enabled"),
            ClientCVETracking.id.label("tracking_id"),
            func.coalesce(ClientCVETracking.is_affected, False).label("is_affected"),
            ClientCVETracking.status.label("client_status"),
            ClientCVETracking.reviewed_at.label("reviewed_at"),
            ClientCVETracking.not_affected_at.label("not_affected_at"),
            not_affected_user.username.label("not_affected_by"),
            review.assignee_id.label("review_assignee_id"),
            review_user.username.label("review_assignee"),
            update.assignee_id.label("update_assignee_id"),
            update_user.username.label("update_assignee"),
            _latest(ClientCVETracking.updated_at, review.assigned_at, update.assigned_at).label("last_change"),
        )
        .select_from(Advisory)
        .join(ClientVendor, and_(ClientVendor.vendor_id == Advisory.vendor_id, ClientVendor.client_id == client_id))
        .join(Vendor, Vendor.id == Advisory.vendor_id)
        .join(AdvisoryCVE, AdvisoryCVE.advisory_id == Advisory.id)
        .join(CVE, CVE.id == AdvisoryCVE.cve_id)
        .outerjoin(
            ClientCVETracking,
            and_(
                ClientCVETracking.client_id == client_id,
                ClientCVETracking.advisory_id == Advisory.id,
                ClientCVETracking.cve_id == CVE.id,
            ),
        )
        .outerjoin(not_affected_user, not_affected_user.id == ClientCVETracking.not_affected_by_id)
        .outerjoin(
            review,
            and_(review.advisory_id == Advisory.id, review.client_id == client_id, review.stage == "review"),
        )
        .outerjoin(review_user, review_user.id == review.assignee_id)
        .outerjoin(
            update,
            and_(update.advisory_id == Advisory.id, update.client_id == client_id, update.stage == "update"),
        )
        .outerjoin(update_user, update_user.id == update.assignee_id)
        .subquery("rows")
    )


def _assignee_condition(column, value):
    if value in (None, ""):
        return None
    if str(value).strip().lower() == UNASSIGNED:
        return column.is_(None)
    try:
        return column == int(value)
    except (TypeError, ValueError):
        raise ValueError(f"Invalid assignee filter: {value}")


def _filtered(client_id: int, filters: ClientCVEFilters):
    rows = _rows(client_id)
    conditions = []

    statuses = [s.strip().upper() for s in filters.statuses or [] if s and s.strip()]
    for value in statuses:
        if value not in STATUS_FILTERS:
            raise ValueError(f"Invalid client status: {value}")
    if statuses:
        options = []
        known = [s for s in statuses if s in CLIENT_STATUSES]
        if known:
            options.append(rows.c.client_status.in_(known))
        if NOT_CHECKED in statuses:
            options.append(and_(rows.c.is_affected.is_(False), rows.c.not_affected_at.is_(None)))
        if NOT_AFFECTED in statuses:
            options.append(rows.c.not_affected_at.is_not(None))
        conditions.append(or_(*options))

    if filters.affected is not None:
        conditions.append(rows.c.is_affected.is_(bool(filters.affected)))

    vendors = [v.strip().lower() for v in filters.vendors or [] if v and v.strip()]
    if vendors:
        conditions.append(func.lower(rows.c.vendor_name).in_(vendors))

    severities = [s.strip().lower() for s in filters.severities or [] if s and s.strip()]
    if severities:
        options = []
        named = [s for s in severities if s != UNKNOWN_SEVERITY.lower()]
        if named:
            options.append(func.lower(rows.c.severity).in_(named))
        if UNKNOWN_SEVERITY.lower() in severities:
            options.append(rows.c.severity.is_(None))
        conditions.append(or_(*options))

    if filters.min_cvss is not None:
        conditions.append(rows.c.cvss >= filters.min_cvss)

    for column, start, end in (
        (rows.c.published_at, filters.published_from, filters.published_to),
        (rows.c.updated_at, filters.updated_from, filters.updated_to),
        (rows.c.last_change, filters.changed_from, filters.changed_to),
    ):
        if start and end and start > end:
            raise ValueError("A date range ends before it starts")
        conditions.extend(_date_range(column, start, end))

    for column, value in (
        (rows.c.review_assignee_id, filters.review_assignee),
        (rows.c.update_assignee_id, filters.update_assignee),
    ):
        condition = _assignee_condition(column, value)
        if condition is not None:
            conditions.append(condition)

    return rows, select(rows).where(*conditions).subquery("filtered")


def _order(filtered, sort: str, order: str) -> list:
    if sort not in SORT_KEYS:
        raise ValueError(f"Invalid sort: {sort}")
    if order not in ("asc", "desc"):
        raise ValueError(f"Invalid order: {order}")
    c = filtered.c
    severity_rank = case(
        *((func.lower(c.severity) == name, rank) for name, rank in _SEVERITY_RANK.items()),
        else_=None,
    )
    status_rank = case(
        (c.client_status == "REVIEWING", 0),
        (c.client_status == "SCHEDULED", 1),
        (c.client_status == "UPDATED", 2),
        else_=None,
    )
    keys = {
        # CVE-YYYY-NNNN...: by year, then number (a longer number is a
        # larger one).
        "cve": [func.substr(c.cve_id, 5, 4), func.length(c.cve_id), c.cve_id],
        "vendor": [func.lower(c.vendor_name)],
        "cvss": [c.cvss],
        "severity": [severity_rank],
        "affected": [c.is_affected],
        "status": [status_rank],
        "published": [c.published_at],
        "updated": [c.updated_at],
        "last_change": [c.last_change],
        "review": [func.lower(c.review_assignee)],
        "update": [func.lower(c.update_assignee)],
        "advisory": [func.lower(c.advisory_reference)],
    }[sort]
    # Not affected always last; empty values last in both directions.
    ordered = [c.not_affected_at.is_not(None).asc()] + [
        (key.desc() if order == "desc" else key.asc()).nullslast() for key in keys
    ]
    # Ties: the newest advisory first, then by CVE, so pages don't overlap.
    return ordered + [
        c.published_at.desc().nullslast(),
        c.advisory_id.desc(),
        c.cve_id.asc(),
    ]


@dataclass
class ClientCVEPage:
    total: int
    total_all: int
    rows: list[dict]
    vendors: list[str]
    severities: list[str]


def list_client_cves(
    db: Session,
    client_id: int,
    filters: ClientCVEFilters,
    *,
    sort: str = DEFAULT_SORT,
    order: str = DEFAULT_ORDER,
    limit: int,
    offset: int = 0,
) -> ClientCVEPage:
    """One page of the client's related CVEs, the filtered and the
    unfiltered counts, and the vendors and severities present (for the
    filter menus). ValueError for a bad filter, sort or page."""
    if limit <= 0 or offset < 0:
        raise ValueError("Invalid paging")
    rows, filtered = _filtered(client_id, filters)
    order_by = _order(filtered, sort, order)

    total = db.execute(select(func.count()).select_from(filtered)).scalar_one()
    total_all = db.execute(select(func.count()).select_from(rows)).scalar_one()
    page = db.execute(select(filtered).order_by(*order_by).limit(limit).offset(offset)).mappings().all()

    vendors = sorted(
        (name for (name,) in db.execute(select(distinct(rows.c.vendor_name))).all() if name),
        key=str.casefold,
    )
    present = {value for (value,) in db.execute(select(distinct(rows.c.severity))).all()}
    # One option per severity whatever its case (the filter ignores case).
    by_name = {value.casefold(): value for value in sorted(v for v in present if v)}
    severities = sorted(
        by_name.values(),
        key=lambda value: (-_SEVERITY_RANK.get(value.lower(), -1), value.casefold()),
    )
    if None in present:
        severities.append(UNKNOWN_SEVERITY)

    return ClientCVEPage(
        total=total or 0,
        total_all=total_all or 0,
        rows=[dict(r) for r in page],
        vendors=vendors,
        severities=severities,
    )
