from datetime import date, datetime, time, timedelta

from sqlalchemy import and_, case, func, null, or_, select
from sqlalchemy.orm import (
    Session,
    contains_eager,
    joinedload,
    selectinload,
)

from app.services.advisory_events import (
    REAL_CHANGE,
    advisory_ids_detected_between,
    monitored_advisory_ids,
)
from app.services.advisory_products import effective_products
from app.db.models import (
    Advisory,
    AdvisoryCVE,
    AdvisoryProduct,
    AdvisoryEvent,
    AdvisoryTracking,
    ClientVendor,
    CVE,
    Product,
    Vendor,
)


from app.services.advisory_tracking import (
    DEFAULT_STATUS,
    MICROSOFT,
    MICROSOFT_RATINGS,
    VALID_STATUSES as VALID_WORKFLOW_STATUSES,
)

# An analyst-entered CVSS (AdvisoryTracking.cvss_override) always wins
# over the collector-owned Advisory.cvss/severity -- it survives future
# collector runs (which only ever touch Advisory.cvss) and is the only
# way some advisories (e.g. vendors NVD hasn't scored yet) get a CVSS
# at all. Every read of "the" cvss/severity should go through these.
# "CVSS N/A" (AdvisoryTracking.cvss_na) is no score at all: never in a
# CVSS >= filter, last in a CVSS sort either way (nullslast). The same
# rules as app/services/advisory_tracking.effective_cvss / _severity.
EFFECTIVE_CVSS = case(
    (AdvisoryTracking.cvss_na.is_(True), null()),
    else_=func.coalesce(
        AdvisoryTracking.cvss_override,
        Advisory.cvss,
    ),
)

# The vendor's own rating: MSRC's for Microsoft, else the collected one.
VENDOR_RATING = case(
    (
        Advisory.vendor_id.in_(
            select(Vendor.id).where(Vendor.name == MICROSOFT)
        ),
        case(
            *(
                (
                    func.lower(
                        Advisory.source_data["msrc_severity"].as_string()
                    ) == rating,
                    severity,
                )
                for rating, severity in MICROSOFT_RATINGS.items()
            ),
            else_=null(),
        ),
    ),
    else_=func.nullif(Advisory.severity, ""),
)

EFFECTIVE_SEVERITY = func.coalesce(
    AdvisoryTracking.manual_severity,
    case(
        (
            AdvisoryTracking.cvss_na.is_(True),
            func.coalesce(VENDOR_RATING, "None"),
        ),
        else_=func.coalesce(
            AdvisoryTracking.severity_override,
            Advisory.severity,
        ),
    ),
)

# Priority Queue: advisories for monitored products with an effective
# CVSS of at least this. One definition for the dashboard card and the
# Advisories page's "Priority queue" filter.
PRIORITY_MIN_CVSS = 7.0

# When our system last detected a real change (created, or an update
# that counts: the advisory page's "Detected"); its creation if it has
# no such event.
LAST_DETECTED_AT = func.coalesce(
    select(func.max(AdvisoryEvent.detected_at))
    .where(
        AdvisoryEvent.advisory_id == Advisory.id,
        REAL_CHANGE,
    )
    .correlate(Advisory)
    .scalar_subquery(),
    Advisory.created_at,
)

SORTABLE_COLUMNS = {
    "published_at": Advisory.published_at,
    "updated_at": Advisory.updated_at,
    "cvss": EFFECTIVE_CVSS,
    "detected_at": LAST_DETECTED_AT,
}


def potential_client_counts(
    db: Session,
    vendor_ids,
) -> dict[int, int]:
    """vendor id -> how many clients have it: an advisory's
    "potentially affected clients" (the advisory page's list). Counts
    only, never who."""
    vendor_ids = set(vendor_ids)
    if not vendor_ids:
        return {}
    rows = db.execute(
        select(
            ClientVendor.vendor_id,
            func.count(func.distinct(ClientVendor.client_id)),
        )
        .where(ClientVendor.vendor_id.in_(vendor_ids))
        .group_by(ClientVendor.vendor_id)
    ).all()
    return {vendor_id: count for vendor_id, count in rows}


def _sort_clause(
    sort_by: str,
    sort_order: str,
):
    column = SORTABLE_COLUMNS.get(sort_by)

    if column is None:
        raise ValueError(
            f"Invalid sort_by: {sort_by}"
        )

    if sort_order not in ("asc", "desc"):
        raise ValueError(
            f"Invalid sort_order: {sort_order}"
        )

    # nullslast() regardless of direction: an advisory with an unknown
    # date/CVSS shouldn't outrank one with a real value in either sort
    # order. Without it, Postgres' default NULLS FIRST on DESC puts
    # unknown-date rows ahead of newly-published ones.
    direction = (
        column.asc().nullslast()
        if sort_order == "asc"
        else column.desc().nullslast()
    )

    tiebreaker = (
        Advisory.id.asc()
        if sort_order == "asc"
        else Advisory.id.desc()
    )

    return direction, tiebreaker


def _date_range(
    column,
    date_from: date | None,
    date_to: date | None,
) -> list:
    """Conditions for column within [date_from, date_to], both days
    included; empty when neither is given."""
    conditions = []

    if date_from is not None:
        conditions.append(
            column
            >= datetime.combine(
                date_from,
                time.min,
            )
        )

    if date_to is not None:
        conditions.append(
            column
            < datetime.combine(
                date_to
                + timedelta(days=1),
                time.min,
            )
        )

    return conditions


def _build_advisory_id_query(
    *,
    relevant_only: bool = False,
    min_cvss: float | None = None,
    workflow_status: str | None = None,
    reviewed: bool | None = None,
    vendor: str | list[str] | None = None,
    product: str | None = None,
    severity: str | None = None,
    published_from: date | None = None,
    published_to: date | None = None,
    updated_from: date | None = None,
    updated_to: date | None = None,
    search: str | None = None,
    detected_between: tuple[datetime, datetime] | None = None,
    priority: bool = False,
    potential_clients: bool = False,
    sort_by: str | None = None,
):
    if min_cvss is not None and not 0 <= min_cvss <= 10:
        raise ValueError(
            "min_cvss must be between 0 and 10"
        )

    if (
        workflow_status is not None
        and workflow_status not in VALID_WORKFLOW_STATUSES
    ):
        raise ValueError(
            f"Invalid workflow status: {workflow_status}"
        )

    # Select only the fields needed to identify and order advisories.
    # DISTINCT prevents duplicate advisories when joins are involved.
    # updated_at/cvss are selected too (even though callers may only ever
    # order by published_at) because Postgres requires every ORDER BY
    # expression to appear in the SELECT list of a DISTINCT query.
    statement = (
        select(
            Advisory.id.label("id"),
            Advisory.published_at.label("published_at"),
            Advisory.updated_at.label("updated_at"),
            EFFECTIVE_CVSS.label("cvss"),
            # Only when sorted by it: a subquery per advisory.
            *((LAST_DETECTED_AT.label("detected_at"),) if sort_by == "detected_at" else ()),
        )
        .distinct()
        # Always joined (not just for workflow_status/reviewed) so
        # EFFECTIVE_CVSS/EFFECTIVE_SEVERITY can reference it below --
        # outer, since most advisories have no tracking row at all.
        .outerjoin(
            AdvisoryTracking,
            AdvisoryTracking.advisory_id
            == Advisory.id,
        )
    )

    # --------------------------------------------------
    # Vendor
    # --------------------------------------------------

    # One vendor or several (any of them).
    vendor_names = [
        name.strip().lower()
        for name in (
            [vendor]
            if isinstance(vendor, str)
            else vendor or []
        )
        if name and name.strip()
    ]

    if vendor_names:
        statement = statement.where(
            Advisory.vendor.has(
                func.lower(Vendor.name).in_(
                    vendor_names
                )
            )
        )

    # --------------------------------------------------
    # Relevant only
    # --------------------------------------------------

    if relevant_only:
        statement = statement.where(
            Advisory.id.in_(
                monitored_advisory_ids()
            )
        )

    # --------------------------------------------------
    # Priority queue: monitored products and an effective
    # CVSS of at least PRIORITY_MIN_CVSS -- the same set as
    # the dashboard's Priority Queue card.
    # --------------------------------------------------

    if priority:
        statement = statement.where(
            Advisory.id.in_(
                monitored_advisory_ids()
            ),
            EFFECTIVE_CVSS.is_not(None),
            EFFECTIVE_CVSS >= PRIORITY_MIN_CVSS,
        )

    # --------------------------------------------------
    # At least one potentially affected client: a client has
    # the advisory's vendor (the advisory page's definition).
    # The dashboard's "To check" card. Monitoring not needed.
    # --------------------------------------------------

    if potential_clients:
        statement = statement.where(
            Advisory.vendor_id.in_(
                select(ClientVendor.vendor_id)
            )
        )

    # --------------------------------------------------
    # CVSS
    # --------------------------------------------------

    if min_cvss is not None:
        statement = statement.where(
            EFFECTIVE_CVSS.is_not(None),
            EFFECTIVE_CVSS >= min_cvss,
        )

    # --------------------------------------------------
    # Workflow / reviewed
    # --------------------------------------------------

    # No tracking row at all also means NEW.
    if workflow_status == DEFAULT_STATUS:
        statement = statement.where(
            or_(
                AdvisoryTracking.id.is_(None),
                AdvisoryTracking.status
                == DEFAULT_STATUS,
            )
        )

    elif workflow_status is not None:
        statement = statement.where(
            AdvisoryTracking.status
            == workflow_status
        )

    if reviewed is True:
        statement = statement.where(
            AdvisoryTracking.reviewed_at
            .is_not(None)
        )

    elif reviewed is False:
        statement = statement.where(
            or_(
                AdvisoryTracking.id.is_(None),
                AdvisoryTracking.reviewed_at
                .is_(None),
            )
        )

    # --------------------------------------------------
    # Product
    # --------------------------------------------------

    if product is not None:
        product_name = product.strip()

        if product_name:
            # Effective products: hidden ones don't match,
            # analyst-added ones do.
            products = effective_products()
            statement = statement.where(
                Advisory.id.in_(
                    select(products.c.advisory_id)
                    .join(
                        Product,
                        Product.id
                        == products.c.product_id,
                    )
                    .where(
                        func.lower(Product.name)
                        == product_name.lower()
                    )
                )
            )

    # --------------------------------------------------
    # Severity
    # --------------------------------------------------

    if severity is not None:
        severity_name = severity.strip()

        if severity_name:
            statement = statement.where(
                func.lower(EFFECTIVE_SEVERITY)
                == severity_name.lower()
            )

    # --------------------------------------------------
    # Published date / vendor updated date
    # --------------------------------------------------

    # One range alone filters on that date. With both, an advisory
    # matches if it falls in EITHER range (published in the published
    # range OR updated in the updated range) -- "what's new or changed
    # in this period". The dashboard says so next to the fields.
    published_range = _date_range(
        Advisory.published_at,
        published_from,
        published_to,
    )

    updated_range = _date_range(
        Advisory.updated_at,
        updated_from,
        updated_to,
    )

    if published_range and updated_range:
        statement = statement.where(
            or_(
                and_(*published_range),
                and_(*updated_range),
            )
        )

    elif published_range or updated_range:
        statement = statement.where(
            *(published_range or updated_range)
        )

    # --------------------------------------------------
    # Detected by our system in a time range ("Detected
    # today"): the same definition as Today's CVEs on the
    # dashboard, so both show the same advisories.
    # --------------------------------------------------

    if detected_between is not None:
        statement = statement.where(
            Advisory.id.in_(
                advisory_ids_detected_between(
                    *detected_between
                )
            )
        )

    # --------------------------------------------------
    # Search
    # --------------------------------------------------

    if search is not None:
        search_text = search.strip().lower()

        if search_text:
            statement = statement.where(
                or_(
                    func.lower(
                        Advisory.advisory_id
                    ).contains(search_text),

                    func.lower(
                        Advisory.title
                    ).contains(search_text),

                    Advisory.cve_links.any(
                        AdvisoryCVE.cve.has(
                            func.lower(
                                CVE.cve_id
                            ).contains(search_text)
                        )
                    ),
                )
            )

    return statement


def list_advisories(
    db: Session,
    *,
    relevant_only: bool = False,
    min_cvss: float | None = None,
    workflow_status: str | None = None,
    reviewed: bool | None = None,
    vendor: str | list[str] | None = None,
    product: str | None = None,
    severity: str | None = None,
    published_from: date | None = None,
    published_to: date | None = None,
    updated_from: date | None = None,
    updated_to: date | None = None,
    search: str | None = None,
    detected_between: tuple[datetime, datetime] | None = None,
    priority: bool = False,
    potential_clients: bool = False,
    sort_by: str = "published_at",
    sort_order: str = "desc",
    limit: int | None = None,
    offset: int = 0,
) -> list[Advisory]:
    if limit is not None and limit <= 0:
        raise ValueError(
            "limit must be greater than 0"
        )

    if offset < 0:
        raise ValueError(
            "offset cannot be negative"
        )

    sort_column, sort_tiebreaker = _sort_clause(
        sort_by,
        sort_order,
    )

    filtered_ids = _build_advisory_id_query(
        relevant_only=relevant_only,
        min_cvss=min_cvss,
        workflow_status=workflow_status,
        reviewed=reviewed,
        vendor=vendor,
        product=product,
        severity=severity,
        published_from=published_from,
        published_to=published_to,
        updated_from=updated_from,
        updated_to=updated_to,
        search=search,
        detected_between=detected_between,
        priority=priority,
        potential_clients=potential_clients,
        sort_by=sort_by,
    )

    filtered_ids = filtered_ids.order_by(
        sort_column,
        sort_tiebreaker,
    )

    if offset:
        filtered_ids = filtered_ids.offset(
            offset
        )

    if limit is not None:
        filtered_ids = filtered_ids.limit(
            limit
        )

    page = filtered_ids.subquery()

    statement = (
        select(Advisory)
        # Joined here (not by joinedload, which aliases it) so the
        # CVSS sort -- EFFECTIVE_CVSS -- can reference it.
        .outerjoin(
            AdvisoryTracking,
            AdvisoryTracking.advisory_id
            == Advisory.id,
        )
        .where(
            Advisory.id.in_(
                select(page.c.id)
            )
        )
        .options(
            joinedload(Advisory.vendor),
            contains_eager(Advisory.tracking),
            selectinload(
                Advisory.cve_links
            ).joinedload(
                AdvisoryCVE.cve
            ),
        )
        .order_by(
            sort_column,
            sort_tiebreaker,
        )
    )

    return list(
        db.scalars(statement)
        .unique()
        .all()
    )


def count_advisories(
    db: Session,
    *,
    relevant_only: bool = False,
    min_cvss: float | None = None,
    workflow_status: str | None = None,
    reviewed: bool | None = None,
    vendor: str | list[str] | None = None,
    product: str | None = None,
    severity: str | None = None,
    published_from: date | None = None,
    published_to: date | None = None,
    updated_from: date | None = None,
    updated_to: date | None = None,
    search: str | None = None,
    detected_between: tuple[datetime, datetime] | None = None,
    priority: bool = False,
    potential_clients: bool = False,
) -> int:
    filtered_ids = _build_advisory_id_query(
        relevant_only=relevant_only,
        min_cvss=min_cvss,
        workflow_status=workflow_status,
        reviewed=reviewed,
        vendor=vendor,
        product=product,
        severity=severity,
        published_from=published_from,
        published_to=published_to,
        updated_from=updated_from,
        updated_to=updated_to,
        search=search,
        detected_between=detected_between,
        priority=priority,
        potential_clients=potential_clients,
    )

    filtered = filtered_ids.subquery()

    total = db.scalar(
        select(
            func.count()
        ).select_from(filtered)
    )

    return total or 0


def get_advisory_by_id(
    db: Session,
    *,
    advisory_db_id: int,
) -> Advisory | None:
    statement = (
        select(Advisory)
        .where(
            Advisory.id == advisory_db_id
        )
        .options(
            joinedload(Advisory.vendor),
            joinedload(Advisory.tracking),

            selectinload(
                Advisory.cve_links
            ).joinedload(
                AdvisoryCVE.cve
            ),

            selectinload(
                Advisory.product_links
            ).joinedload(
                AdvisoryProduct.product
            ).joinedload(
                Product.monitored_config
            ),
        )
    )

    return db.scalar(statement)


def list_relevant_advisories(
    db: Session,
) -> list[Advisory]:
    return list_advisories(
        db,
        relevant_only=True,
    )


def list_priority_advisories(
    db: Session,
) -> list[Advisory]:
    return list_advisories(
        db,
        priority=True,
    )

def matching_advisory_ids(
    db: Session,
    *,
    limit: int,
    **filters,
) -> list[int]:
    """The ids of the advisories matching the Advisories page's search
    (the same filters as list_advisories / count_advisories, all pages),
    at most `limit` (ask for one more than allowed to tell "too many")."""
    filtered = _build_advisory_id_query(**filters).subquery()
    return list(
        db.scalars(
            select(filtered.c.id).order_by(filtered.c.id).limit(limit)
        ).all()
    )
