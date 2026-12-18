"""Review Queue, "By client" view: one row per affected or Not affected
client and advisory, for the advisories still in the workflow.

A client's status is kept per advisory + CVE (client_cve_tracking; a CVE
in two advisories has a status in each), so for an advisory with several
CVEs one client can have several statuses. The row
shows the least advanced one of the CVEs marked affected (Reviewing <
Scheduled < Updated): "Updated" means Updated for every affected CVE of
the advisory. "Not affected": none marked affected and at least one
marked Not affected; those rows come last (lighter in the dashboard).

"Affected clients" are the same as on the advisory page and for the
automatic completion (app/services/advisory_completion.py): rows marked
affected, for the advisory's CVEs, of clients that have the advisory's
vendor.

The advisory filters are the Advisories page's (_build_advisory_id_query),
and filtering, counting and paging are one SQL query, so the list, the
total and the pages agree. Client names are encrypted: they are decrypted
only for the rows of the requested page, and the rows are ordered by
advisory, not by client name.
"""

from datetime import date

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import (
    Session,
    joinedload,
    selectinload,
)

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    AdvisoryTracking,
    Client,
    ClientCVETracking,
    ClientVendor,
)
from app.services.advisory_relevance import (
    _build_advisory_id_query,
)


# Advisories in the Review Queue (both views): not decided yet, or
# applicable and not completed.
REVIEW_QUEUE_STATUSES = (
    "NEW",
    "REVIEWING",
    "APPLICABLE",
)

# Least advanced first; Not affected last.
NOT_AFFECTED = "NOT_AFFECTED"
CLIENT_STATUS_ORDER = (
    "REVIEWING",
    "SCHEDULED",
    "UPDATED",
    NOT_AFFECTED,
)

# Only CVEs marked affected count; a Not affected one ranks after all.
_STATUS_RANK = case(
    (ClientCVETracking.is_affected.is_(False), len(CLIENT_STATUS_ORDER) - 1),
    *(
        (ClientCVETracking.status == status, rank)
        for rank, status in enumerate(CLIENT_STATUS_ORDER[:-1])
    ),
    else_=0,
)


def _client_rows_query(
    *,
    client_id: int | None,
    client_statuses: list[str] | None,
    relevant_only: bool,
    min_cvss: float | None,
    vendor: str | None,
    severity: str | None,
    published_from: date | None,
    published_to: date | None,
    updated_from: date | None,
    updated_to: date | None,
):
    for status in client_statuses or ():
        if status not in CLIENT_STATUS_ORDER:
            raise ValueError(
                f"Invalid client status: {status}"
            )

    advisories = (
        _build_advisory_id_query(
            relevant_only=relevant_only,
            min_cvss=min_cvss,
            vendor=vendor,
            severity=severity,
            published_from=published_from,
            published_to=published_to,
            updated_from=updated_from,
            updated_to=updated_to,
        )
        # No tracking row also means NEW.
        .where(
            or_(
                AdvisoryTracking.id.is_(None),
                AdvisoryTracking.status.in_(
                    REVIEW_QUEUE_STATUSES
                ),
            )
        )
        .subquery()
    )

    status_rank = func.min(_STATUS_RANK)

    statement = (
        select(
            advisories.c.id.label("advisory_id"),
            ClientCVETracking.client_id.label("client_id"),
            status_rank.label("status_rank"),
            advisories.c.published_at.label("published_at"),
        )
        .select_from(advisories)
        .join(
            Advisory,
            Advisory.id == advisories.c.id,
        )
        .join(
            AdvisoryCVE,
            AdvisoryCVE.advisory_id == Advisory.id,
        )
        .join(
            ClientCVETracking,
            (
                ClientCVETracking.cve_id
                == AdvisoryCVE.cve_id
            )
            & (
                ClientCVETracking.advisory_id
                == AdvisoryCVE.advisory_id
            ),
        )
        .join(
            ClientVendor,
            (
                ClientVendor.client_id
                == ClientCVETracking.client_id
            )
            & (
                ClientVendor.vendor_id
                == Advisory.vendor_id
            ),
        )
        .where(
            or_(
                ClientCVETracking.is_affected.is_(True),
                ClientCVETracking.not_affected_at.is_not(None),
            ),
        )
        .group_by(
            advisories.c.id,
            advisories.c.published_at,
            ClientCVETracking.client_id,
        )
    )

    if client_id is not None:
        statement = statement.where(
            ClientCVETracking.client_id == client_id
        )

    if client_statuses:
        statement = statement.having(
            status_rank.in_(
                [
                    CLIENT_STATUS_ORDER.index(status)
                    for status in client_statuses
                ]
            )
        )

    return statement


def list_client_rows(
    db: Session,
    *,
    limit: int,
    offset: int = 0,
    **filters,
) -> tuple[list[tuple[Advisory, Client, str]], int]:
    """One page of (advisory, client, client status) rows, newest
    advisory first (Not affected rows after all others), and the total
    number of rows."""
    if limit <= 0:
        raise ValueError(
            "limit must be greater than 0"
        )

    if offset < 0:
        raise ValueError(
            "offset cannot be negative"
        )

    rows_query = _client_rows_query(**filters)

    total = db.scalar(
        select(func.count()).select_from(
            rows_query.subquery()
        )
    ) or 0

    page = db.execute(
        rows_query.order_by(
            (
                rows_query.selected_columns.status_rank
                == CLIENT_STATUS_ORDER.index(NOT_AFFECTED)
            ).asc(),
            rows_query.selected_columns.published_at
            .desc()
            .nullslast(),
            rows_query.selected_columns.advisory_id.desc(),
            rows_query.selected_columns.client_id.asc(),
        )
        .limit(limit)
        .offset(offset)
    ).all()

    if not page:
        return [], total

    advisories = {
        advisory.id: advisory
        for advisory in db.scalars(
            select(Advisory)
            .where(
                Advisory.id.in_(
                    {row.advisory_id for row in page}
                )
            )
            .options(
                joinedload(Advisory.vendor),
                joinedload(Advisory.tracking),
                selectinload(
                    Advisory.cve_links
                ).joinedload(
                    AdvisoryCVE.cve
                ),
            )
        ).unique()
    }

    clients = {
        client.id: client
        for client in db.scalars(
            select(Client).where(
                Client.id.in_(
                    {row.client_id for row in page}
                )
            )
        )
    }

    return [
        (
            advisories[row.advisory_id],
            clients[row.client_id],
            CLIENT_STATUS_ORDER[row.status_rank],
        )
        for row in page
    ], total
