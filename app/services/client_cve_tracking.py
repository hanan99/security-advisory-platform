from collections.abc import Iterable
from dataclasses import dataclass
from datetime import (
    datetime,
    timezone,
)

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    Client,
    ClientCVETracking,
    ClientVendor,
    CVE,
    User,
)


# Per-client workflow, only for clients marked affected. A client marked
# affected starts as REVIEWING; a client marked Not affected (who and
# when recorded) or not checked yet has no status.
VALID_STATUSES = {
    "REVIEWING",
    "SCHEDULED",
    "UPDATED",
}

INITIAL_STATUS = "REVIEWING"


def _get_related_cve(
    db: Session,
    *,
    client_id: int,
    advisory_id: int,
    cve_identifier: str,
) -> CVE:
    """The CVE, when it's in this advisory and the client has the
    advisory's vendor."""
    client = db.get(
        Client,
        client_id,
    )

    if client is None:
        raise ValueError(
            f"Client {client_id} does not exist"
        )

    normalized_cve = (
        cve_identifier
        .strip()
        .upper()
    )

    cve = db.scalar(
        select(CVE)
        .join(
            AdvisoryCVE,
            AdvisoryCVE.cve_id
            == CVE.id,
        )
        .join(
            Advisory,
            Advisory.id
            == AdvisoryCVE.advisory_id,
        )
        .join(
            ClientVendor,
            ClientVendor.vendor_id
            == Advisory.vendor_id,
        )
        .where(
            ClientVendor.client_id
            == client_id,
            Advisory.id
            == advisory_id,
            CVE.cve_id
            == normalized_cve,
        )
        .distinct()
    )

    if cve is None:
        raise ValueError(
            (
                f"CVE {normalized_cve} of advisory "
                f"{advisory_id} is not related to "
                f"client {client_id}"
            )
        )

    return cve


def get_tracking(
    db: Session,
    *,
    client_id: int,
    advisory_id: int,
    cve_id: int,
) -> ClientCVETracking | None:
    """The client's status row of the CVE (database id) in this
    advisory; None: Not checked."""
    return db.scalar(
        select(ClientCVETracking)
        .where(
            ClientCVETracking.client_id
            == client_id,
            ClientCVETracking.advisory_id
            == advisory_id,
            ClientCVETracking.cve_id
            == cve_id,
        )
    )


def not_affected_names(
    db: Session,
    user_ids: Iterable[int | None],
) -> dict[int, str]:
    """Who marked Not affected: user id -> username."""
    ids = {user_id for user_id in user_ids if user_id is not None}

    if not ids:
        return {}

    return dict(
        db.execute(
            select(User.id, User.username)
            .where(User.id.in_(ids))
        ).all()
    )


def update_client_cve_tracking(
    db: Session,
    *,
    client_id: int,
    advisory_id: int,
    cve_identifier: str,
    status: str | None = None,
    is_affected: bool | None = None,
    not_affected: bool | None = None,
    user_id: int | None = None,
) -> ClientCVETracking:
    """The client's status of the CVE in this advisory only (another
    advisory with the same CVE keeps its own). is_affected True:
    Affected (starts as REVIEWING). not_affected
    True: Not affected, by user_id, now. is_affected False or
    not_affected False: back to Not checked (unmarking Not affected
    leaves an Affected row alone)."""
    if (
        status is None
        and is_affected is None
        and not_affected is None
    ):
        raise ValueError(
            "No tracking change was provided"
        )

    if is_affected and not_affected:
        raise ValueError(
            "A client can't be both affected and not affected"
        )

    if status is not None:
        status = status.strip().upper()

        if status not in VALID_STATUSES:
            raise ValueError(
                (
                    "Invalid client CVE "
                    f"status: {status}"
                )
            )

    cve = _get_related_cve(
        db,
        client_id=client_id,
        advisory_id=advisory_id,
        cve_identifier=cve_identifier,
    )

    tracking = get_tracking(
        db,
        client_id=client_id,
        advisory_id=advisory_id,
        cve_id=cve.id,
    )

    if tracking is None:
        tracking = ClientCVETracking(
            client_id=client_id,
            advisory_id=advisory_id,
            cve_id=cve.id,
            status=None,
            is_affected=False,
        )

        db.add(tracking)

    if is_affected and not tracking.is_affected:
        # Newly affected: the client's workflow starts.
        tracking.is_affected = True
        tracking.status = INITIAL_STATUS
        tracking.reviewed_at = datetime.now(
            timezone.utc
        )
        tracking.not_affected_at = None
        tracking.not_affected_by_id = None

    elif not_affected and tracking.not_affected_at is None:
        # Checked, not affected: no workflow at all.
        tracking.is_affected = False
        tracking.status = None
        tracking.reviewed_at = None
        tracking.not_affected_at = datetime.now(
            timezone.utc
        )
        tracking.not_affected_by_id = user_id

    elif (
        is_affected is False
        or (
            not_affected is False
            and not tracking.is_affected
        )
    ):
        # Not checked.
        tracking.is_affected = False
        tracking.status = None
        tracking.reviewed_at = None
        tracking.not_affected_at = None
        tracking.not_affected_by_id = None

    # Any change by hand makes the row the analyst's own: no longer
    # undone when the advisory leaves Not applicable.
    tracking.auto_not_affected = False
    tracking.not_affected_backfill = False

    if status is not None:
        if not tracking.is_affected:
            raise ValueError(
                (
                    "Mark the CVE as affected "
                    "before setting a status"
                )
            )

        tracking.status = status

        if tracking.reviewed_at is None:
            tracking.reviewed_at = (
                datetime.now(
                    timezone.utc
                )
            )

    db.flush()

    return tracking


# ------------------------------------------------------------------
# All CVEs of an advisory together (2026-11-20): setting a status
# (Reviewing / Scheduled / Updated) for a client sets it on every CVE of
# that advisory for that client, except the ones marked Not affected (by
# hand or automatic); Not checked ones become Affected with it. Each CVE
# row still changes on its own (the workflow-history trigger records each
# one); the audit log gets one entry for the whole change.
# ------------------------------------------------------------------

ITEM_STATUS_AUDIT = "CLIENT_ITEM_STATUS"


@dataclass
class CveChange:
    cve_id: int
    cve: str
    old_affected: bool
    old_status: str | None


def changeable_cves(db: Session, *, client_id: int, advisory_id: int) -> list[tuple[CVE, ClientCVETracking | None]]:
    """The advisory's CVEs (by CVE id) that a status change reaches for
    this client: all but those marked Not affected."""
    cves = db.scalars(
        select(CVE).join(AdvisoryCVE, AdvisoryCVE.cve_id == CVE.id)
        .where(AdvisoryCVE.advisory_id == advisory_id).order_by(CVE.cve_id)
    ).all()
    rows = {
        row.cve_id: row for row in db.scalars(select(ClientCVETracking).where(
            ClientCVETracking.client_id == client_id, ClientCVETracking.advisory_id == advisory_id))
    }
    return [(cve, rows.get(cve.id)) for cve in cves
            if rows.get(cve.id) is None or rows[cve.id].not_affected_at is None]


def set_item_cves_status(
    db: Session, *, client_id: int, advisory_id: int, status: str, user_id: int | None = None,
    skip_cve_id: int | None = None,
) -> list[CveChange]:
    """Every CVE of the advisory for this client (but the Not affected
    ones and skip_cve_id, the one the route already set) gets status;
    Not checked ones become Affected. Not committed. Returns the CVEs
    that changed (their status before)."""
    status = status.strip().upper()
    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid client CVE status: {status}")
    changed = []
    for cve, row in changeable_cves(db, client_id=client_id, advisory_id=advisory_id):
        if cve.id == skip_cve_id:
            continue
        old_affected = bool(row is not None and row.is_affected)
        old_status = row.status if row is not None else None
        if old_affected and old_status == status:
            continue
        update_client_cve_tracking(db, client_id=client_id, advisory_id=advisory_id, cve_identifier=cve.cve_id,
                                   status=status, is_affected=True, user_id=user_id)
        changed.append(CveChange(cve.id, cve.cve_id, old_affected, old_status if old_affected else None))
    return changed


def reopens(changes: Iterable[CveChange], status: str) -> bool:
    """A change that may reopen a Completed advisory: a CVE newly
    Affected, or one going back from Updated."""
    return any(not c.old_affected or (c.old_status == "UPDATED" and status in {"REVIEWING", "SCHEDULED"})
               for c in changes)
