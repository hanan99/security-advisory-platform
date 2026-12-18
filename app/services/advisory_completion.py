"""Automatic completion of advisories from their clients' workflow.

An open advisory (NEW, REVIEWING or APPLICABLE; never NOT_APPLICABLE)
that has at least one affected client, and whose affected clients are
UPDATED for every one of its CVEs, becomes COMPLETED by itself after a
client change. A person's own status change only completes it when set
to APPLICABLE (otherwise setting New / Reviewing by hand would bounce
straight back). A COMPLETED advisory goes back to APPLICABLE when a
new affected client appears or a client goes back from UPDATED. With no
affected clients an advisory never completes by itself.

"An advisory's affected clients" are the ones the advisory page lists:
client_cve_tracking rows of this advisory marked affected, for its CVEs,
of clients that have its vendor. The status is per client + advisory +
CVE, so a client change only ever moves that one advisory, even when the
CVE is in others too.

Every automatic change is written to the audit log and the workflow
history as made by "system", in the caller's transaction (the caller
commits).

The collector can't run this: its database role can't read client
tables. A CVE the collector adds to an advisory starts with no affected
clients in that advisory (Not checked), whatever other advisories with
the same CVE say.
"""

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    ClientCVETracking,
    ClientVendor,
)
from app.services.advisory_tracking import (
    DEFAULT_STATUS,
    set_advisory_status,
)
from app.services.audit import add_audit_log
from app.services.workflow_history import system_actor


APPLICABLE = "APPLICABLE"
COMPLETED = "COMPLETED"
CLIENT_UPDATED = "UPDATED"
# Statuses that complete by themselves after a client change.
OPEN_STATUSES = ("NEW", "REVIEWING", APPLICABLE)

# What the audit entry says about why it changed.
REASON_COMPLETED = "auto-completed: all affected clients updated"
REASON_REOPENED = (
    "auto-reopened: a new affected client or CVE, or one no longer Updated"
)


def _affected_statuses(
    db: Session,
    advisory: Advisory,
) -> list[str | None]:
    """The workflow status of every affected client, for every CVE of
    the advisory (one entry per client and CVE)."""
    return list(
        db.scalars(
            select(ClientCVETracking.status)
            .join(
                AdvisoryCVE,
                (
                    AdvisoryCVE.cve_id
                    == ClientCVETracking.cve_id
                )
                & (
                    AdvisoryCVE.advisory_id
                    == ClientCVETracking.advisory_id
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
                    == advisory.vendor_id
                ),
            )
            .where(
                AdvisoryCVE.advisory_id
                == advisory.id,
                ClientCVETracking.is_affected.is_(True),
            )
        ).all()
    )


def all_affected_clients_updated(
    db: Session,
    advisory: Advisory,
) -> bool:
    """At least one affected client, and all of them UPDATED."""
    statuses = _affected_statuses(db, advisory)

    return bool(statuses) and all(
        status == CLIENT_UPDATED
        for status in statuses
    )


def advisory_ids_for_client_cves(
    db: Session,
    *,
    client_id: int,
    cve_ids: Iterable[int] | None = None,
    vendor_id: int | None = None,
) -> set[int]:
    """Advisories in which this client has a status for the given CVEs
    (by database id), of a vendor the client has. cve_ids=None means
    every CVE the client has a tracking row for; vendor_id limits it to
    that vendor's advisories, and then the client's link to the vendor
    isn't required (it may be the link just removed)."""
    statement = (
        select(Advisory.id)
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
                == Advisory.id
            )
            & (
                ClientCVETracking.client_id
                == client_id
            ),
        )
    )

    if vendor_id is not None:
        statement = statement.where(
            Advisory.vendor_id == vendor_id
        )
    else:
        statement = statement.join(
            ClientVendor,
            (ClientVendor.client_id == client_id)
            & (
                ClientVendor.vendor_id
                == Advisory.vendor_id
            ),
        )

    if cve_ids is not None:
        cve_ids = list(cve_ids)

        if not cve_ids:
            return set()

        statement = statement.where(
            AdvisoryCVE.cve_id.in_(cve_ids)
        )

    return set(db.scalars(statement.distinct()).all())


def sync_advisory_completion(
    db: Session,
    advisory_ids: Iterable[int],
    *,
    reopen: bool,
    complete_from: Iterable[str] = OPEN_STATUSES,
) -> list[tuple[int, str, str]]:
    """Apply the automatic rules to these advisories; returns the
    changes made as (advisory id, old status, new status).

    Completion is always checked. reopen=True only when the change that
    led here can undo a completion: a client became affected (or
    affected again for this advisory), or a client went back from
    UPDATED. Otherwise an advisory an analyst marked COMPLETED by hand
    would be reopened by unrelated client changes."""
    db.flush()

    changed: list[tuple[int, str, str]] = []

    for advisory_id in sorted(set(advisory_ids)):
        advisory = db.get(Advisory, advisory_id)

        if advisory is None:
            continue

        old_status = (
            advisory.tracking.status
            if advisory.tracking is not None
            else DEFAULT_STATUS
        )

        if old_status in complete_from:
            if not all_affected_clients_updated(
                db, advisory
            ):
                continue

            new_status = COMPLETED
            reason = REASON_COMPLETED

        elif old_status == COMPLETED and reopen:
            if all_affected_clients_updated(
                db, advisory
            ):
                continue

            new_status = APPLICABLE
            reason = REASON_REOPENED

        else:
            continue

        with system_actor(db):
            set_advisory_status(
                db,
                advisory_id=advisory_id,
                status=new_status,
            )

        add_audit_log(
            db,
            user=None,
            action="AUTO_STATUS_CHANGE",
            entity_type="ADVISORY_WORKFLOW",
            entity_id=advisory_id,
            changes={
                "status": {
                    "old": old_status,
                    "new": new_status,
                },
                "reason": reason,
            },
        )

        changed.append(
            (advisory_id, old_status, new_status)
        )

    return changed
