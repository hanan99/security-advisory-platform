"""An analyst's "Not applicable" marks the advisory's clients Not affected.

When an analyst sets an advisory to Not applicable (the advisory page, a
bulk change, or the undo of a bulk change back to Not applicable), every
potentially affected client (a client with the advisory's vendor) gets
each of the advisory's CVEs it hasn't checked marked Not affected, by
that analyst, now, with auto_not_affected set.

- A client with work on the advisory keeps everything as it is: an
  Affected CVE (Reviewing / Scheduled / Updated), an assignment, a
  recorded time, a note or a planned date.
- A CVE the client already marked Not affected by hand stays the
  analyst's own (not marked).
- The workflow history gets one client_cve_status row per changed row,
  by the analyst (the database trigger, the session's actor). No audit
  entries: the advisory change / bulk summary is the Recent Changes
  entry.

Any other status set by an analyst (single change, bulk, undo) puts the
marked rows of the advisory back to Not checked -- only those; a row
changed by hand since has lost its mark (client_cve_tracking.py).

System changes (auto-close, the bulk cleanup, automatic completion)
never call this. In the caller's transaction (the caller commits).
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select, union
from sqlalchemy.orm import Session

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    ClientAssignment,
    ClientCVETracking,
    ClientCVEVersionNote,
    ClientItemTime,
    ClientVendor,
    PatchSchedule,
    PatchScheduleNote,
    User,
)

NOT_APPLICABLE = "NOT_APPLICABLE"
# Who a row marked by the backfill for a go-live cleanup advisory shows
# (it has no user; the history says "system: go-live cleanup").
CLEANUP_BY_LABEL = "system (go-live cleanup)"


def not_affected_by_label(row: ClientCVETracking, advisory: Advisory, names: dict) -> str | None:
    """Who marked the row Not affected, as the advisory page shows it:
    the analyst's name; the go-live cleanup for the backfill's rows of an
    advisory it still holds closed; None when unknown."""
    if row.not_affected_by_id is not None:
        return names.get(row.not_affected_by_id)
    if (
        row.not_affected_backfill
        and advisory.tracking is not None
        and advisory.tracking.bulk_closed_at is not None
    ):
        return CLEANUP_BY_LABEL
    return None


def clients_with_work(db: Session, advisory_id: int) -> set[int]:
    """Clients with work on this advisory: an Affected CVE, an
    assignment, a recorded time, a note or a planned date. Ids only."""
    statement = union(
        select(ClientCVETracking.client_id).where(
            ClientCVETracking.advisory_id == advisory_id,
            ClientCVETracking.is_affected.is_(True),
        ),
        select(ClientAssignment.client_id).where(ClientAssignment.advisory_id == advisory_id),
        select(ClientItemTime.client_id).where(
            ClientItemTime.advisory_id == advisory_id, ClientItemTime.client_id.is_not(None)
        ),
        select(ClientCVEVersionNote.client_id).where(ClientCVEVersionNote.advisory_id == advisory_id),
        select(PatchSchedule.client_id).where(PatchSchedule.advisory_id == advisory_id),
        select(PatchScheduleNote.client_id).where(PatchScheduleNote.advisory_id == advisory_id),
    )
    return {row[0] for row in db.execute(statement)}


@dataclass
class MarkPlan:
    # (client id, cve db id, existing row or None) to mark.
    rows: list[tuple[int, int, ClientCVETracking | None]]
    clients_to_mark: int
    clients_with_work: int


def plan_marks(db: Session, advisory_id: int) -> MarkPlan:
    advisory = db.get(Advisory, advisory_id)
    if advisory is None:
        return MarkPlan([], 0, 0)

    clients = set(
        db.scalars(select(ClientVendor.client_id).where(ClientVendor.vendor_id == advisory.vendor_id))
    )
    working = clients_with_work(db, advisory_id) & clients
    free = clients - working
    cve_ids = list(db.scalars(select(AdvisoryCVE.cve_id).where(AdvisoryCVE.advisory_id == advisory_id)))

    rows: list[tuple[int, int, ClientCVETracking | None]] = []
    if free and cve_ids:
        existing = {
            (row.client_id, row.cve_id): row
            for row in db.scalars(
                select(ClientCVETracking).where(
                    ClientCVETracking.advisory_id == advisory_id,
                    ClientCVETracking.client_id.in_(free),
                )
            )
        }
        for client_id in sorted(free):
            for cve_id in cve_ids:
                row = existing.get((client_id, cve_id))
                # Not checked only (no row, or a row back to Not checked).
                if row is None or (not row.is_affected and row.not_affected_at is None):
                    rows.append((client_id, cve_id, row))

    return MarkPlan(
        rows=rows,
        clients_to_mark=len({client_id for client_id, _cve, _row in rows}),
        clients_with_work=len(working),
    )


def mark_not_affected(
    db: Session,
    advisory_id: int,
    user: User | None,
    *,
    at: datetime | None = None,
    backfill: bool = False,
    plan: MarkPlan | None = None,
) -> int:
    """Mark the not-checked CVEs of clients without work; returns how
    many rows. user / at: who and when (default: now); the backfill
    gives the analyst and time of the Not applicable (None for the
    go-live cleanup)."""
    plan = plan if plan is not None else plan_marks(db, advisory_id)
    at = at or datetime.now(timezone.utc)
    for client_id, cve_id, row in plan.rows:
        if row is None:
            row = ClientCVETracking(client_id=client_id, advisory_id=advisory_id, cve_id=cve_id)
            db.add(row)
        row.is_affected = False
        row.status = None
        row.reviewed_at = None
        row.not_affected_at = at
        row.not_affected_by_id = user.id if user is not None else None
        row.auto_not_affected = True
        row.not_affected_backfill = backfill
    db.flush()
    return len(plan.rows)


def revert_not_affected(db: Session, advisory_id: int) -> int:
    """Put the rows this rule marked back to Not checked; returns how
    many."""
    rows = db.scalars(
        select(ClientCVETracking).where(
            ClientCVETracking.advisory_id == advisory_id,
            ClientCVETracking.auto_not_affected.is_(True),
        )
    ).all()
    for row in rows:
        row.not_affected_at = None
        row.not_affected_by_id = None
        row.auto_not_affected = False
        row.not_affected_backfill = False
    db.flush()
    return len(rows)


def after_analyst_status(db: Session, advisory_id: int, new_status: str, user: User) -> None:
    """Call after an analyst set the advisory's status (not for system
    changes)."""
    if new_status == NOT_APPLICABLE:
        mark_not_affected(db, advisory_id, user)
    else:
        revert_not_affected(db, advisory_id)
