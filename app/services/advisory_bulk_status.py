"""Bulk workflow status change on the Advisories page.

A CVE user selects advisories (rows of a page, or every advisory matching
the search) and sets them all to New, Reviewing, Applicable, Not
applicable or Completed -- the advisory page's five statuses (Completed
since migration b5e1d8a3c7f2; like a single change, it isn't guarded:
it hides no client work).

- At most BULK_LIMIT advisories per action; more asks to narrow the
  search, nothing changes.
- Advisories with client work (any client status, assignment, recorded
  time, note or planned date) are skipped when the target is New or Not
  applicable: they'd hide or reset that work.
- Advisories already at the target are left alone (no history row).
- Each changed advisory goes through set_advisory_status, so it counts as
  an analyst's decision (clears "closed by the bulk cleanup" / "closed
  because no client has the vendor"), and the database trigger writes its
  workflow_history row with who and old -> new.
- Not applicable marks each changed advisory's clients without work Not
  affected; other statuses (and undo) put those marks back
  (not_applicable_clients.py). Those marks don't count as client work.
- ONE audit entry (Recent Changes) per action, not one per advisory.
- Undo, by the same user within UNDO_MINUTES: sets every advisory still
  at the status the action set back to its previous one (when that is
  New / Not applicable, skipping advisories that got client work since
  the change; work already there then doesn't count), recorded the same
  way.
- All in the caller's transaction: the route commits once, or nothing.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, union
from sqlalchemy.orm import Session

from app.db.models import (
    AdvisoryBulkAction,
    AdvisoryBulkActionItem,
    AdvisoryTracking,
    Advisory,
    ClientAssignment,
    ClientCVETracking,
    ClientCVEVersionNote,
    ClientItemTime,
    PatchSchedule,
    PatchScheduleNote,
    User,
)
from app.services.advisory_completion import sync_advisory_completion
from app.services.advisory_tracking import DEFAULT_STATUS, set_advisory_status
from app.services.audit import add_audit_log
from app.services.not_applicable_clients import after_analyst_status


BULK_STATUSES = ("NEW", "REVIEWING", "APPLICABLE", "NOT_APPLICABLE", "COMPLETED")
# Targets that would hide or reset client work.
GUARDED_STATUSES = ("NEW", "NOT_APPLICABLE")
BULK_LIMIT = 2000
UNDO_MINUTES = 10
UNDO_STATUS = "UNDO"

AUDIT_ENTITY = "ADVISORY_WORKFLOW_BULK"
SKIP_WHY = "client work"


class BulkStatusError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def too_many_message(total: int) -> str:
    return (
        f"{total:,} advisories selected; at most {BULK_LIMIT:,} can be changed "
        "at once. Narrow the search and try again."
    )


@dataclass
class BulkPlan:
    # (advisory id, old status) to change.
    change: list[tuple[int, str]] = field(default_factory=list)
    # Left out because of client work.
    skipped: list[int] = field(default_factory=list)
    # Of the ones to change: those with client work now.
    with_work: set[int] = field(default_factory=set)
    # Already at the target.
    unchanged: list[int] = field(default_factory=list)


def advisories_with_client_work(db: Session, advisory_ids) -> set[int]:
    """Of these advisories, the ones with any client work: a client
    status decision (Affected / Not affected), an assignment, a recorded
    time (a client's or the advisory work), a note or a planned date.
    Ids only, no client values read."""
    ids = list(set(advisory_ids))
    if not ids:
        return set()

    found: set[int] = set()
    # Chunks keep the IN lists small.
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        statement = union(
            select(ClientCVETracking.advisory_id).where(
                ClientCVETracking.advisory_id.in_(chunk),
                (ClientCVETracking.is_affected.is_(True))
                # Not affected by hand; not the marks an analyst's Not
                # applicable set (not_applicable_clients.py).
                | (
                    ClientCVETracking.not_affected_at.is_not(None)
                    & ClientCVETracking.auto_not_affected.is_(False)
                ),
            ),
            select(ClientAssignment.advisory_id).where(ClientAssignment.advisory_id.in_(chunk)),
            select(ClientItemTime.advisory_id).where(ClientItemTime.advisory_id.in_(chunk)),
            select(ClientCVEVersionNote.advisory_id).where(ClientCVEVersionNote.advisory_id.in_(chunk)),
            select(PatchSchedule.advisory_id).where(PatchSchedule.advisory_id.in_(chunk)),
            select(PatchScheduleNote.advisory_id).where(PatchScheduleNote.advisory_id.in_(chunk)),
        )
        found.update(row[0] for row in db.execute(statement) if row[0] is not None)
    return found


def _current_statuses(db: Session, advisory_ids: list[int]) -> dict[int, str]:
    """id -> workflow status (no tracking row: NEW), for the advisories
    that exist."""
    statuses: dict[int, str] = {}
    for start in range(0, len(advisory_ids), 500):
        chunk = advisory_ids[start:start + 500]
        rows = db.execute(
            select(Advisory.id, AdvisoryTracking.status)
            .outerjoin(AdvisoryTracking, AdvisoryTracking.advisory_id == Advisory.id)
            .where(Advisory.id.in_(chunk))
        ).all()
        statuses.update({row[0]: row[1] or DEFAULT_STATUS for row in rows})
    return statuses


def plan_bulk_status(db: Session, advisory_ids, status: str) -> BulkPlan:
    if status not in BULK_STATUSES:
        raise BulkStatusError(
            "Status must be New, Reviewing, Applicable, Not applicable or Completed."
        )
    ids = sorted(set(advisory_ids))
    if not ids:
        raise BulkStatusError("No advisories selected.")
    if len(ids) > BULK_LIMIT:
        raise BulkStatusError(too_many_message(len(ids)), status_code=422)

    current = _current_statuses(db, ids)
    with_work = advisories_with_client_work(db, current)

    plan = BulkPlan(with_work=with_work)
    for advisory_id in ids:
        old = current.get(advisory_id)
        if old is None:
            continue  # gone since the list was shown
        if old == status:
            plan.unchanged.append(advisory_id)
        elif status in GUARDED_STATUSES and advisory_id in with_work:
            plan.skipped.append(advisory_id)
        else:
            plan.change.append((advisory_id, old))
    return plan


def _apply(
    db: Session,
    *,
    user: User,
    changes: list[tuple[int, str, str]],
) -> None:
    """Set each (id, old, new) (the trigger writes the history rows);
    then the automatic completion as for a single change (Applicable
    with every affected client Updated -> Completed, by "system")."""
    for advisory_id, _old, new in changes:
        set_advisory_status(db, advisory_id=advisory_id, status=new)
        # Not applicable: its clients without work become Not affected;
        # any other status puts those marks back (an undo too).
        after_analyst_status(db, advisory_id, new, user)
    db.flush()

    sync_advisory_completion(
        db,
        [advisory_id for advisory_id, _old, new in changes if new == "APPLICABLE"],
        reopen=False,
        complete_from=("APPLICABLE",),
    )


def apply_bulk_status(
    db: Session,
    *,
    user: User,
    advisory_ids,
    status: str,
    scope: str,
) -> tuple[AdvisoryBulkAction | None, BulkPlan]:
    """Change the advisories; one bulk action row + one audit entry.
    Returns (None, plan) when nothing was to change."""
    plan = plan_bulk_status(db, advisory_ids, status)

    if not plan.change:
        return None, plan

    action = AdvisoryBulkAction(
        user_id=user.id,
        username=user.username,
        target_status=status,
        changed_count=len(plan.change),
        skipped_count=len(plan.skipped),
        items=[
            AdvisoryBulkActionItem(
                advisory_id=advisory_id,
                old_status=old,
                new_status=status,
                had_client_work=advisory_id in plan.with_work,
            )
            for advisory_id, old in plan.change
        ],
    )
    db.add(action)

    _apply(
        db,
        user=user,
        changes=[(advisory_id, old, status) for advisory_id, old in plan.change],
    )
    db.flush()

    add_audit_log(
        db,
        user=user,
        action="BULK_STATUS_CHANGE",
        entity_type=AUDIT_ENTITY,
        entity_id=action.id,
        changes={
            "status": {"old": None, "new": status},
            "count": len(plan.change),
            "skipped": len(plan.skipped),
            "unchanged": len(plan.unchanged),
            "scope": scope,
        },
    )
    return action, plan


def undo_bulk_status(
    db: Session,
    *,
    user: User,
    action_id: int,
) -> tuple[AdvisoryBulkAction, int, list[int]]:
    """Set back what the action changed. Returns (the undo action,
    changed, skipped advisory ids)."""
    action = db.get(AdvisoryBulkAction, action_id, with_for_update=True)
    if action is None or action.undo_of_id is not None:
        raise BulkStatusError("Bulk change not found.", status_code=404)
    if action.user_id != user.id:
        raise BulkStatusError("Only the person who made a bulk change can undo it.", status_code=403)
    if action.undone_at is not None:
        raise BulkStatusError("This bulk change was already undone.", status_code=409)

    created = action.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) - created > timedelta(minutes=UNDO_MINUTES):
        raise BulkStatusError(
            f"Undo is possible for {UNDO_MINUTES} minutes after the change.", status_code=409
        )

    items = list(action.items)
    current = _current_statuses(db, [item.advisory_id for item in items])
    # Going back to New / Not applicable: work added since the change
    # would be hidden or reset.
    guarded = [
        item.advisory_id
        for item in items
        if item.old_status in GUARDED_STATUSES and not item.had_client_work
    ]
    with_work = advisories_with_client_work(db, guarded)

    changes: list[tuple[int, str, str]] = []
    skipped: list[int] = []
    for item in items:
        now_status = current.get(item.advisory_id)
        if now_status is None:
            continue
        # Changed since by someone (or completed automatically), or
        # client work added since: kept.
        if now_status != item.new_status or item.advisory_id in with_work:
            skipped.append(item.advisory_id)
            continue
        changes.append((item.advisory_id, now_status, item.old_status))

    undo = AdvisoryBulkAction(
        user_id=user.id,
        username=user.username,
        target_status=UNDO_STATUS,
        changed_count=len(changes),
        skipped_count=len(skipped),
        undo_of_id=action.id,
        items=[
            AdvisoryBulkActionItem(advisory_id=advisory_id, old_status=old, new_status=new)
            for advisory_id, old, new in changes
        ],
    )
    db.add(undo)
    action.undone_at = datetime.now(timezone.utc)

    _apply(db, user=user, changes=changes)
    db.flush()

    add_audit_log(
        db,
        user=user,
        action="BULK_STATUS_UNDO",
        entity_type=AUDIT_ENTITY,
        entity_id=undo.id,
        changes={
            "status": {"old": action.target_status, "new": "previous"},
            "count": len(changes),
            "skipped": len(skipped),
            "undo_of": action.id,
        },
    )
    return undo, len(changes), skipped
