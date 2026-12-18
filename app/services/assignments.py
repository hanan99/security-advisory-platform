"""
Who works on which client for which advisory (ClientAssignment), per
stage: "review" (checking the client) and "update" (installing the
update).

- any logged-in user can assign anyone (themselves included), reassign
  or unassign -- except a Control room user, who can never be assigned
  (app/services/roles.py; a direct request gets 400); who did it and when always come from the session (the API
  passes the logged-in user), never from the request
- only clients on the advisory's "potentially affected" list (clients
  with the advisory's vendor) can be assigned -- not only those already
  marked affected, so someone can be sent to check a client
- every change is in the audit log as CLIENT_ASSIGNMENT with ids and the
  stage only (F4: app/services/audit.py keeps nothing else for CLIENT_*)
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from app.db.models import (
    ASSIGNMENT_STAGES,
    Advisory,
    Client,
    ClientAssignment,
    ClientVendor,
    User,
)
from app.services.audit import add_audit_log
from app.services.roles import is_assignable
from app.services.workflow import WorkflowFilters, count_items

AUDIT_ENTITY = "CLIENT_ASSIGNMENT"


class AssignmentError(ValueError):
    """A request the API answers with 400."""


class AssignmentNotFound(LookupError):
    """A request the API answers with 404."""


def _check_stage(stage: str) -> None:
    if stage not in ASSIGNMENT_STAGES:
        raise AssignmentError(
            f"Stage must be one of {', '.join(ASSIGNMENT_STAGES)}"
        )


def _check_potential_client(db: Session, advisory_id: int, client_id: int) -> None:
    advisory = db.get(Advisory, advisory_id)
    if advisory is None:
        raise AssignmentNotFound(f"Advisory {advisory_id} does not exist")
    link = db.get(ClientVendor, (client_id, advisory.vendor_id))
    if link is None or db.get(Client, client_id) is None:
        # The same answer whether the client doesn't exist or just
        # doesn't have this vendor.
        raise AssignmentNotFound(
            f"Client {client_id} is not a potentially affected client of advisory {advisory_id}"
        )


def _row(db: Session, advisory_id: int, client_id: int, stage: str) -> ClientAssignment | None:
    return db.scalar(
        select(ClientAssignment).where(
            ClientAssignment.advisory_id == advisory_id,
            ClientAssignment.client_id == client_id,
            ClientAssignment.stage == stage,
        )
    )


def _audit(db, user, action, advisory_id, client_id, stage, old, new) -> None:
    add_audit_log(
        db,
        user=user,
        action=action,
        entity_type=AUDIT_ENTITY,
        entity_id=f"{advisory_id}:{client_id}:{stage}",
        changes={
            "advisory_id": advisory_id,
            "client_id": client_id,
            "stage": stage,
            "assignee_id": {"old": old, "new": new},
        },
    )


def assign(
    db: Session,
    *,
    advisory_id: int,
    client_id: int,
    stage: str,
    assignee_id: int,
    user: User,
) -> ClientAssignment:
    """Assign (or reassign) the stage to assignee_id; `user` is the one
    doing it."""
    _check_stage(stage)
    _check_potential_client(db, advisory_id, client_id)
    assignee = db.get(User, assignee_id)
    if assignee is None or not assignee.is_active or not is_assignable(assignee):
        raise AssignmentError(f"User {assignee_id} can't be assigned")

    row = _row(db, advisory_id, client_id, stage)
    old = row.assignee_id if row is not None else None
    if row is not None and old == assignee_id:
        return row  # nothing changes

    if row is None:
        row = ClientAssignment(advisory_id=advisory_id, client_id=client_id, stage=stage)
        db.add(row)
    row.assignee_id = assignee_id
    row.assigned_by_id = user.id
    row.assigned_at = datetime.now().astimezone()
    db.flush()
    _audit(db, user, "ASSIGN" if old is None else "REASSIGN", advisory_id, client_id, stage, old, assignee_id)
    db.commit()
    db.refresh(row)
    return row


def unassign(
    db: Session,
    *,
    advisory_id: int,
    client_id: int,
    stage: str,
    user: User,
) -> None:
    _check_stage(stage)
    _check_potential_client(db, advisory_id, client_id)
    row = _row(db, advisory_id, client_id, stage)
    if row is None:
        raise AssignmentNotFound("Nobody is assigned to this stage")
    old = row.assignee_id
    db.delete(row)
    db.flush()
    _audit(db, user, "UNASSIGN", advisory_id, client_id, stage, old, None)
    db.commit()


def open_assignment_count(db: Session, user: User) -> int:
    """The open items (Not checked, Reviewing, Scheduled) the user is
    assigned to on either stage: the Workflow page with that person and
    "Open (not done)"."""
    items, _ = count_items(db, WorkflowFilters(employee=user.id, statuses=["OPEN"]), user)
    return items


@dataclass
class StageAssignment:
    assignee_id: int | None
    assignee: str | None
    assigned_by: str | None
    assigned_at: datetime | None


def assignments_for(
    db: Session,
    pairs: set[tuple[int, int]],
) -> dict[tuple[int, int], dict[str, StageAssignment]]:
    """{(advisory_id, client_id): {stage: StageAssignment}} for the
    pairs that have any. A deleted assigner shows as "former user"."""
    if not pairs:
        return {}
    rows = db.execute(
        select(ClientAssignment)
        .where(tuple_(ClientAssignment.advisory_id, ClientAssignment.client_id).in_(list(pairs)))
    ).scalars().all()
    names = _user_names(db, {r.assignee_id for r in rows} | {r.assigned_by_id for r in rows})
    result: dict[tuple[int, int], dict[str, StageAssignment]] = {}
    for r in rows:
        result.setdefault((r.advisory_id, r.client_id), {})[r.stage] = StageAssignment(
            assignee_id=r.assignee_id,
            assignee=names.get(r.assignee_id),
            assigned_by=names.get(r.assigned_by_id, "former user"),
            assigned_at=r.assigned_at,
        )
    return result


def _user_names(db: Session, ids: set[int | None]) -> dict[int, str]:
    ids = {i for i in ids if i is not None}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.username).where(User.id.in_(ids))).all())
