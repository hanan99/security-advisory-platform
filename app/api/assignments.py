"""Assign, reassign and unassign client work (app/services/assignments.py).
Who and when come from the logged-in user; every change is audited."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.services.assignments import (
    AssignmentError,
    AssignmentNotFound,
    assign,
    unassign,
)

router = APIRouter(
    prefix="/api/assignments",
    tags=["assignments"],
    # Every route needs a logged-in user (declared on the router so a
    # route added later can't be left open by mistake).
    dependencies=[Depends(get_current_user)],
)


class AssignRequest(BaseModel):
    # Who does the work. No "assigned by": that is the session's user; a
    # value sent for it is ignored.
    assignee_id: int


def _run(db: Session, action):
    try:
        return action()
    except AssignmentNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AssignmentError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put(
    "/{advisory_id}/{client_id}/{stage}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def put_assignment(
    advisory_id: int,
    client_id: int,
    stage: str,
    request: AssignRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _run(db, lambda: assign(
        db, advisory_id=advisory_id, client_id=client_id, stage=stage,
        assignee_id=request.assignee_id, user=current_user,
    ))


@router.delete(
    "/{advisory_id}/{client_id}/{stage}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_assignment(
    advisory_id: int,
    client_id: int,
    stage: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _run(db, lambda: unassign(
        db, advisory_id=advisory_id, client_id=client_id, stage=stage, user=current_user,
    ))
