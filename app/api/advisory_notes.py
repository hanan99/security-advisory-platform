from datetime import datetime

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db.models import User
from app.db.session import get_db
from app.api.auth import get_current_user
from app.services.advisory_notes import (
    add_advisory_note,
    delete_advisory_note,
    list_advisory_notes,
    update_advisory_note,
)


router = APIRouter(
    prefix="/api/advisories",
    tags=["advisory-notes"],
    # Every route here returns or changes data, so all of them need a
    # logged-in user. Declared on the router rather than per route so a
    # route added later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)


class AdvisoryNoteCreate(BaseModel):
    # No author field: the server sets it from the logged-in user, so
    # nobody can write a note under someone else's name. A created_by
    # sent by an older dashboard is ignored (not an error), so the API
    # and the frontend can be deployed in either order.
    text: str = Field(
        min_length=1,
    )


class AdvisoryNoteUpdate(BaseModel):
    text: str = Field(
        min_length=1,
    )


class AdvisoryNoteResponse(BaseModel):
    id: int
    advisory_id: int
    text: str
    created_by: str
    created_at: datetime
    updated_at: datetime


def _to_response(
    note,
) -> AdvisoryNoteResponse:
    return AdvisoryNoteResponse(
        id=note.id,
        advisory_id=note.advisory_id,
        text=note.text,
        created_by=note.created_by,
        created_at=note.created_at,
        updated_at=note.updated_at,
    )


@router.get(
    "/{advisory_id}/notes",
    response_model=list[AdvisoryNoteResponse],
)
def get_advisory_notes(
    advisory_id: int,
    db: Session = Depends(get_db),
):
    try:
        notes = list_advisory_notes(
            db,
            advisory_id=advisory_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    return [
        _to_response(note)
        for note in notes
    ]


@router.post(
    "/{advisory_id}/notes",
    response_model=AdvisoryNoteResponse,
    status_code=201,
)
def create_advisory_note(
    advisory_id: int,
    request: AdvisoryNoteCreate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    try:
        note = add_advisory_note(
            db,
            advisory_id=advisory_id,
            text=request.text,
            created_by=current_user.username,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    return _to_response(note)


@router.put(
    "/{advisory_id}/notes/{note_id}",
    response_model=AdvisoryNoteResponse,
)
def edit_advisory_note(
    advisory_id: int,
    note_id: int,
    request: AdvisoryNoteUpdate,
    db: Session = Depends(get_db),
):
    try:
        note = update_advisory_note(
            db,
            advisory_id=advisory_id,
            note_id=note_id,
            text=request.text,
        )
    except ValueError as exc:
        message = str(exc)

        status_code = (
            404
            if "does not exist" in message
            else 400
        )

        raise HTTPException(
            status_code=status_code,
            detail=message,
        ) from exc

    return _to_response(note)


@router.delete(
    "/{advisory_id}/notes/{note_id}",
    status_code=204,
)
def remove_advisory_note(
    advisory_id: int,
    note_id: int,
    db: Session = Depends(get_db),
):
    try:
        delete_advisory_note(
            db,
            advisory_id=advisory_id,
            note_id=note_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc