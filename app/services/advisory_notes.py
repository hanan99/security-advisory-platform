"""
add_advisory_note()
→ validate advisory exists
→ validate author (the API passes the logged-in user's name)
→ reject empty notes
→ save note

list_advisory_notes()
→ return the complete note history
→ oldest → newest

update_advisory_note()
→ validate advisory and note
→ reject empty note text
→ update existing note (the author stays the original one)

delete_advisory_note()
→ validate advisory and note
→ delete existing note
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Advisory,
    AdvisoryNote,
)


def add_advisory_note(
    db: Session,
    *,
    advisory_id: int,
    text: str,
    created_by: str,
) -> AdvisoryNote:
    text = text.strip()
    created_by = created_by.strip()

    if not text:
        raise ValueError(
            "Note text cannot be empty"
        )

    if not created_by:
        raise ValueError(
            "Note author cannot be empty"
        )

    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    note = AdvisoryNote(
        advisory=advisory,
        text=text,
        created_by=created_by,
    )

    db.add(note)
    db.commit()
    db.refresh(note)

    return note


def list_advisory_notes(
    db: Session,
    *,
    advisory_id: int,
) -> list[AdvisoryNote]:
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    statement = (
        select(AdvisoryNote)
        .where(
            AdvisoryNote.advisory_id
            == advisory_id
        )
        .order_by(
            AdvisoryNote.created_at.asc(),
            AdvisoryNote.id.asc(),
        )
    )

    return list(
        db.scalars(statement).all()
    )


def update_advisory_note(
    db: Session,
    *,
    advisory_id: int,
    note_id: int,
    text: str,
) -> AdvisoryNote:
    text = text.strip()

    if not text:
        raise ValueError(
            "Note text cannot be empty"
        )

    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    note = db.scalar(
        select(AdvisoryNote).where(
            AdvisoryNote.id == note_id,
            AdvisoryNote.advisory_id
            == advisory_id,
        )
    )

    if note is None:
        raise ValueError(
            (
                f"Note {note_id} does not exist "
                f"for advisory {advisory_id}"
            )
        )

    note.text = text

    db.commit()
    db.refresh(note)

    return note


def delete_advisory_note(
    db: Session,
    *,
    advisory_id: int,
    note_id: int,
) -> None:
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise ValueError(
            f"Advisory {advisory_id} does not exist"
        )

    note = db.scalar(
        select(AdvisoryNote).where(
            AdvisoryNote.id == note_id,
            AdvisoryNote.advisory_id
            == advisory_id,
        )
    )

    if note is None:
        raise ValueError(
            (
                f"Note {note_id} does not exist "
                f"for advisory {advisory_id}"
            )
        )

    db.delete(note)
    db.commit()