"""
Notes per client + advisory + CVE (the unit of the client status;
app/db/models.ClientCVEVersionNote, migrations e4b7c2a9d5f1 and
a6d3f8b2c5e7). Shown as "Note" in the app: one free-text note.

The popup opens when the client's CVE is marked Affected (Skip saves
nothing); the small icon on the row opens it again, the note's first
characters on hover. A note is kept when the CVE is no longer Affected;
the pages only show it while it is.

Client data: the text is encrypted, never logged and never in the audit
log or workflow_history -- only that it changed (audit) and ids
(history, by a database trigger). CVE users only may change a note (the
write guard); everyone logged in can read it.
"""

from collections.abc import Iterable
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import CVE, Advisory, ClientCVETracking, ClientCVEVersionNote, User
from app.services.audit import add_audit_log
from app.services.client_cve_tracking import _get_related_cve, get_tracking

AUDIT_ENTITY = "CLIENT_CVE_VERSION_NOTE"

MAX_NOTE = 2000

SUMMARY_LENGTH = 60


class VersionNoteError(ValueError):
    """A request the API answers with 400."""


class VersionNoteNotFound(LookupError):
    """A request the API answers with 404."""


def summary(note: str | None) -> str:
    """The hover text: the note's first SUMMARY_LENGTH characters (on
    one line), "…" when there's more."""
    text = " ".join((note or "").split())
    if len(text) <= SUMMARY_LENGTH:
        return text
    return text[:SUMMARY_LENGTH].rstrip() + "…"


def note_summary(note: ClientCVEVersionNote) -> str:
    return summary(note.note)


def get_note(db: Session, *, client_id: int, advisory_id: int, cve_id: int) -> ClientCVEVersionNote | None:
    return db.scalar(
        select(ClientCVEVersionNote).where(
            ClientCVEVersionNote.client_id == client_id,
            ClientCVEVersionNote.advisory_id == advisory_id,
            ClientCVEVersionNote.cve_id == cve_id,
        )
    )


def summaries(
    db: Session,
    keys: Iterable[tuple[int, int, str]],
) -> dict[tuple[int, int, str], str]:
    """(client_id, advisory_id, CVE id "CVE-...") -> summary, for the
    keys that have a note; one query for a whole page."""
    keys = set(keys)
    if not keys:
        return {}
    rows = db.execute(
        select(ClientCVEVersionNote, CVE.cve_id)
        .join(CVE, CVE.id == ClientCVEVersionNote.cve_id)
        .where(
            ClientCVEVersionNote.client_id.in_({key[0] for key in keys}),
            ClientCVEVersionNote.advisory_id.in_({key[1] for key in keys}),
            CVE.cve_id.in_({key[2] for key in keys}),
        )
    ).all()
    found = {}
    for note, cve_identifier in rows:
        key = (note.client_id, note.advisory_id, cve_identifier)
        if key in keys:
            found[key] = note_summary(note)
    return found


def item_notes(
    db: Session,
    items: Iterable[tuple[int, int]],
) -> dict[tuple[int, int], dict[str, str]]:
    """Workflow / My Workspace: (client_id, advisory_id) -> {CVE id:
    summary ("" without a note)} for the item's CVEs marked Affected (the
    only ones with a note icon); two queries for a whole page."""
    items = set(items)
    if not items:
        return {}
    affected = db.execute(
        select(ClientCVETracking.client_id, ClientCVETracking.advisory_id, CVE.cve_id)
        .join(CVE, CVE.id == ClientCVETracking.cve_id)
        .where(
            ClientCVETracking.is_affected.is_(True),
            ClientCVETracking.client_id.in_({item[0] for item in items}),
            ClientCVETracking.advisory_id.in_({item[1] for item in items}),
        )
    ).all()
    keys = [tuple(row) for row in affected if (row[0], row[1]) in items]
    found = summaries(db, keys)
    result: dict[tuple[int, int], dict[str, str]] = {}
    for client_id, advisory_id, cve_identifier in keys:
        result.setdefault((client_id, advisory_id), {})[cve_identifier] = found.get(
            (client_id, advisory_id, cve_identifier), ""
        )
    return result


def affected_cves(db: Session, *, client_id: int, advisory_id: int) -> set[str]:
    """The CVE ids marked Affected for the client in the advisory."""
    return set(item_notes(db, [(client_id, advisory_id)]).get((client_id, advisory_id), {}))


def _clean(value: str | None, limit: int, label: str) -> str | None:
    value = (value or "").strip()
    if len(value) > limit:
        raise VersionNoteError(f"{label} is too long (at most {limit} characters)")
    return value or None


def resolve(db: Session, *, client_id: int, advisory_id: int, cve_identifier: str) -> tuple[Advisory, CVE]:
    """The advisory and CVE, when the CVE is in the advisory and the
    client has its vendor (VersionNoteNotFound otherwise)."""
    advisory = db.get(Advisory, advisory_id)
    if advisory is None:
        raise VersionNoteNotFound(f"Advisory {advisory_id} does not exist")
    try:
        cve = _get_related_cve(db, client_id=client_id, advisory_id=advisory_id, cve_identifier=cve_identifier)
    except ValueError as exc:
        raise VersionNoteNotFound(str(exc)) from exc
    return advisory, cve


def _audit(db, user, action, client_id, advisory_id, cve, changes) -> None:
    # Only that it changed: never the text.
    add_audit_log(
        db,
        user=user,
        action=action,
        entity_type=AUDIT_ENTITY,
        entity_id=f"{client_id}:{advisory_id}:{cve.cve_id}",
        changes=changes,
    )


def save_note(
    db: Session,
    *,
    client_id: int,
    advisory_id: int,
    cve_identifier: str,
    note: str | None,
    user: User,
) -> ClientCVEVersionNote | None:
    """Create or change the note; an empty note clears it (None). Only
    for a client marked Affected on this CVE of this advisory. The caller
    commits."""
    _advisory, cve = resolve(db, client_id=client_id, advisory_id=advisory_id, cve_identifier=cve_identifier)
    note = _clean(note, MAX_NOTE, "Note")

    if note is None:
        clear_note(db, client_id=client_id, advisory_id=advisory_id, cve_identifier=cve.cve_id, user=user)
        return None

    tracking = get_tracking(db, client_id=client_id, advisory_id=advisory_id, cve_id=cve.id)
    if tracking is None or not tracking.is_affected:
        raise VersionNoteError("Mark the client Affected for this CVE first")

    row = get_note(db, client_id=client_id, advisory_id=advisory_id, cve_id=cve.id)
    created = row is None
    if created:
        row = ClientCVEVersionNote(client_id=client_id, advisory_id=advisory_id, cve_id=cve.id)
        db.add(row)
    # Only set when it changed: the same text again would be new
    # ciphertext (and a history row).
    elif row.note == note:
        return row

    row.note = note
    row.updated_by_id = user.id
    row.updated_at = datetime.now(timezone.utc)
    db.flush()
    _audit(db, user, "CREATE" if created else "UPDATE", client_id, advisory_id, cve, {"note_changed": True})
    return row


def clear_note(
    db: Session,
    *,
    client_id: int,
    advisory_id: int,
    cve_identifier: str,
    user: User,
) -> bool:
    """Remove the note (False: there was none). The caller commits."""
    _advisory, cve = resolve(db, client_id=client_id, advisory_id=advisory_id, cve_identifier=cve_identifier)
    row = get_note(db, client_id=client_id, advisory_id=advisory_id, cve_id=cve.id)
    if row is None:
        return False
    db.delete(row)
    db.flush()
    _audit(db, user, "DELETE", client_id, advisory_id, cve, {"cleared": True})
    return True
