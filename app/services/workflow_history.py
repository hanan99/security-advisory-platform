"""Who made a workflow change, for the permanent workflow history.

The history itself (table workflow_history) is written by PostgreSQL
triggers (migration b9f3d7a2c6e4), in the same transaction as the
change: advisory status, client CVE status, recorded time, assignment
and planned date. Ids, statuses, minutes and dates only; never deleted
by the audit retention job. Client work data: the collector role has no
access.

The triggers learn who made the change from two transaction-local
settings that this module sets at the start of every transaction of a
session that has an actor:

- the logged-in user (app/api/auth.get_current_user), for API requests;
- "system", around automatic changes made by the app
  (advisory_completion) and by the run_as_service scripts.

Without an actor (e.g. psql by hand) the triggers record "db:<login>".
Changes made by another database trigger (auto-close, the bulk cleanup's
reopen, an account removal unassigning its work) are recorded as
"system" by the triggers themselves.
"""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import event, text
from sqlalchemy.orm import Session

from app.db.session import SessionLocal


SYSTEM = "system"

_INFO_KEY = "workflow_actor"

_SET_ACTOR = text(
    "SELECT set_config('secmon.actor_id', :actor_id, true),"
    " set_config('secmon.actor_name', :actor_name, true)"
)


def _apply(connection, actor: tuple[int | None, str] | None) -> None:
    if connection.dialect.name != "postgresql":
        return

    user_id, name = actor if actor is not None else (None, "")
    connection.execute(
        _SET_ACTOR,
        {
            "actor_id": "" if user_id is None else str(user_id),
            "actor_name": name,
        },
    )


@event.listens_for(SessionLocal, "after_begin")
def _set_actor_on_begin(session, transaction, connection) -> None:
    actor = session.info.get(_INFO_KEY)

    if actor is not None:
        _apply(connection, actor)


def set_actor(
    db: Session,
    *,
    user_id: int | None,
    name: str,
) -> None:
    """Record changes made through this session as by this user, from
    now on (the transaction already open included)."""
    db.info[_INFO_KEY] = (user_id, name)

    if db.in_transaction():
        _apply(db.connection(), db.info[_INFO_KEY])


def set_system_actor(db: Session) -> None:
    set_actor(db, user_id=None, name=SYSTEM)


@contextmanager
def system_actor(db: Session) -> Iterator[None]:
    """Changes flushed inside the block are recorded as "system"; the
    session's own actor is back afterwards. Pending changes are flushed
    first, so they keep their real author."""
    previous = db.info.get(_INFO_KEY)
    db.flush()
    set_system_actor(db)

    try:
        yield
        db.flush()
    finally:
        if previous is not None:
            set_actor(db, user_id=previous[0], name=previous[1])
        else:
            db.info.pop(_INFO_KEY, None)

            if db.in_transaction():
                _apply(db.connection(), None)
