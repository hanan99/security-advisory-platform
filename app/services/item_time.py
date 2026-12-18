"""
Remediation time (ClientItemTime): ONE per client + advisory, whatever
the number of CVEs (migration e6b2d9f4a8c1; one per client + advisory +
CVE before, their sums kept), plus each advisory's own "advisory work".

- A change that makes a client's CVEs Updated in an advisory needs the
  item's remediation time (more than 0) in the same request
  (time_spent: minutes). Without it, TimeSpentRequired: the route rolls
  everything back and answers 409 "time_spent_required" with the item
  (and its time so far, to pre-fill), and the dashboard asks. The same
  in every status path: per CVE (advisory page, client page) and per
  item (My Workspace, Workflow, Calendar). An older page may still send
  {CVE id: minutes}: the values are added up.
- "Analysis only" clients (app/services/contracts.py): no remediation
  time at all. Setting them Updated asks for none: instead a small
  confirmation, 409 "updated_confirm_required" (UpdatedConfirmRequired),
  answered by sending the change again with confirmed; a time sent for
  them is refused (400), and the pencil can only change the Done on.
- Leaving Updated keeps the time ("recorded earlier"); Updated again asks
  again and replaces it.
- Correction (set_time, the advisory page's pencil): an item that has a
  time or an Updated CVE.
- Advisory work (set_advisory_work): time on the advisory itself, not
  tied to one client (0 to 99h 59m), audited as ADVISORY_WORK_TIME. An
  advisory's total = its clients' times + this.
- Delivery on the Scheduled stage: when the person assigned on the
  item's Scheduled stage is a Delivery user, the time is optional. The
  first request (no time_spent) still gets the 409, so the popup opens
  (detail "time_optional": true); sent again with time_spent 0 (empty)
  it saves with no time; a time entered is saved as usual.
- "Done on" (app/services/item_done_on.py): the same request can carry
  the item's optional Done on date; the 409 says whether the popup
  offers it (no planned date) and the one entered earlier.
- Who and when come from the session. Every set / change is audited as
  CLIENT_ITEM_TIME ("<advisory id>:<client id>") with ids and minutes
  only (app/services/audit.py keeps nothing else for CLIENT_*). Older
  entries: CLIENT_CVE_TIME ("client:advisory:CVE").
- Entry is at most 99h 59m; a stored item time can be up to 999h 59m
  (several per-CVE times added up by the migration).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from app.db.models import (
    CVE, Advisory, Client, ClientAssignment, ClientCVETracking, ClientItemTime, ClientVendor, User,
)
from app.services.audit import add_audit_log
from app.services.contracts import client_is_analysis_only

AUDIT_ENTITY = "CLIENT_ITEM_TIME"
# Entries from before one time per item.
OLD_AUDIT_ENTITY = "CLIENT_CVE_TIME"
UPDATED = "UPDATED"
MIN_MINUTES = 1
MAX_MINUTES = 99 * 60 + 59
# What a stored item time may hold (the migration's sums).
MAX_STORED_MINUTES = 999 * 60 + 59
ANALYSIS_ONLY_MESSAGE = "This client's contract is Analysis only: no remediation time"


class TimeSpentError(ValueError):
    """A time that isn't valid (400)."""


class ItemTimeNotFound(LookupError):
    """No time to correct and the item has no Updated CVE (404)."""


class UpdatedConfirmRequired(Exception):
    """An Analysis only client's CVEs would become Updated (no time popup
    for them): the change needs a confirmation first (409
    "updated_confirm_required"; sent again with confirmed). items: the
    client + advisory and the CVEs becoming Updated."""

    def __init__(self, items: list[dict]):
        super().__init__("Mark as Updated?")
        self.items = items

    def detail(self) -> dict:
        return {"code": "updated_confirm_required", "message": str(self), "items": self.items}


class TimeSpentRequired(Exception):
    """A change makes a client's CVEs Updated and no time came with it
    (409). items: one entry, the client + advisory: {client_id,
    client_name, advisory_id, advisory_refs, cve_ids (the CVEs becoming
    Updated), minutes (the time recorded earlier, None: none)}."""

    def __init__(self, items: list[dict], done_on: dict | None = None, time_optional: bool = False):
        super().__init__("The remediation time is required to move to Updated")
        self.items = items
        # {"allowed": bool, "current": {...} | None} (item_done_on.popup_info).
        self.done_on = done_on or {"allowed": False, "current": None}
        # A Delivery user on the Scheduled stage: Save works with no time.
        self.time_optional = time_optional

    def detail(self) -> dict:
        return {"code": "time_spent_required", "message": str(self), "items": self.items,
                "done_on": self.done_on, "time_optional": self.time_optional}


def format_minutes(minutes: int | None) -> str:
    """"5h 40m", "2h", "45m"; "" for none."""
    if not minutes:
        return ""
    hours, rest = divmod(int(minutes), 60)
    if hours and rest:
        return f"{hours}h {rest}m"
    return f"{hours}h" if hours else f"{rest}m"


def check_minutes(minutes) -> int:
    if isinstance(minutes, bool) or not isinstance(minutes, int):
        raise TimeSpentError("The time spent must be a whole number of minutes")
    if not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise TimeSpentError("The time spent must be more than 0 and at most 99h 59m")
    return minutes


def parse_times(raw) -> int | None:
    """The remediation time that came with a status change, in minutes.
    None: no time_spent sent at all (the first request: the popup isn't
    open yet); 0: sent empty (no time). A dict ({CVE id: minutes}, an
    older page) is added up; null / 0 values count as none."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        total = 0
        for key, minutes in raw.items():
            if not str(key or "").strip():
                raise TimeSpentError("time_spent: CVE ids as keys")
            if minutes is None or (minutes == 0 and not isinstance(minutes, bool)):
                continue
            total += check_minutes(minutes)
        return check_minutes(total) if total else 0
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise TimeSpentError("time_spent: the remediation time in minutes")
    return check_minutes(raw) if raw else 0


def scheduled_by_delivery(db: Session, advisory_id: int, client_id: int) -> bool:
    """The person assigned on the item's Scheduled stage is a Delivery
    user: then the time is optional."""
    return db.scalar(
        select(User.role).join(ClientAssignment, ClientAssignment.assignee_id == User.id).where(
            ClientAssignment.advisory_id == advisory_id, ClientAssignment.client_id == client_id,
            ClientAssignment.stage == "update",
        )
    ) == "delivery"


def item_row(db: Session, advisory_id: int, client_id: int) -> ClientItemTime | None:
    """The item's remediation time (client + advisory)."""
    return db.scalar(
        select(ClientItemTime).where(
            ClientItemTime.advisory_id == advisory_id,
            ClientItemTime.client_id == client_id,
        )
    )


def record(db: Session, *, advisory_id: int, client_id: int, minutes: int, user: User) -> ClientItemTime:
    """Set or replace the item's remediation time (audited when it
    changes). Refused for an Analysis only client."""
    minutes = check_minutes(minutes)
    if client_is_analysis_only(db, client_id):
        raise TimeSpentError(ANALYSIS_ONLY_MESSAGE)
    row = item_row(db, advisory_id, client_id)
    old = row.minutes if row is not None else None
    if row is None:
        row = ClientItemTime(advisory_id=advisory_id, client_id=client_id, cve_id=None)
        db.add(row)
    row.minutes = minutes
    row.recorded_by_id = user.id
    row.recorded_by_name = user.username
    row.recorded_at = datetime.now(timezone.utc)
    if old != minutes:
        add_audit_log(
            db, user=user, action="CREATE" if old is None else "UPDATE", entity_type=AUDIT_ENTITY,
            entity_id=f"{advisory_id}:{client_id}",
            changes={"client_id": client_id, "advisory_id": advisory_id, "minutes": {"old": old, "new": minutes}},
        )
    db.flush()
    return row


def _statuses(db: Session, advisory_id: int, client_id: int, cve_ids: Iterable[int]) -> dict[int, str | None]:
    """CVE (database id) -> the client's status for it in the advisory,
    None unless affected."""
    cve_ids = list(cve_ids)
    result: dict[int, str | None] = {cve_id: None for cve_id in cve_ids}
    if not cve_ids:
        return result
    for cve_id, affected, status in db.execute(
        select(ClientCVETracking.cve_id, ClientCVETracking.is_affected, ClientCVETracking.status)
        .where(
            ClientCVETracking.client_id == client_id,
            ClientCVETracking.advisory_id == advisory_id,
            ClientCVETracking.cve_id.in_(cve_ids),
        )
    ):
        result[cve_id] = status if affected else None
    return result


def has_updated(db: Session, advisory_id: int, client_id: int) -> bool:
    """The item has at least one Updated CVE."""
    return db.scalar(
        select(ClientCVETracking.id).where(
            ClientCVETracking.client_id == client_id, ClientCVETracking.advisory_id == advisory_id,
            ClientCVETracking.is_affected.is_(True), ClientCVETracking.status == UPDATED,
        ).limit(1)
    ) is not None


def snapshot(db: Session, advisory_id: int, client_id: int, cve_ids: Iterable[int]) -> dict[int, str | None]:
    """The client's status of these CVEs (database ids) in the advisory
    before a change."""
    return _statuses(db, advisory_id, client_id, cve_ids)


def apply_status_change(
    db: Session, *, advisory_id: int, client_id: int, before: dict[int, str | None],
    times: int | None, user: User, done_on=None, confirmed: bool = False,
) -> list[int]:
    """After a status change has been applied (not committed): when it
    made client CVEs of the advisory Updated, the item gets the time sent
    (times: minutes; None: not sent; 0: sent empty) -- TimeSpentRequired
    without one, unless a Delivery user is on the Scheduled stage and
    time_spent was sent. Analysis only clients: no time asked for, a time
    sent is refused (TimeSpentError). done_on (item_done_on.parse: None =
    not sent) is saved with it; the item's Done on is tidied either way.
    Returns the CVEs that became Updated (database ids)."""
    from app.services import item_done_on

    if not before:
        return []
    times_sent = times is not None
    db.flush()
    after = _statuses(db, advisory_id, client_id, before)
    newly = sorted(c for c, status in after.items() if status == UPDATED and before.get(c) != UPDATED)
    if newly:
        if client_is_analysis_only(db, client_id):
            if times:
                raise TimeSpentError(ANALYSIS_ONLY_MESSAGE)
            # No time popup for them: a small "Mark as Updated?" first (the
            # same everywhere; the request sent again with confirmed).
            if not confirmed:
                cves = list(db.scalars(select(CVE).where(CVE.id.in_(newly)).order_by(CVE.cve_id)))
                items = _required_items(db, advisory_id, client_id, cves)
                for item in items:
                    item.pop("minutes", None)
                raise UpdatedConfirmRequired(items)
        elif times:
            record(db, advisory_id=advisory_id, client_id=client_id, minutes=times, user=user)
        else:
            # The time is required (a Delivery user on the Scheduled stage:
            # optional, once the popup has been answered).
            optional = scheduled_by_delivery(db, advisory_id, client_id)
            if not (optional and times_sent):
                cves = list(db.scalars(select(CVE).where(CVE.id.in_(newly)).order_by(CVE.cve_id)))
                raise TimeSpentRequired(_required_items(db, advisory_id, client_id, cves),
                                        item_done_on.popup_info(db, advisory_id, client_id), time_optional=optional)
    item_done_on.apply_status_change(db, advisory_id=advisory_id, client_id=client_id, value=done_on,
                                     newly_updated=newly, user=user)
    return newly


def _required_items(db: Session, advisory_id: int, client_id: int, cves: list[CVE]) -> list[dict]:
    """The 409's one item: the client + advisory, the CVEs becoming
    Updated, and its time so far."""
    client = db.get(Client, client_id)
    advisory = db.get(Advisory, advisory_id)
    row = item_row(db, advisory_id, client_id)
    return [{
        "client_id": client_id,
        "client_name": (client.name if client else None) or f"Client {client_id}",
        "advisory_id": advisory_id,
        "advisory_refs": [advisory.advisory_id] if advisory is not None else [],
        "cve_ids": [cve.cve_id for cve in cves],
        "minutes": row.minutes if row is not None else None,
    }]


def set_time(
    db: Session, *, advisory_id: int, client_id: int, minutes: int | None, user: User, done_on=None,
) -> ClientItemTime | None:
    """The pencil next to a client's time in an advisory: correct the
    item's remediation time, or add one to an item with an Updated CVE
    and none. minutes None: only the Done on (Analysis only clients have
    no time: theirs must be None). done_on (item_done_on.parse; None:
    unchanged) changes or removes the item's Done on at the same time
    (DoneOnError: nothing saved). Commits."""
    from app.services import item_done_on

    analysis_only = client_is_analysis_only(db, client_id)
    if minutes is not None and analysis_only:
        raise TimeSpentError(ANALYSIS_ONLY_MESSAGE)
    if minutes is None and done_on is None:
        raise TimeSpentError("Send the remediation time or the Done on")
    if minutes is not None:
        minutes = check_minutes(minutes)
    row = item_row(db, advisory_id, client_id)
    if not has_updated(db, advisory_id, client_id) and (row is None or minutes is None):
        raise ItemTimeNotFound("Only an item with an Updated CVE, or with a recorded time, can have its time set")
    if minutes is not None:
        row = record(db, advisory_id=advisory_id, client_id=client_id, minutes=minutes, user=user)
    if done_on is not None:
        item_done_on.save(db, advisory_id=advisory_id, client_id=client_id, value=done_on, user=user)
    db.commit()
    return row


@dataclass
class ItemTime:
    client_id: int
    row: ClientItemTime
    # The item has an Updated CVE now (else: "recorded earlier").
    updated: bool


def times_for_advisory(db: Session, advisory: Advisory) -> list[ItemTime]:
    """The advisory's recorded client times (clients that have its
    vendor: its "potentially affected clients"), each with whether the
    item has an Updated CVE now."""
    rows = list(db.scalars(
        select(ClientItemTime)
        .join(ClientVendor, and_(ClientVendor.client_id == ClientItemTime.client_id,
                                 ClientVendor.vendor_id == advisory.vendor_id))
        .where(ClientItemTime.advisory_id == advisory.id, ClientItemTime.client_id.is_not(None))
    ))
    updated = set(db.scalars(
        select(ClientCVETracking.client_id).where(
            ClientCVETracking.advisory_id == advisory.id, ClientCVETracking.is_affected.is_(True),
            ClientCVETracking.status == UPDATED,
        ).distinct()
    ))
    return [ItemTime(client_id=row.client_id, row=row, updated=row.client_id in updated) for row in rows]


# ------------------------------------------------------------------
# Advisory work: time on the advisory itself, not tied to one client
# (e.g. analysis); the row with client_id NULL. Part of the total.
# ------------------------------------------------------------------

ADVISORY_WORK_ENTITY = "ADVISORY_WORK_TIME"


def advisory_work(db: Session, advisory_id: int) -> ClientItemTime | None:
    return db.scalar(select(ClientItemTime).where(
        ClientItemTime.advisory_id == advisory_id,
        ClientItemTime.client_id.is_(None),
    ))


def set_advisory_work(db: Session, *, advisory_id: int, minutes, user: User) -> ClientItemTime:
    """The pencil next to "Time spent": 0 to 99h 59m. Who and when from
    the session; audited (advisory id and minutes). Commits."""
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 0 <= minutes <= MAX_MINUTES:
        raise TimeSpentError("The advisory work time must be 0 to 99h 59m")
    row = advisory_work(db, advisory_id)
    old = row.minutes if row is not None else None
    if row is None:
        row = ClientItemTime(advisory_id=advisory_id, client_id=None, cve_id=None)
        db.add(row)
    row.minutes = minutes
    row.recorded_by_id = user.id
    row.recorded_by_name = user.username
    row.recorded_at = datetime.now(timezone.utc)
    if old != minutes:
        add_audit_log(
            db, user=user, action="CREATE" if old is None else "UPDATE", entity_type=ADVISORY_WORK_ENTITY,
            entity_id=advisory_id,
            changes={"advisory_id": advisory_id, "minutes": {"old": old, "new": minutes}},
        )
    db.commit()
    return row
