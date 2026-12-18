"""
Patch scheduling (TRIAL; docs/patch-calendar-trial.md): a planned date
per client item (advisory + client), and notes on it.

Switched by PATCH_CALENDAR_ENABLED (default off). When off, nothing here
runs: the status routes skip apply_status_change and every
/api/patch-schedule route answers 404.

When on, the date belongs to the whole item (advisory + client) from
its FIRST Scheduled CVE on -- not from when the item status (the lowest
among its CVEs) becomes Scheduled. A change that sets the item's first
CVE to Scheduled must carry the planned date (PlannedDateRequired
otherwise: the route rolls everything back and answers 409, the
dashboard opens the scheduling dialog), so a Scheduled CVE never gets
saved without a date; later CVEs set to Scheduled reuse it. Updated
keeps the date; it's removed once no CVE of the item is Scheduled or
Updated.

"Cancel schedule" (cancel_schedule) removes the date and moves the item
back to Reviewing in one step; the item's notes stay. The client status
is per client + advisory + CVE, so it changes only that advisory's item:
items of other advisories sharing a CVE keep their status and date.

Every set / change / removal is audited as CLIENT_PATCH_SCHEDULE with
ids and dates only (F4; a cancel also with "cancelled"); a note as
CLIENT_PATCH_SCHEDULE_NOTE with ids only. Times are entered and shown in Europe/Rome time, stored in UTC.

A planned date is a day and one or more of five fixed slots (SLOTS: four
2-hour ones and the 12:30-14:00 "Lunch break", migration 9c4f1e7a2b8d;
the four 2-hour ones = "whole day", stored as 15 with or without the
lunch slot), stored exactly as chosen in `slots` (non-adjacent ones
too), with starts_at / ends_at = the first slot's
start and the last one's end (day filters, order and overdue use those).
Rows from before the slots (migration f3b8d2a6c9e1) have slots NULL and
keep their start / end time.
"""

import os
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from typing import Iterable
from zoneinfo import ZoneInfo

from sqlalchemy import and_, func, or_, select, tuple_
from sqlalchemy.orm import Session, aliased

from app.db.models import (
    CVE,
    Advisory,
    AdvisoryCVE,
    Client,
    ClientAssignment,
    ClientCVETracking,
    ClientItemDoneOn,
    ClientItemTime,
    ClientVendor,
    PatchSchedule,
    PatchScheduleNote,
    User,
    Vendor,
    WorkflowHistory,
)
from app.services.audit import add_audit_log

ENABLED_ENV = "PATCH_CALENDAR_ENABLED"
LOCAL_TZ = ZoneInfo("Europe/Rome")

AUDIT_ENTITY = "CLIENT_PATCH_SCHEDULE"
NOTE_AUDIT_ENTITY = "CLIENT_PATCH_SCHEDULE_NOTE"

SCHEDULED = "SCHEDULED"
UPDATED = "UPDATED"
# Item statuses that show a planned date (Updated keeps it as a record).
DATED_STATUSES = (SCHEDULED, UPDATED)
# The Calendar's status filter: Scheduled (not overdue), Updated, Overdue
# (Scheduled, planned day passed).
OVERDUE = "OVERDUE"
EVENT_STATUS_FILTERS = (SCHEDULED, UPDATED, OVERDUE)

NOTE_MAX = 200
EVENT_NOTE_MAX = 2000

# The fixed slots (Europe/Rome), in day order: bit, start, end. A
# schedule's `slots` is the sum of its slots' bits. The Lunch break got
# the next free bit (16; migration 9c4f1e7a2b8d).
SLOTS = ((1, "08:30", "10:30"), (2, "10:30", "12:30"), (16, "12:30", "14:00"), (4, "14:00", "16:00"),
         (8, "16:00", "18:00"))
SLOT_BITS = {start: bit for bit, start, _ in SLOTS}
LUNCH_BIT = 16
LUNCH_LABEL = "Lunch break"
# The four 2-hour slots, 08:30-18:00 (the lunch slot is inside it).
WHOLE_DAY = 15


def enabled() -> bool:
    return os.environ.get(ENABLED_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


class PlannedDateError(Exception):
    """The planned date given is not valid (400)."""


class ScheduleNotFound(Exception):
    """No such item / schedule (404)."""


class PlannedDateRequired(Exception):
    """A change makes items Scheduled and no planned date came with it
    (409). advisory_ids: the items' advisories; current: their planned
    dates so far (advisory id -> ISO start), for the dialog."""

    def __init__(self, advisory_ids: list[int], current: dict[int, str]):
        super().__init__("A planned date is required to move to Scheduled")
        self.advisory_ids = advisory_ids
        self.current = current

    def detail(self) -> dict:
        return {
            "code": "planned_date_required",
            "message": str(self),
            "advisory_ids": self.advisory_ids,
            "current": {str(k): v for k, v in self.current.items()},
        }


@dataclass
class Planned:
    starts_at: datetime
    ends_at: datetime | None
    note: str | None
    # The chosen slots (SLOTS bits); None only for rows from before them.
    slots: int | None = None


def slot_codes(slots: int | None) -> list[str]:
    """The slots' start times ("08:30", ...), in day order; [] for none."""
    return [start for bit, start, _ in SLOTS if slots and slots & bit]


def when_label(starts_at: datetime | None, ends_at: datetime | None, slots: int | None) -> str:
    """"30-10-2026 08:30–10:30, 14:00–16:00" / "30-10-2026 whole day";
    a row from before the slots: "30-10-2026 09:30" (Europe/Rome)."""
    if starts_at is None:
        return ""
    day = as_utc(starts_at).astimezone(LOCAL_TZ).strftime("%d-%m-%Y")
    if not slots:
        return as_utc(starts_at).astimezone(LOCAL_TZ).strftime("%d-%m-%Y %H:%M")
    if slots == WHOLE_DAY:
        return f"{day} whole day"
    return f"{day} " + ", ".join(
        f"{start}–{end}" + (f" ({LUNCH_LABEL})" if bit == LUNCH_BIT else "")
        for bit, start, end in SLOTS if slots & bit
    )


# ------------------------------------------------------------------
# Times
# ------------------------------------------------------------------

def as_utc(value: datetime | None) -> datetime | None:
    """A stored time as aware UTC (SQLite, in tests, gives naive UTC)."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def local_today(now: datetime | None = None) -> date:
    return (now or datetime.now(timezone.utc)).astimezone(LOCAL_TZ).date()


def local_date(value: datetime) -> date:
    return as_utc(value).astimezone(LOCAL_TZ).date()


def _parse_hhmm(value: str, label: str) -> time:
    try:
        hour, minute = (int(part) for part in str(value).strip().split(":"))
        return time(hour, minute)
    except (TypeError, ValueError):
        raise PlannedDateError(f"{label} must be HH:MM") from None


def parse_planned(
    day: str | date,
    slots: Iterable[str] | None,
    note: str | None = None,
    *,
    now: datetime | None = None,
) -> Planned:
    """A planned date from what the dialog sends (Europe/Rome): the day
    and the chosen slots by their start time ("08:30", "14:00", ...; at
    least one). Not in the past: a day before today, or a slot of today
    that is already over, is refused (one in progress can be chosen)."""
    try:
        day = day if isinstance(day, date) else date.fromisoformat(str(day).strip())
    except ValueError:
        raise PlannedDateError("Date must be YYYY-MM-DD") from None
    chosen = 0
    for code in slots or ():
        bit = SLOT_BITS.get(str(code).strip())
        if bit is None:
            raise PlannedDateError("Unknown time slot")
        chosen |= bit
    if not chosen:
        raise PlannedDateError("Choose at least one time slot")
    # The four 2-hour slots are the whole day, lunch included: always 15.
    if chosen & WHOLE_DAY == WHOLE_DAY:
        chosen = WHOLE_DAY

    now_local = (now or datetime.now(timezone.utc)).astimezone(LOCAL_TZ)
    if day < now_local.date():
        raise PlannedDateError("The planned date can't be in the past")
    picked = [(start, end) for bit, start, end in SLOTS if chosen & bit]
    for _, end in picked:
        if datetime.combine(day, _parse_hhmm(end, "Slot"), tzinfo=LOCAL_TZ) <= now_local:
            raise PlannedDateError("A time slot that is already over can't be chosen")

    note = (note or "").strip() or None
    if note is not None and len(note) > NOTE_MAX:
        raise PlannedDateError(f"Note must be at most {NOTE_MAX} characters")
    starts_local = datetime.combine(day, _parse_hhmm(picked[0][0], "Slot"), tzinfo=LOCAL_TZ)
    ends_local = datetime.combine(day, _parse_hhmm(picked[-1][1], "Slot"), tzinfo=LOCAL_TZ)
    return Planned(
        starts_at=starts_local.astimezone(timezone.utc),
        ends_at=ends_local.astimezone(timezone.utc),
        note=note,
        slots=chosen,
    )


def _iso(value: datetime | None) -> str | None:
    return as_utc(value).isoformat() if value is not None else None


# ------------------------------------------------------------------
# Item statuses (the same rule as app/services/workflow.py: the lowest
# status among the client's affected CVEs of the advisory)
# ------------------------------------------------------------------

_RANK = {"REVIEWING": 0, SCHEDULED: 1, UPDATED: 2}
_BY_RANK = {rank: status for status, rank in _RANK.items()}


def _tracking_rows(db: Session, pairs: list[tuple[int, int]]):
    """(advisory id, client id, CVE id, is_affected, status) of these
    items' CVEs; only clients that have the advisory's vendor."""
    return db.execute(
        select(
            AdvisoryCVE.advisory_id,
            ClientCVETracking.client_id,
            ClientCVETracking.cve_id,
            ClientCVETracking.is_affected,
            ClientCVETracking.status,
        )
        .join(
            ClientCVETracking,
            and_(
                ClientCVETracking.cve_id == AdvisoryCVE.cve_id,
                ClientCVETracking.advisory_id == AdvisoryCVE.advisory_id,
            ),
        )
        .join(Advisory, Advisory.id == AdvisoryCVE.advisory_id)
        .join(
            ClientVendor,
            and_(
                ClientVendor.client_id == ClientCVETracking.client_id,
                ClientVendor.vendor_id == Advisory.vendor_id,
            ),
        )
        .where(tuple_(AdvisoryCVE.advisory_id, ClientCVETracking.client_id).in_(pairs))
    ).all()


def item_statuses(db: Session, pairs: Iterable[tuple[int, int]]) -> dict[tuple[int, int], str]:
    """(advisory id, client id) -> REVIEWING / SCHEDULED / UPDATED /
    NOT_AFFECTED / NOT_CHECKED. A pair whose client doesn't have the
    advisory's vendor is NOT_CHECKED (not an item)."""
    pairs = list(set(pairs))
    result = {pair: "NOT_CHECKED" for pair in pairs}
    if not pairs:
        return result
    ranks: dict[tuple[int, int], int | None] = {}
    for advisory_id, client_id, _, is_affected, status in _tracking_rows(db, pairs):
        pair = (advisory_id, client_id)
        rank = _RANK.get(status) if is_affected else None
        current = ranks.get(pair)
        if rank is not None and (current is None or rank < current):
            ranks[pair] = rank
        else:
            ranks.setdefault(pair, current)
    for pair, rank in ranks.items():
        result[pair] = _BY_RANK[rank] if rank is not None else "NOT_AFFECTED"
    return result


@dataclass(frozen=True)
class ScheduleState:
    """An item as the planned date sees it. state: SCHEDULED (at least
    one affected CVE Scheduled), UPDATED (none Scheduled, at least one
    Updated) or None (no date belongs to it). scheduled: the database
    ids of its Scheduled CVEs."""
    state: str | None
    scheduled: frozenset[int] = frozenset()


def schedule_states(db: Session, pairs: Iterable[tuple[int, int]]) -> dict[tuple[int, int], ScheduleState]:
    """(advisory id, client id) -> ScheduleState. The date belongs to the
    whole item from its first Scheduled CVE on, so this is not the item
    status (item_statuses: the lowest one among its CVEs)."""
    pairs = list(set(pairs))
    if not pairs:
        return {}
    scheduled: dict[tuple[int, int], set[int]] = {pair: set() for pair in pairs}
    updated: set[tuple[int, int]] = set()
    for advisory_id, client_id, cve_id, is_affected, status in _tracking_rows(db, pairs):
        if not is_affected:
            continue
        if status == SCHEDULED:
            scheduled[(advisory_id, client_id)].add(cve_id)
        elif status == UPDATED:
            updated.add((advisory_id, client_id))
    return {
        pair: ScheduleState(SCHEDULED if cves else UPDATED if pair in updated else None, frozenset(cves))
        for pair, cves in scheduled.items()
    }


def _state(db: Session, advisory_id: int, client_id: int) -> str | None:
    return schedule_states(db, [(advisory_id, client_id)])[(advisory_id, client_id)].state


def snapshot(db: Session, client_id: int, advisory_ids: Iterable[int]) -> dict[int, ScheduleState]:
    """The items before a change (advisory id -> ScheduleState)."""
    states = schedule_states(db, [(a, client_id) for a in advisory_ids])
    return {a: state for (a, _), state in states.items()}


# ------------------------------------------------------------------
# Writing
# ------------------------------------------------------------------

def _row(db: Session, advisory_id: int, client_id: int) -> PatchSchedule | None:
    return db.scalar(
        select(PatchSchedule).where(
            PatchSchedule.advisory_id == advisory_id,
            PatchSchedule.client_id == client_id,
        )
    )


def set_schedule(db: Session, *, advisory_id: int, client_id: int, planned: Planned, user: User) -> PatchSchedule:
    """Create or change an item's planned date (audited)."""
    row = _row(db, advisory_id, client_id)
    if row is None:
        row = PatchSchedule(advisory_id=advisory_id, client_id=client_id,
                            starts_at=planned.starts_at, ends_at=planned.ends_at, slots=planned.slots,
                            set_by_id=user.id, set_at=datetime.now(timezone.utc))
        row.note = planned.note
        db.add(row)
        add_audit_log(db, user=user, action="CREATE", entity_type=AUDIT_ENTITY,
                      entity_id=f"{advisory_id}:{client_id}",
                      changes={"starts_at": {"old": None, "new": _iso(planned.starts_at)},
                               "ends_at": {"old": None, "new": _iso(planned.ends_at)},
                               "slots": {"old": None, "new": slot_codes(planned.slots)},
                               "note_changed": planned.note is not None})
        db.flush()
        return row

    changes = {}
    if as_utc(row.starts_at) != planned.starts_at:
        changes["starts_at"] = {"old": _iso(row.starts_at), "new": _iso(planned.starts_at)}
    if as_utc(row.ends_at) != planned.ends_at:
        changes["ends_at"] = {"old": _iso(row.ends_at), "new": _iso(planned.ends_at)}
    if row.slots != planned.slots:
        changes["slots"] = {"old": slot_codes(row.slots) or None, "new": slot_codes(planned.slots)}
    if (row.note or None) != planned.note:
        changes["note_changed"] = True
        row.note = planned.note
    if changes:
        row.starts_at, row.ends_at, row.slots = planned.starts_at, planned.ends_at, planned.slots
        row.set_by_id, row.set_at = user.id, datetime.now(timezone.utc)
        add_audit_log(db, user=user, action="UPDATE", entity_type=AUDIT_ENTITY,
                      entity_id=f"{advisory_id}:{client_id}", changes=changes)
        db.flush()
    return row


def clear_schedule(db: Session, *, advisory_id: int, client_id: int, status: str, user: User) -> bool:
    """Remove an item's planned date (it left Scheduled other than to
    Updated); audited with the dates and the new status."""
    row = _row(db, advisory_id, client_id)
    if row is None:
        return False
    add_audit_log(db, user=user, action="DELETE", entity_type=AUDIT_ENTITY,
                  entity_id=f"{advisory_id}:{client_id}",
                  changes={"starts_at": {"old": _iso(row.starts_at), "new": None},
                           "ends_at": {"old": _iso(row.ends_at), "new": None},
                           "slots": {"old": slot_codes(row.slots) or None, "new": None},
                           "status": status})
    db.delete(row)
    db.flush()
    return True


def apply_status_change(
    db: Session,
    *,
    client_id: int,
    before: dict[int, ScheduleState],
    planned: Planned | None,
    user: User,
) -> list[int]:
    """After a status change has been applied (not committed). An item
    needs the planned date as soon as ANY of its CVEs is Scheduled:
    - its first Scheduled CVE (none before; also back from Updated,
      asked again with the old date) -> the date that came with the
      change, PlannedDateRequired without one;
    - a further CVE set to Scheduled reuses the item's date; if the
      item has none (Scheduled before the trial), it's asked for too.
    Items with no Scheduled / Updated CVE left lose their date. Returns
    the advisories that got the date. No-op when the switch is off."""
    if not enabled() or not before:
        return []
    db.flush()
    after = snapshot(db, client_id, before)
    newly = []
    for a, now in after.items():
        was = before.get(a) or ScheduleState(None)
        if now.state != SCHEDULED:
            continue
        if was.state != SCHEDULED or (now.scheduled - was.scheduled and _row(db, a, client_id) is None):
            newly.append(a)
    newly.sort()
    if newly and planned is None:
        current = {}
        for a in newly:
            row = _row(db, a, client_id)
            if row is not None:
                current[a] = _iso(row.starts_at)
        raise PlannedDateRequired(newly, current)
    for a in newly:
        set_schedule(db, advisory_id=a, client_id=client_id, planned=planned, user=user)
    for a, now in after.items():
        if now.state is None and _row(db, a, client_id) is not None:
            status = item_statuses(db, [(a, client_id)])[(a, client_id)]
            clear_schedule(db, advisory_id=a, client_id=client_id, status=status, user=user)
    return newly


def change_schedule(db: Session, *, advisory_id: int, client_id: int, planned: Planned, user: User) -> PatchSchedule:
    """The Calendar's / advisory page's "Change date": only for an item
    that has a Scheduled CVE now."""
    if _state(db, advisory_id, client_id) != SCHEDULED:
        raise ScheduleNotFound("Only a Scheduled item's planned date can be changed")
    row = set_schedule(db, advisory_id=advisory_id, client_id=client_id, planned=planned, user=user)
    db.commit()
    return row


def _note_text(text: str | None) -> str:
    text = (text or "").strip()
    if not text:
        raise PlannedDateError("The note is empty")
    if len(text) > EVENT_NOTE_MAX:
        raise PlannedDateError(f"Note must be at most {EVENT_NOTE_MAX} characters")
    return text


def cancel_schedule(
    db: Session, *, advisory_id: int, client_id: int, reason: str | None, user: User,
) -> None:
    """"Cancel schedule": only for an item with a Scheduled CVE. Removes the planned
    date (audited with "cancelled"), adds the reason as a note when one
    is given, and moves the item back to Reviewing -- all in one commit
    (set_item_status commits; on any error nothing is saved). Only this
    advisory's item changes."""
    from app.services.workspace import set_item_status

    if _state(db, advisory_id, client_id) != SCHEDULED:
        raise ScheduleNotFound("Only a Scheduled item's patch can be cancelled")
    reason = _note_text(reason) if (reason or "").strip() else None
    row = _row(db, advisory_id, client_id)
    if row is not None:
        add_audit_log(db, user=user, action="DELETE", entity_type=AUDIT_ENTITY,
                      entity_id=f"{advisory_id}:{client_id}",
                      changes={"starts_at": {"old": _iso(row.starts_at), "new": None},
                               "ends_at": {"old": _iso(row.ends_at), "new": None},
                               "slots": {"old": slot_codes(row.slots) or None, "new": None},
                               "status": "REVIEWING",
                               "cancelled": True})
        when = when_label(row.starts_at, row.ends_at, row.slots)
        db.delete(row)
        db.flush()
    else:
        when = None
    if reason is not None:
        heading = f"Patch planned for {when} cancelled" if when else "Patch cancelled"
        _new_note(db, advisory_id=advisory_id, client_id=client_id, text=f"{heading}: {reason}", user=user)
    set_item_status(db, advisory_id=advisory_id, client_id=client_id, status="REVIEWING", user=user)


def _new_note(db: Session, *, advisory_id: int, client_id: int, text: str, user: User) -> PatchScheduleNote:
    note = PatchScheduleNote(advisory_id=advisory_id, client_id=client_id,
                             author_id=user.id, author_name=user.username,
                             created_at=datetime.now(timezone.utc))
    note.text = text
    db.add(note)
    db.flush()
    add_audit_log(db, user=user, action="CREATE", entity_type=NOTE_AUDIT_ENTITY,
                  entity_id=str(note.id),
                  changes={"advisory_id": advisory_id, "client_id": client_id})
    return note


def add_note(db: Session, *, advisory_id: int, client_id: int, text: str, user: User) -> PatchScheduleNote:
    text = _note_text(text)
    if not _visible(db, advisory_id, client_id):
        raise ScheduleNotFound("No planned patch for this item")
    note = _new_note(db, advisory_id=advisory_id, client_id=client_id, text=text, user=user)
    db.commit()
    return note


# ------------------------------------------------------------------
# Reading
# ------------------------------------------------------------------

@dataclass
class Event:
    advisory_id: int
    client_id: int
    advisory_ref: str
    advisory_title: str
    vendor_id: int
    vendor_name: str
    client_name: str
    cve_ids: list[str]
    starts_at: datetime | None
    ends_at: datetime | None
    status: str
    assignee_id: int | None
    assignee: str | None
    overdue: bool
    note: str | None = None
    # The chosen slots' start times; [] for a row from before the slots.
    slots: list[str] = field(default_factory=list)
    # Not a planned date: the item's "Done on" (app/services/item_done_on.py),
    # an Updated item that never had one; slots [] and ends_at None = the
    # whole day without a slot.
    done_on: bool = False


def _visible(db: Session, advisory_id: int, client_id: int) -> bool:
    """An item shows a planned patch (row or not) while one of its CVEs
    is Scheduled or Updated."""
    return _state(db, advisory_id, client_id) in DATED_STATUSES


def _is_overdue(status: str, starts_at: datetime | None, today: date) -> bool:
    return status == SCHEDULED and starts_at is not None and local_date(starts_at) < today


def list_events(
    db: Session,
    *,
    user: User,
    start: date | None = None,
    end: date | None = None,
    employee: str | None = None,
    client_id: int | None = None,
    vendor_id: int | None = None,
    vendor: str | None = None,
    status: str | None = None,
    overdue_only: bool = False,
    pairs: list[tuple[int, int]] | None = None,
    with_note: bool = False,
) -> list[Event]:
    """Planned patches (rows of Scheduled / Updated items), oldest first,
    plus Updated items without a planned date that have a "Done on"
    (done_on True; shown as Updated, never overdue). start / end:
    Europe/Rome days, both included. employee: "mine" or a user id -- the
    item's Scheduled assignee. status: SCHEDULED (not overdue), UPDATED
    or OVERDUE; None: all three."""
    if status is not None:
        status = status.strip().upper()
        if status not in EVENT_STATUS_FILTERS:
            raise PlannedDateError("status must be SCHEDULED, UPDATED or OVERDUE")
        if status == OVERDUE:
            overdue_only, status = True, None
    if pairs is not None and not pairs:
        return []
    filters = dict(start=start, end=end, employee=employee, client_id=client_id, vendor_id=vendor_id,
                   vendor=vendor, pairs=pairs, user=user)
    rows = db.execute(_event_query(PatchSchedule, **filters)).all()
    states = schedule_states(db, [(r[0].advisory_id, r[0].client_id) for r in rows])
    # Done on: Updated items with no planned date; never overdue.
    done_rows = []
    if not overdue_only and status in (None, UPDATED):
        planned_pairs = {(r[0].advisory_id, r[0].client_id) for r in rows}
        done_rows = [r for r in db.execute(_event_query(ClientItemDoneOn, **filters)).all()
                     if (r[0].advisory_id, r[0].client_id) not in planned_pairs
                     and _row(db, r[0].advisory_id, r[0].client_id) is None]
        states.update(schedule_states(db, [(r[0].advisory_id, r[0].client_id) for r in done_rows]))
    today = local_today()
    cves = _cve_ids(db, {r[0].advisory_id for r in rows} | {r[0].advisory_id for r in done_rows})
    events = []
    for kind, source in ((False, rows), (True, done_rows)):
        for schedule, advisory, vendor, client, assignee_id, assignee_name in source:
            item_status = states[(schedule.advisory_id, schedule.client_id)].state
            if kind and item_status != UPDATED:
                continue
            if item_status not in DATED_STATUSES or (status and item_status != status):
                continue
            overdue = not kind and _is_overdue(item_status, schedule.starts_at, today)
            # Overdue ones have their own filter (and colour).
            if (overdue_only and not overdue) or (status == SCHEDULED and overdue):
                continue
            events.append(Event(
                advisory_id=advisory.id,
                client_id=client.id,
                advisory_ref=advisory.advisory_id,
                advisory_title=advisory.title or "",
                vendor_id=vendor.id,
                vendor_name=vendor.name,
                client_name=client.name or "",
                cve_ids=cves.get(advisory.id, []),
                starts_at=as_utc(schedule.starts_at),
                ends_at=as_utc(schedule.ends_at),
                status=item_status,
                assignee_id=assignee_id,
                assignee=assignee_name,
                overdue=overdue,
                note=schedule.note if with_note and not kind else None,
                slots=slot_codes(schedule.slots),
                done_on=kind,
            ))
    events.sort(key=lambda e: (e.starts_at or datetime.min.replace(tzinfo=timezone.utc), e.done_on))
    return events


def _event_query(model, *, start, end, employee, client_id, vendor_id, vendor, pairs, user):
    """The Calendar's query over planned dates (PatchSchedule) or Done on
    dates (ClientItemDoneOn): same columns, joins and filters."""
    update = aliased(ClientAssignment, name="upd")
    assignee = aliased(User, name="assignee")
    query = (
        select(model, Advisory, Vendor, Client, update.assignee_id, assignee.username)
        .join(Advisory, Advisory.id == model.advisory_id)
        .join(Vendor, Vendor.id == Advisory.vendor_id)
        .join(Client, Client.id == model.client_id)
        .outerjoin(
            update,
            and_(
                update.advisory_id == model.advisory_id,
                update.client_id == model.client_id,
                update.stage == "update",
            ),
        )
        .outerjoin(assignee, assignee.id == update.assignee_id)
        .order_by(model.starts_at, model.id)
    )
    if start is not None:
        query = query.where(model.starts_at >= datetime.combine(start, time(0), tzinfo=LOCAL_TZ))
    if end is not None:
        query = query.where(
            model.starts_at < datetime.combine(end + timedelta(days=1), time(0), tzinfo=LOCAL_TZ)
        )
    if client_id is not None:
        query = query.where(model.client_id == client_id)
    if vendor_id is not None:
        query = query.where(Advisory.vendor_id == vendor_id)
    if vendor:
        query = query.where(Vendor.name == vendor)
    if employee:
        if employee == "mine":
            query = query.where(update.assignee_id == user.id)
        elif employee == "unassigned":
            query = query.where(update.assignee_id.is_(None))
        else:
            try:
                query = query.where(update.assignee_id == int(employee))
            except ValueError:
                raise PlannedDateError("employee must be mine, unassigned or a user id") from None
    if pairs is not None:
        query = query.where(tuple_(model.advisory_id, model.client_id).in_(pairs))
    return query


def _cve_ids(db: Session, advisory_ids: set[int]) -> dict[int, list[str]]:
    result: dict[int, list[str]] = {}
    if not advisory_ids:
        return result
    for advisory_id, cve_id in db.execute(
        select(AdvisoryCVE.advisory_id, CVE.cve_id)
        .join(CVE, CVE.id == AdvisoryCVE.cve_id)
        .where(AdvisoryCVE.advisory_id.in_(advisory_ids))
        .order_by(CVE.cve_id)
    ):
        result.setdefault(advisory_id, []).append(cve_id)
    return result


def item_event(db: Session, *, advisory_id: int, client_id: int, user: User) -> Event:
    """One item's planned patch with its note; a Scheduled item without
    a date yet (scheduled before the trial) comes with starts_at None."""
    events = list_events(db, user=user, pairs=[(advisory_id, client_id)], with_note=True)
    if events:
        return events[0]
    status = _state(db, advisory_id, client_id)
    if status != SCHEDULED:
        raise ScheduleNotFound("No planned patch for this item")
    advisory = db.get(Advisory, advisory_id)
    client = db.get(Client, client_id)
    assignment = db.scalar(select(ClientAssignment).where(
        ClientAssignment.advisory_id == advisory_id,
        ClientAssignment.client_id == client_id,
        ClientAssignment.stage == "update",
    ))
    return Event(
        advisory_id=advisory_id,
        client_id=client_id,
        advisory_ref=advisory.advisory_id,
        advisory_title=advisory.title or "",
        vendor_id=advisory.vendor_id,
        vendor_name=advisory.vendor.name if advisory.vendor else "",
        client_name=client.name or "",
        cve_ids=_cve_ids(db, {advisory_id}).get(advisory_id, []),
        starts_at=None,
        ends_at=None,
        status=status,
        assignee_id=assignment.assignee_id if assignment else None,
        assignee=assignment.assignee.username if assignment and assignment.assignee else None,
        overdue=False,
    )


def item_notes(db: Session, advisory_id: int, client_id: int) -> list[PatchScheduleNote]:
    return list(db.scalars(
        select(PatchScheduleNote)
        .where(PatchScheduleNote.advisory_id == advisory_id, PatchScheduleNote.client_id == client_id)
        .order_by(PatchScheduleNote.created_at, PatchScheduleNote.id)
    ))


@dataclass
class UpdatedInfo:
    # When the item became Updated (its last CVE marked Updated) and by
    # whom (the workflow history's actor: a login, "system" or
    # "db:<login>"; None: unknown). Both None unless the item is Updated.
    marked_updated_at: datetime | None
    marked_updated_by: str | None
    # The recorded remediation time: one per client + advisory (cve_times
    # stays empty since times are no longer per CVE), and the total.
    cve_times: list[tuple[str, int]]
    total_minutes: int


def updated_info(db: Session, advisory_id: int, client_id: int, status: str) -> UpdatedInfo:
    """The event details' "Marked Updated" and remediation time (ids,
    dates and minutes only; none for an Analysis only client)."""
    from app.services.contracts import client_is_analysis_only

    total = 0 if client_is_analysis_only(db, client_id) else (db.scalar(
        select(func.sum(ClientItemTime.minutes))
        .where(ClientItemTime.advisory_id == advisory_id, ClientItemTime.client_id == client_id)
    ) or 0)
    when = who = None
    if status == UPDATED:
        when = db.scalar(
            select(func.max(ClientCVETracking.marked_updated_at)).where(
                ClientCVETracking.advisory_id == advisory_id,
                ClientCVETracking.client_id == client_id,
                ClientCVETracking.is_affected.is_(True),
            )
        )
        # Rows before the status was per advisory have no advisory_id:
        # matched by the advisory's CVEs.
        advisory_cves = select(AdvisoryCVE.cve_id).where(AdvisoryCVE.advisory_id == advisory_id)
        latest = db.execute(
            select(WorkflowHistory.actor_name, WorkflowHistory.changed_at)
            .where(
                WorkflowHistory.kind == "client_cve_status",
                WorkflowHistory.new_status == UPDATED,
                WorkflowHistory.client_id == client_id,
                or_(
                    WorkflowHistory.advisory_id == advisory_id,
                    and_(WorkflowHistory.advisory_id.is_(None), WorkflowHistory.cve_id.in_(advisory_cves)),
                ),
            )
            .order_by(WorkflowHistory.changed_at.desc(), WorkflowHistory.id.desc())
            .limit(1)
        ).first()
        if latest is not None:
            who = latest.actor_name
            when = when or latest.changed_at
    return UpdatedInfo(
        marked_updated_at=as_utc(when),
        marked_updated_by=who,
        cve_times=[],
        total_minutes=int(total),
    )


def dates_for(db: Session, pairs: list[tuple[int, int]]) -> list[dict]:
    """Planned dates of these items (ids and dates only), for the rows
    a page shows."""
    if not pairs:
        return []
    rows = list(db.scalars(
        select(PatchSchedule).where(tuple_(PatchSchedule.advisory_id, PatchSchedule.client_id).in_(pairs))
    ))
    states = schedule_states(db, [(r.advisory_id, r.client_id) for r in rows])
    today = local_today()
    result = []
    for row in rows:
        status = states[(row.advisory_id, row.client_id)].state
        if status not in DATED_STATUSES:
            continue
        result.append({
            "advisory_id": row.advisory_id,
            "client_id": row.client_id,
            "starts_at": as_utc(row.starts_at),
            "ends_at": as_utc(row.ends_at),
            "slots": slot_codes(row.slots),
            "overdue": _is_overdue(status, row.starts_at, today),
        })
    return result


def week_summary(db: Session, user: User) -> dict:
    """The dashboard card: planned patches this week (Monday to Sunday,
    Europe/Rome) and every overdue one."""
    today = local_today()
    monday = today - timedelta(days=today.weekday())
    sunday = monday + timedelta(days=6)
    this_week = list_events(db, user=user, start=monday, end=sunday)
    overdue = list_events(db, user=user, overdue_only=True)
    return {
        "week_start": monday,
        "week_end": sunday,
        "count": len(this_week),
        "overdue": len(overdue),
    }
