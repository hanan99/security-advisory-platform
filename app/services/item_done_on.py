"""
"Done on" (ClientItemDoneOn): when a client item (advisory + client) was
really updated, if that wasn't the moment it was set Updated -- e.g. the
work was done last week and recorded today.

- Entered in the Time spent popup, next to the times, when a change
  makes the item's CVEs Updated (every path: advisory page and client
  page per CVE, Workflow, My Workspace and the Calendar per item); the
  change carries it as "done_on" ({"date": "YYYY-MM-DD", "slots":
  ["08:30", ...]}). Optional: not sent, nothing changes (the moment of
  saving counts, as before). {"date": ""} removes it.
- A day (dd-mm-yyyy in the popup), optionally with the Calendar's slots
  (Lunch break too; all four 2-hour ones = whole day). Today or earlier,
  never later; today, a slot that hasn't started yet is refused.
- One per item, not per CVE: CVEs set Updated at different times share
  it, and the last one entered wins.
- Not for an item with a planned date (Patch Calendar trial on and a
  planned date set): the planned date stays its date (DoneOnError if
  sent; the popup doesn't offer it). An item that gets a planned date,
  or has no Updated CVE left, loses its Done on.
- Changed or removed with the time-spent pencil (advisory page).
- Used by the Calendar (the item shows on that day / slot, Updated) and
  Reports ("Date of the work", "Published -> Updated", the Updated date).
- Audited as CLIENT_DONE_ON ("advisory:client") with dates only; every
  change is also in workflow_history (kind done_on) by a trigger:
  changed_at = when it was recorded, new_starts_at = the Done on.
"""

from dataclasses import dataclass
from datetime import date, datetime, time, timezone

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from app.db.models import ClientCVETracking, ClientItemDoneOn, PatchSchedule, User
from app.services import patch_schedule
from app.services.audit import add_audit_log
from app.services.patch_schedule import LOCAL_TZ, SLOT_BITS, SLOTS, WHOLE_DAY, as_utc, slot_codes, when_label

AUDIT_ENTITY = "CLIENT_DONE_ON"
UPDATED = "UPDATED"


class DoneOnError(ValueError):
    """A Done on that isn't valid, or not allowed for the item (400)."""


@dataclass(frozen=True)
class DoneOn:
    starts_at: datetime
    ends_at: datetime | None
    slots: int | None


# What a request sends to remove it ({"date": ""}).
CLEAR = "clear"


def _hhmm(value: str) -> time:
    hour, minute = (int(part) for part in value.split(":"))
    return time(hour, minute)


def parse(raw: dict | None, *, now: datetime | None = None) -> DoneOn | str | None:
    """None: not sent (nothing changes); CLEAR: {"date": ""}; else the
    Done on. Europe/Rome day and slot start times, as the Calendar."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise DoneOnError("done_on must be an object with date and slots")
    text = str(raw.get("date") or "").strip()
    if not text:
        return CLEAR
    try:
        day = date.fromisoformat(text)
    except ValueError:
        raise DoneOnError("The Done on date must be YYYY-MM-DD") from None
    chosen = 0
    for code in raw.get("slots") or ():
        bit = SLOT_BITS.get(str(code).strip())
        if bit is None:
            raise DoneOnError("Unknown time slot")
        chosen |= bit
    # The four 2-hour slots are the whole day, lunch included (as a
    # planned date).
    if chosen & WHOLE_DAY == WHOLE_DAY:
        chosen = WHOLE_DAY
    now_local = (now or datetime.now(timezone.utc)).astimezone(LOCAL_TZ)
    if day > now_local.date():
        raise DoneOnError("The Done on date can't be in the future")
    if not chosen:
        midnight = datetime.combine(day, time(0), tzinfo=LOCAL_TZ)
        return DoneOn(midnight.astimezone(timezone.utc), None, None)
    picked = [(start, end) for bit, start, end in SLOTS if chosen & bit]
    starts = datetime.combine(day, _hhmm(picked[0][0]), tzinfo=LOCAL_TZ)
    if starts > now_local:
        raise DoneOnError("A time slot that hasn't started yet can't be chosen")
    ends = datetime.combine(day, _hhmm(picked[-1][1]), tzinfo=LOCAL_TZ)
    return DoneOn(starts.astimezone(timezone.utc), ends.astimezone(timezone.utc), chosen)


def label(row: ClientItemDoneOn | None) -> str:
    """"12-11-2026", "12-11-2026 08:30–10:30", "12-11-2026 whole day"."""
    if row is None:
        return ""
    if not row.slots:
        return as_utc(row.starts_at).astimezone(LOCAL_TZ).strftime("%d-%m-%Y")
    return when_label(row.starts_at, row.ends_at, row.slots)


def as_dict(row: ClientItemDoneOn | None) -> dict | None:
    """For the popup: {"date": "YYYY-MM-DD", "slots": [...], "label"}."""
    if row is None:
        return None
    return {
        "date": as_utc(row.starts_at).astimezone(LOCAL_TZ).date().isoformat(),
        "slots": slot_codes(row.slots),
        "label": label(row),
    }


def _iso(value: datetime | None) -> str | None:
    return as_utc(value).isoformat() if value is not None else None


def get(db: Session, advisory_id: int, client_id: int) -> ClientItemDoneOn | None:
    return db.scalar(select(ClientItemDoneOn).where(
        ClientItemDoneOn.advisory_id == advisory_id, ClientItemDoneOn.client_id == client_id,
    ))


def for_pairs(db: Session, pairs) -> dict[tuple[int, int], ClientItemDoneOn]:
    """(advisory id, client id) -> its Done on, for these items."""
    pairs = list(set(pairs))
    if not pairs:
        return {}
    return {
        (row.advisory_id, row.client_id): row
        for row in db.scalars(select(ClientItemDoneOn).where(
            tuple_(ClientItemDoneOn.advisory_id, ClientItemDoneOn.client_id).in_(pairs)))
    }


def has_planned_date(db: Session, advisory_id: int, client_id: int) -> bool:
    """The item has a planned date that counts (Calendar trial on)."""
    if not patch_schedule.enabled():
        return False
    return db.scalar(select(PatchSchedule.id).where(
        PatchSchedule.advisory_id == advisory_id, PatchSchedule.client_id == client_id,
    )) is not None


def has_updated(db: Session, advisory_id: int, client_id: int) -> bool:
    return db.scalar(select(ClientCVETracking.id).where(
        ClientCVETracking.advisory_id == advisory_id, ClientCVETracking.client_id == client_id,
        ClientCVETracking.is_affected.is_(True), ClientCVETracking.status == UPDATED,
    ).limit(1)) is not None


def popup_info(db: Session, advisory_id: int, client_id: int) -> dict:
    """What the Time spent popup needs: whether it offers Done on (no
    planned date) and the one entered earlier (to pre-fill)."""
    allowed = not has_planned_date(db, advisory_id, client_id)
    return {"allowed": allowed, "current": as_dict(get(db, advisory_id, client_id)) if allowed else None}


def _audit(db: Session, user: User | None, action: str, advisory_id: int, client_id: int,
           old: ClientItemDoneOn | DoneOn | None, new: DoneOn | None, reason: str | None = None) -> None:
    changes = {
        "starts_at": {"old": _iso(old.starts_at) if old else None, "new": _iso(new.starts_at) if new else None},
        "ends_at": {"old": _iso(old.ends_at) if old else None, "new": _iso(new.ends_at) if new else None},
        "slots": {"old": slot_codes(old.slots) or None if old else None,
                  "new": slot_codes(new.slots) or None if new else None},
    }
    if reason:
        changes["status"] = reason
    add_audit_log(db, user=user, action=action, entity_type=AUDIT_ENTITY,
                  entity_id=f"{advisory_id}:{client_id}", changes=changes)


def save(db: Session, *, advisory_id: int, client_id: int, value: DoneOn | str, user: User) -> ClientItemDoneOn | None:
    """Set, change (CLEAR: remove) an item's Done on; audited when it
    changes. Not committed. DoneOnError when the item has a planned date
    (or, to set one, no Updated CVE)."""
    row = get(db, advisory_id, client_id)
    if value == CLEAR:
        if row is not None:
            _audit(db, user, "DELETE", advisory_id, client_id, row, None)
            db.delete(row)
            db.flush()
        return None
    if has_planned_date(db, advisory_id, client_id):
        raise DoneOnError("This item has a planned date: that stays its date, no Done on")
    if not has_updated(db, advisory_id, client_id):
        raise DoneOnError("Only an item with an Updated CVE can have a Done on date")
    if row is None:
        row = ClientItemDoneOn(advisory_id=advisory_id, client_id=client_id, starts_at=value.starts_at,
                               ends_at=value.ends_at, slots=value.slots, set_by_id=user.id,
                               set_at=datetime.now(timezone.utc))
        db.add(row)
        _audit(db, user, "CREATE", advisory_id, client_id, None, value)
    elif (as_utc(row.starts_at), as_utc(row.ends_at), row.slots) != (value.starts_at, value.ends_at, value.slots):
        _audit(db, user, "UPDATE", advisory_id, client_id, row, value)
        row.starts_at, row.ends_at, row.slots = value.starts_at, value.ends_at, value.slots
        row.set_by_id, row.set_at = user.id, datetime.now(timezone.utc)
    db.flush()
    return row


def tidy(db: Session, *, advisory_id: int, client_id: int, user: User | None) -> bool:
    """After a status change: an item with no Updated CVE left, or with a
    planned date now, loses its Done on (audited). Returns whether."""
    row = get(db, advisory_id, client_id)
    if row is None:
        return False
    if has_planned_date(db, advisory_id, client_id):
        reason = "planned date"
    elif not has_updated(db, advisory_id, client_id):
        reason = "no Updated CVE left"
    else:
        return False
    _audit(db, user, "DELETE", advisory_id, client_id, row, None, reason)
    db.delete(row)
    db.flush()
    return True


def apply_status_change(db: Session, *, advisory_id: int, client_id: int, value: DoneOn | str | None,
                        newly_updated: list[int], user: User) -> None:
    """After a status change and its times (not committed): the Done on
    that came with it is saved when the change made CVEs Updated (ignored
    otherwise), then the item is tidied."""
    if value is not None and newly_updated:
        save(db, advisory_id=advisory_id, client_id=client_id, value=value, user=user)
    tidy(db, advisory_id=advisory_id, client_id=client_id, user=user)

