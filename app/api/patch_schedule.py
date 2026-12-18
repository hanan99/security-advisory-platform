"""Patch scheduling (TRIAL; app/services/patch_schedule.py,
docs/patch-calendar-trial.md): the Calendar, planned dates and notes.

Every /api/patch-schedule route answers 404 while PATCH_CALENDAR_ENABLED
is off, and needs a login. Writes need "edit" (the app-wide role guard:
Delivery gets 403). The author of a note and whoever set a date come from
the session, never from the request. /api/features tells the dashboard
whether the trial is on."""

from datetime import date, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.services import item_done_on, patch_schedule
from app.services.assignments import AssignmentError, AssignmentNotFound, _check_potential_client
from app.services.patch_schedule import PlannedDateError, ScheduleNotFound


def require_enabled() -> None:
    if not patch_schedule.enabled():
        raise HTTPException(status_code=404, detail="Not Found")


features_router = APIRouter(
    prefix="/api/features",
    tags=["features"],
    dependencies=[Depends(get_current_user)],
)

router = APIRouter(
    prefix="/api/patch-schedule",
    tags=["patch-schedule"],
    # Switched off: 404 for everyone (checked first). Then a login.
    dependencies=[Depends(require_enabled), Depends(get_current_user)],
)


@features_router.get("")
def get_features():
    return {"patch_calendar": patch_schedule.enabled()}


class PlannedDateIn(BaseModel):
    """What the scheduling dialog sends (Europe/Rome): the day and the
    chosen slots by their start time ("08:30", "10:30", "12:30" (Lunch
    break), "14:00", "16:00"; at least one)."""
    date: str
    slots: list[str] = []
    note: str | None = None

    def parse(self) -> patch_schedule.Planned:
        return patch_schedule.parse_planned(self.date, self.slots, self.note)


def parse_planned_or_400(planned: PlannedDateIn | None) -> patch_schedule.Planned | None:
    """For the status routes: the planned date that came with a change."""
    if planned is None:
        return None
    try:
        return planned.parse()
    except PlannedDateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def planned_date_required(exc: patch_schedule.PlannedDateRequired) -> HTTPException:
    return HTTPException(status_code=409, detail=exc.detail())


class EventOut(BaseModel):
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
    # The chosen slots' start times; [] for a date from before the slots.
    slots: list[str] = []
    # Not a planned date: an Updated item's "Done on" (slots [] and
    # ends_at None: the day, no slot).
    done_on: bool = False


class NoteOut(BaseModel):
    id: int
    text: str
    author: str
    created_at: datetime


class CveTimeOut(BaseModel):
    cve_id: str
    minutes: int


class EventDetail(EventOut):
    note: str | None
    notes: list[NoteOut]
    # When the item was marked Updated and by whom (None: not Updated,
    # or unknown).
    marked_updated_at: datetime | None = None
    marked_updated_by: str | None = None
    # "Done on" (app/services/item_done_on.py): "12-11-2026 08:30–10:30";
    # "" for none.
    done_on_label: str = ""
    # The item's remediation time (minutes); cve_times stays empty (times
    # are per client + advisory now; kept for older pages).
    cve_times: list[CveTimeOut] = []
    time_minutes: int = 0


class DateOut(BaseModel):
    advisory_id: int
    client_id: int
    starts_at: datetime
    ends_at: datetime | None
    slots: list[str] = []
    overdue: bool


class WeekSummary(BaseModel):
    week_start: date
    week_end: date
    count: int
    overdue: int


class NoteIn(BaseModel):
    text: str


class CancelIn(BaseModel):
    # Optional; added to the item's notes when given.
    reason: str | None = None


def _event(event: patch_schedule.Event) -> dict:
    return {key: value for key, value in vars(event).items() if key != "note"}


def _day(value: str | None, label: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"{label} must be YYYY-MM-DD") from None


def _check_item(db: Session, advisory_id: int, client_id: int) -> None:
    try:
        _check_potential_client(db, advisory_id, client_id)
    except AssignmentNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/events", response_model=list[EventOut])
def get_events(
    start: str | None = None,
    end: str | None = None,
    employee: str | None = None,
    client_id: int | None = None,
    vendor_id: int | None = None,
    vendor: str | None = None,
    status: str | None = None,
    overdue: bool = False,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Planned patches, start / end: Europe/Rome days (both included);
    vendor: the vendor's name (as the Workflow filter sends it); status:
    SCHEDULED (not overdue), UPDATED or OVERDUE, none: all three."""
    try:
        events = patch_schedule.list_events(
            db, user=current_user, start=_day(start, "start"), end=_day(end, "end"),
            employee=employee, client_id=client_id, vendor_id=vendor_id,
            vendor=vendor, status=status, overdue_only=overdue,
        )
    except PlannedDateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [_event(event) for event in events]


@router.get("/week-summary", response_model=WeekSummary)
def get_week_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return patch_schedule.week_summary(db, current_user)


@router.get("/dates", response_model=list[DateOut])
def get_dates(
    item: list[str] = Query(default=[]),
    db: Session = Depends(get_db),
):
    """Planned dates of the items a page shows: item=<advisory id>:<client id>,
    repeated (at most 500)."""
    if len(item) > 500:
        raise HTTPException(status_code=400, detail="At most 500 items")
    pairs = []
    for value in item:
        try:
            advisory_id, client_id = (int(part) for part in value.split(":"))
        except ValueError:
            raise HTTPException(status_code=400, detail="item must be <advisory id>:<client id>") from None
        pairs.append((advisory_id, client_id))
    return patch_schedule.dates_for(db, pairs)


def _detail(db: Session, advisory_id: int, client_id: int, user: User) -> dict:
    try:
        event = patch_schedule.item_event(db, advisory_id=advisory_id, client_id=client_id, user=user)
    except ScheduleNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    notes = patch_schedule.item_notes(db, advisory_id, client_id)
    updated = patch_schedule.updated_info(db, advisory_id, client_id, event.status)
    return {
        **_event(event),
        "note": event.note,
        "notes": [
            {"id": note.id, "text": note.text, "author": note.author_name, "created_at": note.created_at}
            for note in notes
        ],
        "marked_updated_at": updated.marked_updated_at,
        "marked_updated_by": updated.marked_updated_by,
        "done_on_label": item_done_on.label(item_done_on.get(db, advisory_id, client_id)),
        "cve_times": [{"cve_id": cve, "minutes": minutes} for cve, minutes in updated.cve_times],
        "time_minutes": updated.total_minutes,
    }


@router.get("/{advisory_id}/{client_id}", response_model=EventDetail)
def get_item(
    advisory_id: int,
    client_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _check_item(db, advisory_id, client_id)
    return _detail(db, advisory_id, client_id, current_user)


@router.put("/{advisory_id}/{client_id}", response_model=EventDetail)
def put_item(
    advisory_id: int,
    client_id: int,
    request: PlannedDateIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Set or change the planned date of a Scheduled item."""
    _check_item(db, advisory_id, client_id)
    try:
        patch_schedule.change_schedule(
            db, advisory_id=advisory_id, client_id=client_id, planned=request.parse(), user=current_user,
        )
    except PlannedDateError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ScheduleNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _detail(db, advisory_id, client_id, current_user)


@router.post("/{advisory_id}/{client_id}/notes", response_model=NoteOut, status_code=201)
def post_note(
    advisory_id: int,
    client_id: int,
    request: NoteIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _check_item(db, advisory_id, client_id)
    try:
        note = patch_schedule.add_note(
            db, advisory_id=advisory_id, client_id=client_id, text=request.text, user=current_user,
        )
    except PlannedDateError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ScheduleNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"id": note.id, "text": note.text, "author": note.author_name, "created_at": note.created_at}


@router.post("/{advisory_id}/{client_id}/cancel", status_code=204)
def post_cancel(
    advisory_id: int,
    client_id: int,
    request: CancelIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """"Cancel schedule": removes the planned date and moves the item back
    to Reviewing, in one step; other advisories' items sharing a CVE keep
    theirs. 409 when the item isn't Scheduled."""
    _check_item(db, advisory_id, client_id)
    try:
        patch_schedule.cancel_schedule(
            db, advisory_id=advisory_id, client_id=client_id, reason=request.reason, user=current_user,
        )
    except PlannedDateError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ScheduleNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except AssignmentNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (AssignmentError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
