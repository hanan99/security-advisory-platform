"""The Workflow page and the dashboard's workflow cards
(app/services/workflow.py). Client names are decrypted by the app, only
for the requested page."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.services.assignments import AssignmentError, AssignmentNotFound
from app.services.roles import EDIT, READ_ONLY_MESSAGE, has_permission
from app.services.workflow import (
    WorkflowFilters,
    WorkflowItem,
    client_options,
    count_items,
    item_state,
    list_items,
    summary,
)
from app.services.workspace import set_item_status
from app.api.patch_schedule import PlannedDateIn, parse_planned_or_400, planned_date_required
from app.api.done_on import DoneOnIn, parse_done_on_or_400
from app.services import item_done_on, item_time, patch_schedule, version_notes

router = APIRouter(
    prefix="/api/workflow",
    tags=["workflow"],
    dependencies=[Depends(get_current_user)],
)


class StageResponse(BaseModel):
    assignee_id: int | None
    assignee: str | None
    assigned_by: str | None
    assigned_at: datetime | None


class CveVersionNote(BaseModel):
    cve_id: str
    # The hover text; "" without a note yet.
    summary: str


class WorkflowItemResponse(BaseModel):
    advisory_id: int
    vendor_advisory_id: str
    title: str
    vendor: str
    cves: list[str]
    client_id: int
    client_name: str
    # NOT_CHECKED, REVIEWING, SCHEDULED, UPDATED, NOT_AFFECTED
    status: str
    # "review", "update", or None when the item is done.
    stage: str | None
    review: StageResponse
    update: StageResponse
    last_change: datetime | None
    # My Workspace "show done": my finished stage ("review" / "update")
    # and when the item moved on; None on open rows and elsewhere.
    done_stage: str | None = None
    moved_on_at: datetime | None = None
    # Notes, one per CVE marked Affected (only those have the
    # icon); empty on the dashboard card.
    version_notes: list[CveVersionNote] = []


class WorkflowListResponse(BaseModel):
    items: list[WorkflowItemResponse]
    total: int
    advisories: int
    limit: int
    offset: int


class WorkflowSummaryResponse(BaseModel):
    in_review: int
    scheduled: int
    # The sidebar badge: my open items (current stage).
    my_open: int
    # Work in progress: everyone's open items someone is on (= the
    # Workflow page with employee=assigned&status=OPEN) and the newest 5.
    work_total: int
    latest_work: list[WorkflowItemResponse]


def _items(db: Session, items: list[WorkflowItem]) -> list[WorkflowItemResponse]:
    """The page's items with their CVEs' notes."""
    notes = version_notes.item_notes(db, ((item.client.id, item.advisory.id) for item in items))
    return [_item(item, notes.get((item.client.id, item.advisory.id), {})) for item in items]


def _item(item: WorkflowItem, notes: dict[str, str] | None = None) -> WorkflowItemResponse:
    return WorkflowItemResponse(
        advisory_id=item.advisory.id,
        vendor_advisory_id=item.advisory.advisory_id,
        title=item.advisory.title,
        vendor=item.advisory.vendor.name,
        cves=sorted(link.cve.cve_id for link in item.advisory.cve_links),
        client_id=item.client.id,
        client_name=item.client.name or "",
        status=item.status,
        stage=item.stage,
        review=StageResponse(**item.review.__dict__),
        update=StageResponse(**item.update.__dict__),
        last_change=item.last_change,
        done_stage=item.done_stage,
        moved_on_at=item.moved_on_at,
        version_notes=[CveVersionNote(cve_id=cve, summary=text) for cve, text in sorted((notes or {}).items())],
    )


@router.get("/", response_model=WorkflowListResponse)
def get_workflow(
    # all, assigned (someone on the current stage), mine (either stage),
    # mine_now (current stage), unassigned (nobody on the current stage),
    # or a user id.
    employee: str = "all",
    client_id: int | None = None,
    # Repeat for several; OPEN = Not checked, Reviewing, Scheduled.
    status: list[str] | None = Query(default=None),
    vendor: list[str] | None = Query(default=None),
    advisory_status: list[str] | None = Query(default=None),
    group: str | None = None,
    sort: str = "last_change",
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # "Not affected" items are listed last (OPEN leaves them out).
    filters = WorkflowFilters(
        employee=employee,
        client_id=client_id,
        statuses=status,
        vendors=vendor,
        advisory_statuses=advisory_status,
    )
    try:
        total, advisories = count_items(db, filters, current_user)
        items = list_items(
            db, filters, current_user, limit=limit, offset=offset,
            group_by_employee=(group == "employee"), sort=sort,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return WorkflowListResponse(
        items=_items(db, items),
        total=total,
        advisories=advisories,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=WorkflowSummaryResponse)
def get_workflow_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    data = summary(db, current_user)
    return WorkflowSummaryResponse(
        in_review=data["in_review"],
        scheduled=data["scheduled"],
        my_open=data["my_open"],
        work_total=data["work_total"],
        latest_work=[_item(item) for item in data["latest_work"]],
    )


# ----------------------------------------------------------------------
# My Workspace (also under /api/workflow/: on the CLAUDE.md privacy list)
# ----------------------------------------------------------------------

# The assignment stages as people see them; stored values stay
# "review" / "update".
STAGE_LABELS = {"review": "Review", "update": "Scheduled"}

STATUS_LABELS = {
    "NOT_CHECKED": "Not checked",
    "REVIEWING": "Reviewing",
    "SCHEDULED": "Scheduled",
    "UPDATED": "Updated",
    "NOT_AFFECTED": "Not affected",
}


@router.get("/mine", response_model=WorkflowListResponse)
def get_my_workspace(
    client_id: int | None = None,
    status: list[str] | None = Query(default=None),
    # "review" / "update": the item's current stage.
    stage: str | None = None,
    # Also the items where my stage is finished (Review: status past
    # Reviewing; Scheduled: Updated), after the open ones, newest first.
    show_done: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Items where I'm the assignee of the current stage (the sidebar
    badge's rule), newest assignment first; with show_done, then the
    items where my stage is finished. "Not affected" items are only
    among the finished ones (a Review that found nothing)."""
    if status and "NOT_AFFECTED" in status and not show_done:
        raise HTTPException(status_code=400, detail="Not affected items are only shown with show_done")
    filters = WorkflowFilters(
        employee="workspace",
        client_id=client_id,
        statuses=status,
        stage=stage,
        hide_done=not show_done,
    )
    try:
        total, advisories = count_items(db, filters, current_user)
        items = list_items(db, filters, current_user, limit=limit, offset=offset, sort="workspace")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return WorkflowListResponse(
        items=_items(db, items),
        total=total,
        advisories=advisories,
        limit=limit,
        offset=offset,
    )


class ItemStatusRequest(BaseModel):
    # REVIEWING, SCHEDULED or UPDATED: for every CVE of the advisory.
    status: str
    # Patch scheduling (trial, only read while it's switched on): the
    # planned date when this makes the item Scheduled.
    planned: PlannedDateIn | None = None
    # The item's remediation time (minutes) when this makes it Updated --
    # required then (409 "time_spent_required"), never for an Analysis
    # only client; 0: none (Delivery on the Scheduled stage). An older
    # page's {CVE id: minutes} is added up.
    time_spent: int | dict[str, int | None] | None = None
    # Optional "Done on" (only with the times, for an item without a
    # planned date): when the update was really done.
    done_on: DoneOnIn | None = None
    # The "Mark as Updated?" confirmation answered (Analysis only clients:
    # 409 "updated_confirm_required" without).
    confirmed: bool = False


class ItemStatusResponse(BaseModel):
    status: str
    stage: str | None
    # The person on the item's stage now (None: nobody yet).
    assignee: str | None
    # Still in my workspace?
    still_mine: bool
    # What the page tells me, e.g. "Moved to Scheduled; assigned to
    # Marco" or "Moved to Scheduled; Scheduled not assigned yet".
    message: str
    # The CVEs this change marked Affected (the page asks for their
    # notes).
    newly_affected: list[str] = []


@router.put("/{advisory_id}/{client_id}/status", response_model=ItemStatusResponse)
def put_item_status(
    advisory_id: int,
    client_id: int,
    request: ItemStatusRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # The app-wide guard already requires "set_own_item_status" here;
    # without "edit" that covers only items whose current stage is
    # assigned to this user.
    if not has_permission(current_user, EDIT):
        current = item_state(db, advisory_id, client_id, current_user)
        on_stage = None
        if current is not None and current.stage is not None:
            on_stage = current.review if current.stage == "review" else current.update
        if on_stage is None or on_stage.assignee_id != current_user.id:
            raise HTTPException(status_code=403, detail=READ_ONLY_MESSAGE)

    planned = parse_planned_or_400(request.planned) if patch_schedule.enabled() else None
    try:
        times = item_time.parse_times(request.time_spent)
    except item_time.TimeSpentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    done_on = parse_done_on_or_400(request.done_on)
    affected_before = version_notes.affected_cves(db, client_id=client_id, advisory_id=advisory_id)
    try:
        set_item_status(
            db, advisory_id=advisory_id, client_id=client_id,
            status=request.status, user=current_user, planned=planned, times=times, done_on=done_on,
            confirmed=request.confirmed,
        )
    except patch_schedule.PlannedDateRequired as exc:
        db.rollback()
        raise planned_date_required(exc) from exc
    except (item_time.TimeSpentRequired, item_time.UpdatedConfirmRequired) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=exc.detail()) from exc
    except item_done_on.DoneOnError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AssignmentNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (AssignmentError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    newly_affected = sorted(
        version_notes.affected_cves(db, client_id=client_id, advisory_id=advisory_id) - affected_before
    )
    item = item_state(db, advisory_id, client_id, current_user)
    label = STATUS_LABELS.get(item.status, item.status)
    if item.stage is None:
        return ItemStatusResponse(status=item.status, stage=None, assignee=None, still_mine=False,
                                  message=f"Marked {label}: done.", newly_affected=newly_affected)
    on_stage = item.review if item.stage == "review" else item.update
    # The stage as people see it (stored values stay review / update).
    stage_label = STAGE_LABELS[item.stage]
    still_mine = on_stage.assignee_id == current_user.id
    if still_mine:
        message = f"Moved to {label}; you're assigned to {stage_label} too."
    elif on_stage.assignee:
        message = f"Moved to {label}; assigned to {on_stage.assignee}."
    else:
        message = f"Moved to {label}; {stage_label} not assigned yet."
    return ItemStatusResponse(status=item.status, stage=item.stage, assignee=on_stage.assignee,
                              still_mine=still_mine, message=message, newly_affected=newly_affected)


class ClientOption(BaseModel):
    id: int
    name: str


@router.get("/clients", response_model=list[ClientOption])
def get_workflow_clients(db: Session = Depends(get_db)):
    """The clients that have work items, for the client filters."""
    return [ClientOption(id=client_id, name=name) for client_id, name in client_options(db)]
