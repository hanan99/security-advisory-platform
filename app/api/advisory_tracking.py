from datetime import datetime, timedelta
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.db.session import get_db
from app.services.advisory_tracking import (
    DEFAULT_STATUS,
    clear_cvss_override,
    clear_manual_severity,
    cvss_label,
    set_advisory_status,
    set_cvss_override,
    set_manual_severity,
)
from app.api.advisories import AdvisoryQuery, advisory_query
from app.services import advisory_bulk_status as bulk
from app.services import client_bulk_marking as marking
from app.services.not_applicable_clients import after_analyst_status, plan_marks
from app.services.advisory_relevance import count_advisories, matching_advisory_ids
from app.services.advisory_completion import (
    sync_advisory_completion,
)

from app.api.auth import get_current_user

from app.db.models import (
    Advisory,
    User,
)

from app.services.audit import (
    add_audit_log,
)


router = APIRouter(
    prefix="/api/advisories",
    tags=["advisory-tracking"],
    # Every route here changes data, so all of them need a logged-in
    # user. The routes also take current_user themselves (for the audit
    # log); FastAPI caches the dependency, so it runs once per request.
    dependencies=[Depends(get_current_user)],
)


AdvisoryStatus = Literal[
    "NEW",
    "REVIEWING",
    "APPLICABLE",
    "NOT_APPLICABLE",
    "COMPLETED",
]


class AdvisoryTrackingUpdate(BaseModel):
    status: AdvisoryStatus


class AdvisoryTrackingResponse(BaseModel):
    advisory_id: int
    status: AdvisoryStatus
    reviewed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AdvisoryCvssOverrideUpdate(BaseModel):
    # A score, or na: true ("CVSS N/A", no score) without one.
    cvss: float | None = None
    na: bool = False


class AdvisoryCvssOverrideResponse(BaseModel):
    advisory_id: int
    cvss_override: float | None
    cvss_na: bool
    severity_override: str | None
    cvss_override_set_by: str | None
    cvss_override_set_at: datetime | None


ManualSeverity = Literal[
    "Critical",
    "High",
    "Medium",
    "Low",
    "None",
]


class AdvisoryManualSeverityUpdate(BaseModel):
    severity: ManualSeverity


class AdvisoryManualSeverityResponse(BaseModel):
    advisory_id: int
    manual_severity: str | None
    manual_severity_set_by: str | None
    manual_severity_set_at: datetime | None


def _cvss_response(tracking) -> AdvisoryCvssOverrideResponse:
    return AdvisoryCvssOverrideResponse(
        advisory_id=tracking.advisory_id,
        cvss_override=tracking.cvss_override,
        cvss_na=tracking.cvss_na,
        severity_override=tracking.severity_override,
        cvss_override_set_by=tracking.cvss_override_set_by,
        cvss_override_set_at=tracking.cvss_override_set_at,
    )


def _severity_response(tracking) -> AdvisoryManualSeverityResponse:
    return AdvisoryManualSeverityResponse(
        advisory_id=tracking.advisory_id,
        manual_severity=tracking.manual_severity,
        manual_severity_set_by=tracking.manual_severity_set_by,
        manual_severity_set_at=tracking.manual_severity_set_at,
    )


def _advisory_or_404(db: Session, advisory_id: int) -> Advisory:
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"Advisory {advisory_id} "
                "does not exist"
            ),
        )

    return advisory


@router.put(
    "/{advisory_id}/tracking",
    response_model=AdvisoryTrackingResponse,
)
def update_advisory_tracking(
    advisory_id: int,
    request: AdvisoryTrackingUpdate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"Advisory {advisory_id} "
                "does not exist"
            ),
        )

    old_status = (
        advisory.tracking.status
        if advisory.tracking is not None
        else DEFAULT_STATUS
    )

    try:
        tracking = set_advisory_status(
            db,
            advisory_id=advisory_id,
            status=request.status,
        )

    except ValueError as exc:
        db.rollback()

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    new_status = tracking.status

    # Not applicable: the clients without work on it become Not affected;
    # any other status puts those marks back to Not checked.
    after_analyst_status(db, advisory_id, new_status, current_user)

    if old_status != new_status:
        add_audit_log(
            db,
            user=current_user,
            action="STATUS_CHANGE",
            entity_type=(
                "ADVISORY_WORKFLOW"
            ),
            entity_id=advisory_id,
            changes={
                "status": {
                    "old": old_status,
                    "new": new_status,
                }
            },
        )

    # Set to APPLICABLE while every affected client is already
    # UPDATED: completed straight away (a separate "system" entry).
    # Set to New / Reviewing by hand: respected (no bounce back).
    sync_advisory_completion(
        db,
        [advisory_id],
        reopen=False,
        complete_from=("APPLICABLE",),
    )

    # Workflow change + audit entries
    # are committed together.
    db.commit()
    db.refresh(tracking)

    return AdvisoryTrackingResponse(
        advisory_id=tracking.advisory_id,
        status=tracking.status,
        reviewed_at=tracking.reviewed_at,
        created_at=tracking.created_at,
        updated_at=tracking.updated_at,
    )


@router.put(
    "/{advisory_id}/cvss-override",
    response_model=AdvisoryCvssOverrideResponse,
)
def update_advisory_cvss_override(
    advisory_id: int,
    request: AdvisoryCvssOverrideUpdate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"Advisory {advisory_id} "
                "does not exist"
            ),
        )

    if request.na == (request.cvss is not None):
        raise HTTPException(
            status_code=400,
            detail="Give either a CVSS score or N/A.",
        )

    # A number, "N/A" or None (the collected score).
    old_cvss = cvss_label(advisory)

    try:
        tracking = set_cvss_override(
            db,
            advisory_id=advisory_id,
            cvss=request.cvss,
            set_by=current_user.username,
        )

    except ValueError as exc:
        db.rollback()

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    add_audit_log(
        db,
        user=current_user,
        action="CVSS_OVERRIDE",
        entity_type="ADVISORY_CVSS",
        entity_id=advisory_id,
        changes={
            "cvss_override": {
                "old": old_cvss,
                "new": cvss_label(advisory),
            }
        },
    )

    # Override + audit entry are
    # committed together.
    db.commit()
    db.refresh(tracking)

    return _cvss_response(tracking)


@router.delete(
    "/{advisory_id}/cvss-override",
    response_model=AdvisoryCvssOverrideResponse,
)
def remove_advisory_cvss_override(
    advisory_id: int,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    advisory = db.get(
        Advisory,
        advisory_id,
    )

    if advisory is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"Advisory {advisory_id} "
                "does not exist"
            ),
        )

    old_cvss = cvss_label(advisory)

    try:
        tracking = clear_cvss_override(
            db,
            advisory_id=advisory_id,
        )

    except ValueError as exc:
        db.rollback()

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    if old_cvss is not None:
        add_audit_log(
            db,
            user=current_user,
            action="CVSS_OVERRIDE_CLEARED",
            entity_type="ADVISORY_CVSS",
            entity_id=advisory_id,
            changes={
                "cvss_override": {
                    "old": old_cvss,
                    "new": None,
                }
            },
        )

    db.commit()
    db.refresh(tracking)

    return _cvss_response(tracking)


# A manual change is not a vendor update: no advisory event, nothing in
# Today's CVEs / Last 7 days (only advisory_tracking changes). The
# workflow history row is written by a database trigger (migration
# 1c4e7a9b3d2f).
@router.put(
    "/{advisory_id}/manual-severity",
    response_model=AdvisoryManualSeverityResponse,
)
def update_advisory_manual_severity(
    advisory_id: int,
    request: AdvisoryManualSeverityUpdate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    advisory = _advisory_or_404(db, advisory_id)

    old_severity = (
        advisory.tracking.manual_severity
        if advisory.tracking is not None
        else None
    )

    try:
        tracking = set_manual_severity(
            db,
            advisory_id=advisory_id,
            severity=request.severity,
            set_by=current_user.username,
        )

    except ValueError as exc:
        db.rollback()

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    add_audit_log(
        db,
        user=current_user,
        action="SEVERITY_OVERRIDE",
        entity_type="ADVISORY_SEVERITY",
        entity_id=advisory_id,
        changes={
            "manual_severity": {
                "old": old_severity,
                "new": tracking.manual_severity,
            }
        },
    )

    db.commit()
    db.refresh(tracking)

    return _severity_response(tracking)


@router.delete(
    "/{advisory_id}/manual-severity",
    response_model=AdvisoryManualSeverityResponse,
)
def remove_advisory_manual_severity(
    advisory_id: int,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    advisory = _advisory_or_404(db, advisory_id)

    old_severity = (
        advisory.tracking.manual_severity
        if advisory.tracking is not None
        else None
    )

    try:
        tracking = clear_manual_severity(
            db,
            advisory_id=advisory_id,
        )

    except ValueError as exc:
        db.rollback()

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    if old_severity is not None:
        add_audit_log(
            db,
            user=current_user,
            action="SEVERITY_OVERRIDE_CLEARED",
            entity_type="ADVISORY_SEVERITY",
            entity_id=advisory_id,
            changes={
                "manual_severity": {
                    "old": old_severity,
                    "new": None,
                }
            },
        )

    db.commit()
    db.refresh(tracking)

    return _severity_response(tracking)

# ---------------------------------------------------------------------
# Bulk workflow status (Advisories page): app/services/advisory_bulk_status.py.
# POST routes, so the write guard lets CVE users only (403 otherwise).
# ---------------------------------------------------------------------

BulkStatus = Literal[
    "NEW",
    "REVIEWING",
    "APPLICABLE",
    "NOT_APPLICABLE",
    "COMPLETED",
]

# Skipped advisories listed in the answer (the count is always exact).
SKIPPED_SHOWN = 200


class BulkStatusRequest(BaseModel):
    status: BulkStatus
    # The rows selected; ignored with all_matching.
    advisory_ids: list[int] = []
    # Every advisory matching the search given as query parameters
    # (the list's own: GET /api/advisories/ takes the same ones).
    all_matching: bool = False


class BulkSkippedItem(BaseModel):
    id: int
    vendor: str
    advisory_id: str
    title: str


class BulkStatusResponse(BaseModel):
    status: str
    # How many advisories the request covered.
    selected: int
    changed: int
    skipped: int
    unchanged: int
    skipped_reason: str
    skipped_items: list[BulkSkippedItem] = []
    # None when nothing changed.
    action_id: int | None = None
    undo_until: datetime | None = None


class BulkUndoResponse(BaseModel):
    action_id: int
    changed: int
    # Changed since by someone, or now with client work: kept.
    skipped: int
    skipped_items: list[BulkSkippedItem] = []


def _skipped_items(db: Session, ids: list[int]) -> list[BulkSkippedItem]:
    if not ids:
        return []
    advisories = db.scalars(
        select(Advisory)
        .where(Advisory.id.in_(ids[:SKIPPED_SHOWN]))
        .options(joinedload(Advisory.vendor))
        .order_by(Advisory.id.desc())
    ).all()
    return [
        BulkSkippedItem(
            id=advisory.id,
            vendor=advisory.vendor.name,
            advisory_id=advisory.advisory_id,
            title=advisory.title,
        )
        for advisory in advisories
    ]


def _selected_ids(db: Session, request: BulkStatusRequest, query: AdvisoryQuery) -> list[int]:
    if not request.all_matching:
        ids = sorted(set(request.advisory_ids))
        if len(ids) > bulk.BULK_LIMIT:
            raise HTTPException(status_code=422, detail=bulk.too_many_message(len(ids)))
        return ids
    # One more than allowed: tells "too many" without loading them all.
    ids = matching_advisory_ids(db, limit=bulk.BULK_LIMIT + 1, **query.filters)
    if len(ids) > bulk.BULK_LIMIT:
        raise HTTPException(
            status_code=422,
            detail=bulk.too_many_message(count_advisories(db, **query.filters)),
        )
    return ids


def _bulk_error(db: Session, exc: bulk.BulkStatusError) -> HTTPException:
    db.rollback()
    return HTTPException(status_code=exc.status_code, detail=str(exc))


@router.post(
    "/bulk-status",
    response_model=BulkStatusResponse,
)
def apply_bulk_status(
    request: BulkStatusRequest,
    query: AdvisoryQuery = Depends(advisory_query),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Set the advisories' workflow status, in one transaction."""
    ids = _selected_ids(db, request, query)
    try:
        action, plan = bulk.apply_bulk_status(
            db,
            user=current_user,
            advisory_ids=ids,
            status=request.status,
            scope="all matching the search" if request.all_matching else "selected rows",
        )
    except bulk.BulkStatusError as exc:
        raise _bulk_error(db, exc) from exc

    db.commit()

    return BulkStatusResponse(
        status=request.status,
        selected=len(ids),
        changed=len(plan.change),
        skipped=len(plan.skipped),
        unchanged=len(plan.unchanged),
        skipped_reason=bulk.SKIP_WHY,
        skipped_items=_skipped_items(db, plan.skipped),
        action_id=action.id if action is not None else None,
        undo_until=(
            action.created_at + timedelta(minutes=bulk.UNDO_MINUTES)
            if action is not None
            else None
        ),
    )


@router.post(
    "/bulk-status/{action_id}/undo",
    response_model=BulkUndoResponse,
)
def undo_bulk_status(
    action_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Set back what a bulk change did (its author, for a few minutes)."""
    try:
        undo, changed, skipped = bulk.undo_bulk_status(
            db, user=current_user, action_id=action_id
        )
    except bulk.BulkStatusError as exc:
        raise _bulk_error(db, exc) from exc

    db.commit()

    return BulkUndoResponse(
        action_id=undo.id,
        changed=changed,
        skipped=len(skipped),
        skipped_items=_skipped_items(db, skipped),
    )


class NotApplicablePreview(BaseModel):
    # Client + CVE rows (and clients) that would become Not affected.
    rows_to_mark: int
    clients_to_mark: int
    # Clients with work on the advisory: they keep their status.
    clients_with_work: int


@router.get(
    "/{advisory_id}/clients/not-applicable-preview",
    response_model=NotApplicablePreview,
)
def not_applicable_preview(
    advisory_id: int,
    db: Session = Depends(get_db),
):
    """For the advisory page's confirmation before Not applicable:
    counts only."""
    _advisory_or_404(db, advisory_id)
    plan = plan_marks(db, advisory_id)
    return NotApplicablePreview(
        rows_to_mark=len(plan.rows),
        clients_to_mark=plan.clients_to_mark,
        clients_with_work=plan.clients_with_work,
    )


# ---------------------------------------------------------------------
# "Potentially affected clients": mark many rows at once, changing
# earlier decisions too (app/services/client_bulk_marking.py). The POST needs "edit" (403 for
# Delivery / Control room); the preview gives counts only.
# ---------------------------------------------------------------------

ClientMark = Literal["affected", "not_affected"]


class ClientMarkingRequest(BaseModel):
    mark: ClientMark
    # One client's rows only; None: every client of the advisory.
    client_id: int | None = None


class ClientMarkingResponse(BaseModel):
    # Rows (and clients) that change / changed.
    rows: int
    clients: int
    # Of rows: not checked yet / switched from the other decision (of
    # which automatic Not affected).
    not_checked: int
    switched: int
    switched_automatic: int
    # Rows that stay: Scheduled / Updated (Not affected only), already so.
    in_work: int
    already: int


def _marking_response(plan) -> ClientMarkingResponse:
    return ClientMarkingResponse(
        rows=len(plan.rows), clients=plan.clients, not_checked=plan.not_checked, switched=plan.switched,
        switched_automatic=plan.switched_automatic, in_work=plan.in_work, already=plan.already,
    )


@router.get(
    "/{advisory_id}/clients/marking-preview",
    response_model=ClientMarkingResponse,
)
def client_marking_preview(
    advisory_id: int,
    mark: ClientMark,
    client_id: int | None = None,
    db: Session = Depends(get_db),
):
    """For the confirmation: what marking would change (counts only)."""
    advisory = _advisory_or_404(db, advisory_id)
    try:
        return _marking_response(marking.plan_marking(db, advisory, mark, client_id))
    except marking.MarkingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post(
    "/{advisory_id}/clients/marking",
    response_model=ClientMarkingResponse,
)
def mark_clients(
    advisory_id: int,
    request: ClientMarkingRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """The rows of one client, or all, Affected or Not affected (changing
    earlier decisions, see client_bulk_marking), in one transaction."""
    advisory = _advisory_or_404(db, advisory_id)
    try:
        plan = marking.mark_rows(
            db, advisory=advisory, mark=request.mark, user=current_user, client_id=request.client_id
        )
    except marking.MarkingError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    db.commit()
    return _marking_response(plan)
