from datetime import datetime

from fastapi import (
    APIRouter,
    Depends,
)
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.session import get_db
from app.services import system_health

router = APIRouter(
    prefix="/api/system-health",
    tags=["system-health"],
    # Declared on the router so a route added later can't be left open
    # by mistake (see app/api/vendors.py).
    dependencies=[Depends(get_current_user)],
)


class WindowVendor(BaseModel):
    slug: str
    vendor: str
    status: str
    result: str
    seconds: int | None
    fetched: int | None
    saved: int | None
    error_message: str | None
    info_message: str | None = None


class CollectionWindow(BaseModel):
    id: int
    job: str
    started_at: datetime
    finished_at: datetime | None
    duration_seconds: int | None
    status: str
    summary: str
    vendors: list[WindowVendor]


class VendorHealth(BaseModel):
    slug: str
    vendor: str
    status: str
    last_run_at: datetime | None
    last_success_at: datetime | None
    overdue: bool
    error_message: str | None
    info_message: str | None = None


class BackupHealth(BaseModel):
    status: str
    last_run_at: datetime | None
    last_finished_at: datetime | None
    duration_seconds: int | None
    last_success_at: datetime | None
    restore_test_passed: bool | None
    backups_kept: int | None
    summary: str
    overdue: bool


class ProductSyncHealth(BaseModel):
    status: str
    last_run_at: datetime | None
    last_finished_at: datetime | None
    duration_seconds: int | None
    last_success_at: datetime | None
    products_added: int | None
    summary: str
    overdue: bool


class AuditRetentionHealth(BaseModel):
    status: str
    last_run_at: datetime | None
    last_finished_at: datetime | None
    duration_seconds: int | None
    last_success_at: datetime | None
    summary: str
    overdue: bool


class ScheduleInfo(BaseModel):
    next_window_at: datetime | None
    window_times: list[str]
    collect_timer: str
    next_backup_at: datetime | None
    backup_random_delay_minutes: int
    backup_timer: str
    next_product_sync_at: datetime | None = None
    product_sync_timer: str = ""
    next_audit_retention_at: datetime | None = None
    audit_retention_timer: str = ""


class SystemHealth(BaseModel):
    generated_at: datetime
    ok: bool
    problems: list[str]
    windows: list[CollectionWindow]
    vendors: list[VendorHealth]
    backup: BackupHealth
    product_sync: ProductSyncHealth
    audit_retention: AuditRetentionHealth
    schedule: ScheduleInfo


class SystemHealthSummary(BaseModel):
    problem_count: int


@router.get(
    "/",
    response_model=SystemHealth,
)
def get_system_health(
    db: Session = Depends(get_db),
):
    return system_health.build_report(db)


# For the sidebar's warning indicator, on every page.
@router.get(
    "/summary",
    response_model=SystemHealthSummary,
)
def get_system_health_summary(
    db: Session = Depends(get_db),
):
    return SystemHealthSummary(
        problem_count=system_health.problem_count(db),
    )
