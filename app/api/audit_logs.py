from datetime import datetime
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)
from pydantic import BaseModel, Field
from sqlalchemy import (
    func,
    select,
)
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.models import (
    AuditLog,
    User,
)
from app.db.session import get_db
from app.services.audit_search import CveSearchError, cve_filter


router = APIRouter(
    prefix="/api/audit-logs",
    tags=["audit-logs"],
    # Every route here returns data, so all of them need a logged-in
    # user. Declared on the router rather than per route so a route added
    # later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)


class AuditLogItem(BaseModel):
    id: int
    username: str
    action: str
    entity_type: str
    entity_id: str | None
    changes: dict[str, Any] | None
    created_at: datetime


class AuditLogListResponse(BaseModel):
    items: list[AuditLogItem] = Field(
        default_factory=list
    )
    total: int
    limit: int
    offset: int


@router.get(
    "/",
    response_model=AuditLogListResponse,
)
def list_audit_logs(
    entity_type: str | None = Query(
        default=None
    ),
    username: str | None = Query(
        default=None
    ),
    # A CVE number or part of it (app/services/audit_search.py): entries
    # about that CVE and about the advisories that contain it.
    cve: str | None = Query(
        default=None
    ),
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
    offset: int = Query(
        default=0,
        ge=0,
    ),
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    # Report exports were audited until 2026-11-19 (REPORT / EXPORT); not
    # shown any more. The retention job removes them within 7 days.
    filters = [AuditLog.entity_type != "REPORT"]

    if entity_type:
        wanted = entity_type.strip().upper()
        # "Advisory workflow" includes the bulk changes' summary entries;
        # "Client CVE" includes the advisory page's marking of many rows.
        together = {
            "ADVISORY_WORKFLOW": ("ADVISORY_WORKFLOW", "ADVISORY_WORKFLOW_BULK"),
            "CLIENT_CVE_TRACKING": ("CLIENT_CVE_TRACKING", "ADVISORY_CLIENT_MARKING"),
        }
        filters.append(
            AuditLog.entity_type.in_(together[wanted])
            if wanted in together
            else AuditLog.entity_type == wanted
        )

    if cve and cve.strip():
        try:
            filters.append(cve_filter(db, cve))
        except CveSearchError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if username:
        filters.append(
            func.lower(
                AuditLog.username
            ).contains(
                username
                .strip()
                .lower()
            )
        )

    count_statement = select(
        func.count(AuditLog.id)
    )

    if filters:
        count_statement = (
            count_statement.where(
                *filters
            )
        )

    total = db.scalar(
        count_statement
    ) or 0

    statement = (
        select(AuditLog)
        .order_by(
            AuditLog.created_at.desc(),
            AuditLog.id.desc(),
        )
        .limit(limit)
        .offset(offset)
    )

    if filters:
        statement = statement.where(
            *filters
        )

    logs = db.scalars(
        statement
    ).all()

    return AuditLogListResponse(
        items=[
            AuditLogItem(
                id=log.id,
                username=log.username,
                action=log.action,
                entity_type=log.entity_type,
                entity_id=log.entity_id,
                changes=log.changes,
                created_at=log.created_at,
            )
            for log in logs
        ],
        total=total,
        limit=limit,
        offset=offset,
    )