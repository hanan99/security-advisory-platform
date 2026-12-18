from datetime import date
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.advisories import (
    AdvisorySummaryResponse,
    advisory_summary,
)
from app.api.auth import get_current_user
from app.db.session import get_db
from app.services.review_queue import list_client_rows


from app.api.assignment_fields import StageAssignmentResponse, stage_response
from app.services.assignments import assignments_for

router = APIRouter(
    prefix="/api/review-queue",
    tags=["review-queue"],
    # Returns client data: every route needs a logged-in user.
    dependencies=[Depends(get_current_user)],
)


# The row's status; NOT_AFFECTED: no CVE marked affected, one marked Not
# affected (those rows come last).
ReviewQueueClientStatus = Literal[
    "REVIEWING",
    "SCHEDULED",
    "UPDATED",
    "NOT_AFFECTED",
]


class ReviewQueueClientItem(BaseModel):
    advisory: AdvisorySummaryResponse

    client_id: int
    client_name: str

    # Least advanced status over the advisory's CVEs.
    client_status: ReviewQueueClientStatus

    # Who works on it, per stage.
    review: StageAssignmentResponse = StageAssignmentResponse()
    update: StageAssignmentResponse = StageAssignmentResponse()


class ReviewQueueClientListResponse(BaseModel):
    items: list[ReviewQueueClientItem]
    total: int
    limit: int
    offset: int


@router.get(
    "/clients",
    response_model=ReviewQueueClientListResponse,
)
def get_review_queue_clients(
    client_id: int | None = None,
    # Repeat for several (client_status=REVIEWING&client_status=SCHEDULED);
    # none = every status.
    client_status: list[ReviewQueueClientStatus] | None = Query(
        default=None,
    ),
    relevant_only: bool = False,
    min_cvss: float | None = Query(
        default=None,
        ge=0,
        le=10,
    ),
    vendor: str | None = None,
    severity: str | None = None,
    published_from: date | None = None,
    published_to: date | None = None,
    updated_from: date | None = None,
    updated_to: date | None = None,
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
    offset: int = Query(
        default=0,
        ge=0,
    ),
    db: Session = Depends(get_db),
):
    try:
        rows, total = list_client_rows(
            db,
            client_id=client_id,
            client_statuses=client_status,
            relevant_only=relevant_only,
            min_cvss=min_cvss,
            vendor=vendor,
            severity=severity,
            published_from=published_from,
            published_to=published_to,
            updated_from=updated_from,
            updated_to=updated_to,
            limit=limit,
            offset=offset,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    assignments = assignments_for(
        db,
        {(advisory.id, client.id) for advisory, client, _ in rows},
    )

    return ReviewQueueClientListResponse(
        items=[
            ReviewQueueClientItem(
                advisory=advisory_summary(advisory),
                client_id=client.id,
                client_name=client.name or "",
                client_status=status,
                review=stage_response(
                    assignments.get((advisory.id, client.id), {}).get("review")
                ),
                update=stage_response(
                    assignments.get((advisory.id, client.id), {}).get("update")
                ),
            )
            for advisory, client, status in rows
        ],
        total=total,
        limit=limit,
        offset=offset,
    )
