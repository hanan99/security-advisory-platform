"""The two stages' assignments as they appear in client lists (the
advisory page's "Potentially affected clients", the Review Queue's "By
client" view)."""

from datetime import datetime

from pydantic import BaseModel

from app.services.assignments import StageAssignment


class StageAssignmentResponse(BaseModel):
    assignee_id: int | None = None
    assignee: str | None = None
    assigned_by: str | None = None
    assigned_at: datetime | None = None


def stage_response(stage: StageAssignment | None) -> StageAssignmentResponse:
    if stage is None:
        return StageAssignmentResponse()
    return StageAssignmentResponse(**stage.__dict__)
