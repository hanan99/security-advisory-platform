from datetime import datetime

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status,
)
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db.models import User
from app.db.session import get_db
from app.api.auth import get_current_user
from app.services.saved_searches import (
    create_saved_search,
    delete_saved_search,
    get_saved_search,
    list_saved_searches,
)


router = APIRouter(
    prefix="/api/saved-searches",
    tags=["saved-searches"],
    # Every route here returns or changes data, so all of them need a
    # logged-in user. Declared on the router rather than per route so a
    # route added later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)

# Saved searches are personal: each route works only on the logged-in
# user's own searches (app/services/saved_searches.py). Someone else's
# saved search is a 404, exactly like one that doesn't exist.


class SavedSearchFilters(BaseModel):
    search_query: str | None = None
    # One vendor (older saved searches) or several.
    vendor: str | list[str] | None = None
    severity: str | None = None

    min_cvss: float | None = Field(
        default=None,
        ge=0,
        le=10,
    )

    workflow_status: str | None = None
    relevant_only: bool = False
    product: str | None = None
    published_from: str | None = None
    published_to: str | None = None
    # With both date ranges set, the list matches published OR updated
    # (app/services/advisory_relevance.py), so a saved search must keep
    # both to bring back the same results.
    updated_from: str | None = None
    updated_to: str | None = None
    # "Detected today" (relative: always the day the search is opened).
    detected_today: bool | None = None
    # "Detected in the last N days" (relative, like detected_today).
    detected_days: int | None = Field(default=None, ge=1, le=31)
    # "Priority queue": monitored products, CVSS >= 7.0.
    priority: bool | None = None
    # "Has potentially affected clients" (the dashboard's "To check").
    potential_clients: bool | None = None

class SavedSearchCreate(BaseModel):
    # No owner field: the server sets it from the logged-in user. A
    # created_by sent by an older dashboard is ignored (not an error),
    # so the API and the frontend can be deployed in either order.
    name: str
    filters: SavedSearchFilters



class SavedSearchResponse(BaseModel):
    id: int
    name: str
    created_by: str
    filters: SavedSearchFilters
    created_at: datetime
    updated_at: datetime


def _to_response(
    saved_search,
) -> SavedSearchResponse:
    return SavedSearchResponse(
        id=saved_search.id,
        name=saved_search.name,
        created_by=saved_search.created_by,
        filters=saved_search.filters,
        created_at=saved_search.created_at,
        updated_at=saved_search.updated_at,
    )


@router.get(
    "/",
    response_model=list[SavedSearchResponse],
)
def get_saved_searches(
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    return [
        _to_response(saved_search)
        for saved_search
        in list_saved_searches(
            db,
            owner=current_user,
        )
    ]


@router.post(
    "/",
    response_model=SavedSearchResponse,
    status_code=status.HTTP_201_CREATED,
)
def save_search(
    request: SavedSearchCreate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    try:
        saved_search = create_saved_search(
            db,
            owner=current_user,
            name=request.name,
            filters=request.filters.model_dump(
                exclude_none=True
            ),
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    return _to_response(saved_search)


@router.get(
    "/{saved_search_id}",
    response_model=SavedSearchResponse,
)
def get_saved_search_by_id(
    saved_search_id: int,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    try:
        saved_search = get_saved_search(
            db,
            owner=current_user,
            saved_search_id=saved_search_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    return _to_response(saved_search)


@router.delete(
    "/{saved_search_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_saved_search(
    saved_search_id: int,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    try:
        delete_saved_search(
            db,
            owner=current_user,
            saved_search_id=saved_search_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc