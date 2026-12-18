from datetime import datetime, timedelta

from fastapi import (
    APIRouter,
    Depends,
    Query,
)
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.api.auth import get_current_user
from app.services.advisory_events import (
    LOCAL_TZ,
    list_advisory_events,
    list_detected_advisories,
    list_todays_advisories,
    local_days_bounds,
)
from app.services.advisory_tracking import (
    DEFAULT_STATUS,
    effective_cvss,
    effective_severity,
    is_cvss_na,
)


router = APIRouter(
    prefix="/api/advisory-events",
    tags=["advisory-events"],
    # Every route here returns data, so all of them need a logged-in
    # user. Declared on the router rather than per route so a route added
    # later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)


class AdvisoryEventResponse(BaseModel):
    id: int
    event_type: str
    detected_at: datetime
    changes: dict | None

    advisory_id: int
    vendor: str
    vendor_advisory_id: str
    title: str
    cves: list[str]
    cvss: float | None
    severity: str | None


class TodayAdvisoryItem(BaseModel):
    advisory_id: int
    vendor: str
    vendor_advisory_id: str
    title: str
    cves: list[str]
    cvss: float | None
    severity: str | None
    # "CVSS N/A" set by hand: cvss is None, shown "N/A".
    cvss_na: bool = False
    label: str  # "New" or "Updated"
    detected_at: datetime
    workflow_status: str


class TodayAdvisoriesResponse(BaseModel):
    day: str  # the Europe/Rome date
    total: int  # all of today's advisories, whatever the limit
    items: list[TodayAdvisoryItem]


class RecentAdvisoriesResponse(BaseModel):
    # The Europe/Rome days covered, both included.
    date_from: str
    date_to: str
    total: int  # all of them, whatever the limit
    items: list[TodayAdvisoryItem]


def _today_item(item) -> TodayAdvisoryItem:
    return TodayAdvisoryItem(
        advisory_id=item.advisory.id,
        vendor=item.advisory.vendor.name,
        vendor_advisory_id=item.advisory.advisory_id,
        title=item.advisory.title,
        cves=[link.cve.cve_id for link in item.advisory.cve_links],
        cvss=effective_cvss(item.advisory),
        severity=effective_severity(item.advisory),
        cvss_na=is_cvss_na(item.advisory),
        label=item.label,
        detected_at=item.detected_at,
        workflow_status=(
            item.advisory.tracking.status
            if item.advisory.tracking is not None
            else DEFAULT_STATUS
        ),
    )


@router.get(
    "/today",
    response_model=TodayAdvisoriesResponse,
)
def get_todays_advisories(
    limit: int | None = Query(default=None, ge=1),
    # Only advisories for monitored products (the dashboard's card).
    relevant_only: bool = False,
    db: Session = Depends(get_db),
):
    """Advisories created or updated today (Europe/Rome), by when our
    system detected them; each once, latest change first. `limit` only
    shortens the list -- `total` always counts them all."""
    total, today = list_todays_advisories(
        db, limit=limit, relevant_only=relevant_only
    )

    return TodayAdvisoriesResponse(
        day=datetime.now(LOCAL_TZ).date().isoformat(),
        total=total,
        items=[_today_item(item) for item in today],
    )


@router.get(
    "/recent",
    response_model=RecentAdvisoriesResponse,
)
def get_recent_advisories(
    # The last `days` calendar days (Europe/Rome), today included.
    days: int = Query(default=7, ge=1, le=31),
    limit: int | None = Query(default=None, ge=1),
    relevant_only: bool = False,
    db: Session = Depends(get_db),
):
    """Today's CVEs' rules over the last `days` days: advisories created
    or updated then, by when our system detected them; each once, latest
    change first. The dashboard's "Last 7 days" card."""
    start, end = local_days_bounds(days)
    total, items = list_detected_advisories(
        db, start, end, limit=limit, relevant_only=relevant_only
    )
    return RecentAdvisoriesResponse(
        date_from=start.astimezone(LOCAL_TZ).date().isoformat(),
        date_to=(end.astimezone(LOCAL_TZ).date() - timedelta(days=1)).isoformat(),
        total=total,
        items=[_today_item(item) for item in items],
    )


@router.get(
    "/",
    response_model=list[AdvisoryEventResponse],
)
def get_advisory_events(
    event_type: str | None = None,
    since: datetime | None = None,
    relevant_only: bool = False,
    min_cvss: float | None = Query(
        default=None,
        ge=0,
        le=10,
    ),
    db: Session = Depends(get_db),
):
    events = list_advisory_events(
        db,
        event_type=event_type,
        since=since,
        relevant_only=relevant_only,
        min_cvss=min_cvss,
    )

    return [
        AdvisoryEventResponse(
            id=event.id,
            event_type=event.event_type,
            detected_at=event.detected_at,
            changes=event.changes,

            advisory_id=event.advisory.id,
            vendor=event.advisory.vendor.name,
            vendor_advisory_id=(
                event.advisory.advisory_id
            ),
            title=event.advisory.title,
            cves=[
                link.cve.cve_id
                for link
                in event.advisory.cve_links
            ],
            cvss=event.advisory.cvss,
            severity=event.advisory.severity,
        )
        for event in events
    ]