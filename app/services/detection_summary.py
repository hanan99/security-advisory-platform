from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from app.db.models import AdvisoryEvent
from app.services.advisory_events import (
    list_advisory_events,
)


@dataclass(frozen=True)
class DetectionSummary:
    new_relevant: list[AdvisoryEvent]
    new_priority: list[AdvisoryEvent]

    updated_relevant: list[AdvisoryEvent]
    updated_priority: list[AdvisoryEvent]


def build_detection_summary(
    db: Session,
    *,
    vendor: str,
    since: datetime,
    until: datetime,
    min_cvss: float = 7.0,
) -> DetectionSummary:
    if not 0 <= min_cvss <= 10:
        raise ValueError(
            "min_cvss must be between 0 and 10"
        )

    new_relevant = list_advisory_events(
        db,
        event_type="created",
        vendor=vendor,
        since=since,
        until=until,
        relevant_only=True,
    )

    updated_relevant = list_advisory_events(
        db,
        event_type="updated",
        vendor=vendor,
        since=since,
        until=until,
        relevant_only=True,
    )

    new_priority = [
        event
        for event in new_relevant
        if (
            event.advisory.cvss is not None
            and event.advisory.cvss >= min_cvss
        )
    ]

    updated_priority = [
        event
        for event in updated_relevant
        if (
            event.advisory.cvss is not None
            and event.advisory.cvss >= min_cvss
        )
    ]

    return DetectionSummary(
        new_relevant=new_relevant,
        new_priority=new_priority,
        updated_relevant=updated_relevant,
        updated_priority=updated_priority,
    )