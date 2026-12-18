"""
My Workspace / Workflow / Calendar: changing an item's client status
(one advisory + one client) in one step. The change itself is
app/services/item_status.change_item_status -- the same path as a status
set on the advisory or client page -- committed here (the item route).
"""

from sqlalchemy.orm import Session

from app.db.models import User
from app.services import patch_schedule
from app.services.item_status import ITEM_STATUS_CHOICES, change_item_status

__all__ = ["ITEM_STATUS_CHOICES", "set_item_status"]


def set_item_status(
    db: Session,
    *,
    advisory_id: int,
    client_id: int,
    status: str,
    user: User,
    planned: "patch_schedule.Planned | None" = None,
    times: int | None = None,
    done_on=None,
    confirmed: bool = False,
) -> int:
    """Returns how many CVEs changed. times: the item's remediation time
    (minutes; None: not sent) when this makes it Updated
    (TimeSpentRequired without; the route rolls back). Commits."""
    result = change_item_status(db, advisory_id=advisory_id, client_id=client_id, status=status, user=user,
                                planned=planned, times=times, done_on=done_on, confirmed=confirmed)
    db.commit()
    return len(result.changes)
