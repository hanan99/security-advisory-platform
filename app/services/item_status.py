"""
The ONE path for a client status change (Reviewing / Scheduled /
Updated) of an item (one advisory + one client), whatever page it comes
from: the per-CVE route (advisory page, client page) and the item route
(Workflow, My Workspace, Calendar "Mark as Updated" / "Cancel schedule")
both call change_item_status. The same rules, the same popups' 409s, the
same Recent Changes line and history:

- every CVE of the advisory for the client gets the status, except the
  ones marked Not affected (by hand or automatic), which stay; Not checked
  ones become Affected (client_cve_tracking.set_item_cves_status); none
  left -> AssignmentError (400)
- Scheduled: one planned date for the item (patch_schedule; 409
  "planned_date_required" without, the scheduling dialog)
- Updated: one remediation time (item_time; 409 "time_spent_required"
  without, the time popup; Delivery optional) and the optional Done on;
  Analysis only clients: no time, a small confirmation instead (409
  "updated_confirm_required" until sent with confirmed)
- ONE audit entry: CLIENT_ITEM_STATUS "<advisory id>:<client id>"
  (status before -- MIXED when they differed -- and after, how many CVEs);
  the workflow history gets one row per CVE (database trigger)
- the automatic advisory completion, with the reopen rule
Not committed: the routes commit (and roll back on a 409 / 400).
"""

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AdvisoryCVE, User
from app.services import item_time, patch_schedule
from app.services.advisory_completion import sync_advisory_completion
from app.services.assignments import AssignmentError, AssignmentNotFound, _check_potential_client
from app.services.audit import add_audit_log
from app.services.client_cve_tracking import (
    ITEM_STATUS_AUDIT, VALID_STATUSES, CveChange, changeable_cves, reopens, set_item_cves_status,
)

ITEM_STATUS_CHOICES = ("REVIEWING", "SCHEDULED", "UPDATED")


@dataclass
class ItemStatusResult:
    # Every CVE that changed (before), the ones newly Affected ("CVE-..."),
    # and the advisories whose workflow status changed automatically.
    changes: list[CveChange] = field(default_factory=list)
    newly_affected: list[str] = field(default_factory=list)
    advisory_changes: list[tuple] = field(default_factory=list)


def change_item_status(
    db: Session, *, advisory_id: int, client_id: int, status: str, user: User,
    planned: "patch_schedule.Planned | None" = None, times: int | None = None, done_on=None,
    earlier: list[CveChange] | None = None, confirmed: bool = False,
) -> ItemStatusResult:
    """See the module. earlier: CVE changes the caller already made in
    this request (the per-CVE route's "Affected" tick on the clicked CVE)
    -- part of the same audit line, reopen and newly Affected."""
    status = (status or "").strip().upper()
    if status not in VALID_STATUSES:
        raise AssignmentError(f"Status must be one of {', '.join(ITEM_STATUS_CHOICES)}")
    _check_potential_client(db, advisory_id, client_id)
    cve_ids = list(db.scalars(select(AdvisoryCVE.cve_id).where(AdvisoryCVE.advisory_id == advisory_id)))
    if not cve_ids:
        raise AssignmentNotFound("This advisory has no CVEs")
    if not changeable_cves(db, client_id=client_id, advisory_id=advisory_id):
        raise AssignmentError("Every CVE of this advisory is Not affected for this client")

    # The item before the change (planned date, Updated CVEs).
    schedule_before = patch_schedule.snapshot(db, client_id, [advisory_id]) if patch_schedule.enabled() else {}
    time_before = item_time.snapshot(db, advisory_id, client_id, cve_ids)

    changes = list(earlier or [])
    seen = {c.cve_id for c in changes}
    changes += [c for c in set_item_cves_status(db, client_id=client_id, advisory_id=advisory_id, status=status,
                                                 user_id=user.id) if c.cve_id not in seen]

    # A Scheduled item needs its planned date (PlannedDateRequired); leaving
    # Scheduled clears it. An item becoming Updated needs its time
    # (TimeSpentRequired; Delivery optional, Analysis only none).
    patch_schedule.apply_status_change(db, client_id=client_id, before=schedule_before, planned=planned, user=user)
    item_time.apply_status_change(db, advisory_id=advisory_id, client_id=client_id, before=time_before,
                                  times=times, user=user, done_on=done_on, confirmed=confirmed)

    result = ItemStatusResult(changes=changes, newly_affected=[c.cve for c in changes if not c.old_affected])
    if changes:
        olds = {c.old_status for c in changes}
        add_audit_log(
            db, user=user, action="UPDATE", entity_type=ITEM_STATUS_AUDIT, entity_id=f"{advisory_id}:{client_id}",
            changes={"status": {"old": olds.pop() if len(olds) == 1 else "MIXED", "new": status},
                     "cve_count": len(changes)},
        )
        result.advisory_changes = sync_advisory_completion(db, [advisory_id], reopen=reopens(changes, status))
    return result
