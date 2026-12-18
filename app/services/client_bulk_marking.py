"""Advisory page, "Potentially affected clients": mark a client + CVE
rows at once, as Affected or as Not affected -- for all the advisory's
clients, or for one client. It changes existing decisions too:

- Not affected: not-checked rows, and Affected rows still at Reviewing
  (who = the user, now). Affected rows at Scheduled / Updated (planned or
  done) stay; rows already Not affected stay.
- Affected (Reviewing): not-checked rows, and Not affected rows -- by
  hand or automatic (Not applicable rule, backfill). Affected rows stay,
  whatever their status.
- Notes and recorded times on a row are kept and don't block it.
- Not affected is the analyst's own mark (auto / backfill flags cleared).
- The rows are the advisory page's: clients with the advisory's vendor x
  the advisory's CVEs.
- The workflow history gets one row per change (the database trigger,
  the session's actor); ONE audit entry for the whole action. Then the
  automatic completion runs as for a single change (a new affected client
  can reopen a Completed advisory).
- In the caller's transaction (the route commits once).
- Each row goes through the per-CVE tick's code (one shared path), so a
  bulk mark and the same marks made one by one leave identical rows and
  history; the audit differs on purpose: one entry for the whole action.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    CVE,
    Advisory,
    AdvisoryCVE,
    ClientCVETracking,
    ClientVendor,
    User,
)
from app.services.advisory_completion import sync_advisory_completion
from app.services.audit import add_audit_log
from app.services.client_cve_tracking import update_client_cve_tracking

AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
MARKS = (AFFECTED, NOT_AFFECTED)
INITIAL_STATUS = "REVIEWING"

# Not CLIENT_*: the entry holds counts and the advisory's reference only.
AUDIT_ENTITY = "ADVISORY_CLIENT_MARKING"


class MarkingError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


@dataclass
class MarkingPlan:
    # (client id, cve db id, existing row or None) to mark.
    rows: list[tuple[int, int, ClientCVETracking | None]]
    clients: int
    # Of rows: not checked yet / switched from the other decision
    # (Affected at Reviewing, or Not affected), of which automatic ones.
    not_checked: int = 0
    switched: int = 0
    switched_automatic: int = 0
    # Rows that stay: Affected at Scheduled / Updated (marking Not
    # affected), or already carrying the mark.
    in_work: int = 0
    already: int = 0


def plan_marking(
    db: Session, advisory: Advisory, mark: str, client_id: int | None = None
) -> MarkingPlan:
    if mark not in MARKS:
        raise MarkingError("Mark must be affected or not_affected.")
    clients = set(
        db.scalars(select(ClientVendor.client_id).where(ClientVendor.vendor_id == advisory.vendor_id))
    )
    if client_id is not None:
        if client_id not in clients:
            raise MarkingError("This client doesn't have the advisory's vendor.", status_code=404)
        clients = {client_id}
    cve_ids = list(db.scalars(select(AdvisoryCVE.cve_id).where(AdvisoryCVE.advisory_id == advisory.id)))
    plan = MarkingPlan(rows=[], clients=0)
    if not clients or not cve_ids:
        return plan

    existing = {
        (row.client_id, row.cve_id): row
        for row in db.scalars(
            select(ClientCVETracking).where(
                ClientCVETracking.advisory_id == advisory.id,
                ClientCVETracking.client_id.in_(clients),
            )
        )
    }

    for client in sorted(clients):
        for cve_id in cve_ids:
            row = existing.get((client, cve_id))
            affected = row is not None and row.is_affected
            not_affected = row is not None and not row.is_affected and row.not_affected_at is not None
            if not affected and not not_affected:
                plan.not_checked += 1
            elif mark == NOT_AFFECTED and affected:
                if (row.status or INITIAL_STATUS) != INITIAL_STATUS:
                    plan.in_work += 1  # Scheduled / Updated: real work
                    continue
                plan.switched += 1
            elif mark == AFFECTED and not_affected:
                plan.switched += 1
                if row.auto_not_affected or row.not_affected_backfill:
                    plan.switched_automatic += 1
            else:
                plan.already += 1
                continue
            plan.rows.append((client, cve_id, row))
    plan.clients = len({client for client, _cve, _row in plan.rows})
    return plan


def mark_rows(
    db: Session,
    *,
    advisory: Advisory,
    mark: str,
    user: User,
    client_id: int | None = None,
) -> MarkingPlan:
    plan = plan_marking(db, advisory, mark, client_id)
    if not plan.rows:
        return plan

    # Row by row through the same code as the per-CVE "Affected" / "Not
    # affected" ticks (client_cve_tracking.update_client_cve_tracking):
    # the same rules, the analyst's own mark (auto / backfill flags
    # cleared), who and when.
    identifiers = dict(db.execute(
        select(CVE.id, CVE.cve_id).where(CVE.id.in_({cve_id for _client, cve_id, _row in plan.rows}))).all())
    for client, cve_id, _row in plan.rows:
        update_client_cve_tracking(
            db, client_id=client, advisory_id=advisory.id, cve_identifier=identifiers[cve_id],
            is_affected=True if mark == AFFECTED else None, not_affected=True if mark == NOT_AFFECTED else None,
            user_id=user.id,
        )
    db.flush()

    add_audit_log(
        db,
        user=user,
        action="BULK_CLIENT_MARKING",
        entity_type=AUDIT_ENTITY,
        entity_id=advisory.id,
        changes={
            "mark": mark,
            "count": len(plan.rows),
            "clients": plan.clients,
            "switched": plan.switched,
            "kept": plan.in_work + plan.already,
            "advisory_ref": advisory.advisory_id,
            "one_client": client_id is not None,
        },
    )

    # As for a single change: new affected clients can reopen a Completed
    # advisory; completion is checked either way.
    sync_advisory_completion(db, [advisory.id], reopen=(mark == AFFECTED))
    return plan
