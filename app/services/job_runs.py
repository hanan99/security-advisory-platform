"""
Records runs of the automatic jobs in job_runs, for the System Health
page (app/services/system_health.py).

Collection windows and catch-ups are recorded by app/scripts/collect.py
as the collector role, which may only add a "running" collection row and
finish it (row-level security, migration a7c2e4f9d1b8). So these
functions use plain INSERT ... RETURNING id and UPDATE ... WHERE id, and
read nothing else from job_runs. The nightly backup records itself from
deploy/backup/security-monitor-backup.sh; the audit log retention uses
these functions as the app's role.

Only job metadata is stored: statuses, vendor slugs, counts and fixed
result texts -- never exception messages, secrets or client data.
"""

from datetime import datetime

from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session

from app.db.models import CollectorRun, JobRun


COLLECTION_WINDOW = "collection-window"
CATCH_UP = "catch-up"
BACKUP = "backup"
# The monthly product sync (app/scripts/sync_products.py), also as the
# collector role (row-level security policies of migration e3b7d1a9c5f2).
PRODUCT_SYNC = "product-sync"
# The nightly audit log retention (app/scripts/audit_retention.py), as
# the app's role (table owner: row-level security doesn't apply).
AUDIT_RETENTION = "audit-retention"
COLLECTION_JOBS = (COLLECTION_WINDOW, CATCH_UP)

# Exit codes of app.scripts.collect_vendor that still saved advisories:
# 3 product list sync failed, 4 window not read to its end.
PARTIAL_EXIT_CODES = frozenset({3, 4})


def start_job_run(db: Session, job: str, *, started_at: datetime) -> int:
    job_run_id = db.execute(
        insert(JobRun)
        .values(job=job, status="running", started_at=started_at)
        .returning(JobRun.id)
    ).scalar_one()
    db.commit()
    return job_run_id


def finish_job_run(
    db: Session,
    job_run_id: int,
    *,
    status: str,
    finished_at: datetime,
    summary: str | None = None,
    details: dict | None = None,
) -> None:
    db.execute(
        update(JobRun)
        .where(JobRun.id == job_run_id)
        .values(
            status=status,
            finished_at=finished_at,
            summary=summary,
            details=details,
        )
    )
    db.commit()


def vendor_status(exit_code: int | None, run_status: str | None) -> str:
    """"success" | "partial" | "failed" for one vendor in a window, from
    collect_vendor's exit code (None: killed after the timeout) and the
    status of the collector_runs row it wrote, if any."""
    if exit_code == 0:
        return "partial" if run_status == "partial" else "success"
    if exit_code in PARTIAL_EXIT_CODES:
        return "partial"
    return "failed"


def collection_outcome(vendors: list[dict]) -> tuple[str, str]:
    """(status, summary) of a window from its vendors' entries
    ({"slug", "status", ...}): "ok" if every vendor succeeded, "failed"
    if none saved anything, else "partial"."""
    by_status: dict[str, list[str]] = {"success": [], "partial": [], "failed": []}
    for vendor in vendors:
        by_status[vendor["status"]].append(vendor["slug"])

    if not vendors or len(by_status["failed"]) == len(vendors):
        status = "failed"
    elif by_status["failed"] or by_status["partial"]:
        status = "partial"
    else:
        status = "ok"

    parts = [f"{len(by_status['success'])} ok"]
    for name in ("partial", "failed"):
        if by_status[name]:
            parts.append(f"{len(by_status[name])} {name} ({', '.join(sorted(by_status[name]))})")
    return status, f"{len(vendors)} vendors: " + ", ".join(parts)


def collector_run_statuses(db: Session, job_run_id: int) -> dict[str, str]:
    """Vendor name -> status of the collector_runs rows of a window."""
    return dict(
        db.execute(
            select(CollectorRun.vendor, CollectorRun.status)
            .where(CollectorRun.job_run_id == job_run_id)
            .order_by(CollectorRun.id)
        ).all()
    )
