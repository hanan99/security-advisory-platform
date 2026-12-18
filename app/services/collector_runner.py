from dataclasses import dataclass
from datetime import datetime, timezone

from app.collectors.base import BaseCollector
from app.db.models import CollectorRun
from app.db.session import SessionLocal
from app.services.advisory_persistence import (
    save_advisory_records,
    save_error_message,
)


@dataclass(frozen=True)
class CollectorRunResult:
    vendor: str
    status: str
    fetched_count: int
    saved_count: int
    issue_count: int
    started_at: datetime
    finished_at: datetime


def _save_run_history(
    *,
    vendor: str,
    status: str,
    fetched_count: int,
    saved_count: int,
    started_at: datetime,
    finished_at: datetime,
    error_message: str | None = None,
    job_run_id: int | None = None,
    fallback_complete: bool = False,
    source_total: int | None = None,
    via_fallback: bool = False,
    info_message: str | None = None,
) -> None:
    with SessionLocal() as db:
        run = CollectorRun(
            vendor=vendor,
            status=status,
            fetched_count=fetched_count,
            saved_count=saved_count,
            started_at=started_at,
            finished_at=finished_at,
            error_message=error_message,
            job_run_id=job_run_id,
            fallback_complete=fallback_complete,
            source_total=source_total,
            via_fallback=via_fallback,
            info_message=info_message,
        )

        db.add(run)
        db.commit()


def run_collector(
    collector: BaseCollector,
    *,
    job_run_id: int | None = None,
) -> CollectorRunResult:
    started_at = datetime.now(
        timezone.utc
    )

    fetched_count = 0
    saved_count = 0

    try:
        records = collector.fetch()

        fetched_count = len(records)

        # One advisory that can't be saved is an issue (run "partial"),
        # never a failed run: the others are still saved.
        def not_saved(record, exc: Exception) -> None:
            message = save_error_message(exc)
            print(f"  {record.advisory_id}: {message}", flush=True)
            collector.add_issue(item_id=record.advisory_id, message=message)

        with SessionLocal() as db:
            saved_advisories = save_advisory_records(
                db,
                records,
                on_error=not_saved,
            )

        saved_count = len(
            saved_advisories
        )

    except Exception as exc:
        finished_at = datetime.now(
            timezone.utc
        )

        _save_run_history(
            vendor=collector.vendor,
            status="failed",
            fetched_count=fetched_count,
            saved_count=saved_count,
            started_at=started_at,
            finished_at=finished_at,
            error_message=str(exc),
            job_run_id=job_run_id,
        )

        raise

    finished_at = datetime.now(
        timezone.utc
    )

    issue_count = len(
        collector.issues
    )

    if issue_count or collector.details_pending:
        status = "partial"

        error_message = "\n".join(
            (
                f"{issue.item_id}: {issue.message}"
                if issue.item_id
                else issue.message
            )
            for issue in collector.issues
        ) or None

    else:
        status = "success"
        error_message = None

    _save_run_history(
        vendor=collector.vendor,
        status=status,
        fetched_count=fetched_count,
        saved_count=saved_count,
        started_at=started_at,
        finished_at=finished_at,
        error_message=error_message,
        job_run_id=job_run_id,
        fallback_complete=collector.fallback_complete,
        source_total=collector.source_total,
        via_fallback=collector.via_fallback,
        info_message=collector.info_message,
    )

    return CollectorRunResult(
        vendor=collector.vendor,
        status=status,
        fetched_count=fetched_count,
        saved_count=saved_count,
        issue_count=issue_count,
        started_at=started_at,
        finished_at=finished_at,
    )