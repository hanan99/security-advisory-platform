from dataclasses import dataclass

from app.collectors.base import BaseCollector
from app.db.session import SessionLocal
from app.services.collector_runner import (
    CollectorRunResult,
    run_collector,
)
from app.services.detection_summary import (
    DetectionSummary,
    build_detection_summary,
)


@dataclass(frozen=True)
class CollectionCycleResult:
    run: CollectorRunResult
    summary: DetectionSummary


def run_collection_cycle(
    collector: BaseCollector,
    *,
    min_cvss: float = 7.0,
) -> CollectionCycleResult:
    run_result = run_collector(
        collector
    )

    with SessionLocal() as db:
        summary = build_detection_summary(
            db,
            vendor=run_result.vendor,
            since=run_result.started_at,
            until=run_result.finished_at,
            min_cvss=min_cvss,
        )

    return CollectionCycleResult(
        run=run_result,
        summary=summary,
    )