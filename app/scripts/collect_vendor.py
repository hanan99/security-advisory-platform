"""
Collect one vendor from a start date: the unit of work app.scripts.collect
runs in its own process for every vendor (so one vendor crashing or
hanging can't take the others with it).

    python -m app.scripts.collect_vendor cisco --since 2026-10-04T05:30:00Z
    python -m app.scripts.collect_vendor cisco --since 2026-10-04 --product-sync

--job-run-id (set by app.scripts.collect) links the collector_runs row to
the window's job_runs row, for the System Health page.

Exit status:
    0  success, or partial (some items had issues; the rest was saved)
    1  failed: the collection raised (recorded as "failed" in collector_runs)
    2  partial with nothing fetched: every item failed (not when the
       collector's fallback source read the window and found nothing
       new -- that's exit 0, recorded as "partial")
    3  advisories saved, but the product list sync failed
    4  incomplete: the collector couldn't read its whole window (what it
       fetched is saved; recorded as "partial", so a catch-up, which
       starts from the last *successful* run, covers it again)
"""

import argparse
import sys
import time
from datetime import datetime, timezone

from app.services.collector_runner import run_collector
from app.services.scheduled_collection import JOBS

MAX_ISSUES_SHOWN = 5


def _parse_since(value: str) -> datetime:
    try:
        since = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"Expected an ISO date or date-time, got {value!r}"
        )
    return since if since.tzinfo else since.replace(tzinfo=timezone.utc)


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect one vendor.")
    parser.add_argument("vendor", choices=sorted(JOBS))
    parser.add_argument("--since", type=_parse_since, required=True)
    parser.add_argument("--product-sync", action="store_true")
    parser.add_argument("--job-run-id", type=int)
    args = parser.parse_args()

    job = JOBS[args.vendor]
    collector = job.build_collector(args.since)
    window = {
        "since": f"since {args.since:%Y-%m-%d %H:%M} UTC",
        "lookback": f"last {getattr(collector, 'lookback_days', '?')} days",
        "full": "collector's full range",
    }[job.window]
    print(f"collecting {collector.vendor} ({window})")

    result = run_collector(collector, job_run_id=args.job_run_id)  # raises (exit 1) on failure

    print(
        f"status={result.status} fetched={result.fetched_count} "
        f"saved={result.saved_count} issues={result.issue_count} "
        f"took={(result.finished_at - result.started_at).total_seconds():.0f}s"
    )
    for issue in collector.issues[:MAX_ISSUES_SHOWN]:
        prefix = f"{issue.item_id}: " if issue.item_id else ""
        print(f"WARNING: {prefix}{issue.message}")
    if result.issue_count > MAX_ISSUES_SHOWN:
        print(f"WARNING: ... {result.issue_count - MAX_ISSUES_SHOWN} more in collector_runs")

    status = 0
    if result.status == "partial" and result.fetched_count == 0:
        if collector.fallback_complete:
            print("partial: the fallback source (Fortinet: the RSS feed) read the window and found nothing new")
        else:
            print("ERROR: partial run with nothing fetched")
            status = 2
    elif collector.incomplete:
        print("ERROR: incomplete: the window wasn't read to its end "
              "(what was fetched is saved; rerun the catch-up)")
        status = 4

    if args.product_sync and job.product_sync:
        started = time.monotonic()
        try:
            added = job.sync_products()
        except Exception as exc:
            print(f"ERROR: product list sync failed: {exc!r}")
            return status or 3
        print(f"product list sync: {added} added, took {time.monotonic() - started:.0f}s")

    return status


if __name__ == "__main__":
    sys.exit(main())
