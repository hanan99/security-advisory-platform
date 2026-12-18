"""
The monthly product sync (app/services/product_sync.py): new products
from the vendors' own lists and from last month's advisories.

    # Monthly (security-monitor-product-sync.service, timer on the 1st):
    python -m app.scripts.sync_products

    # See what it would do: counts only, nothing saved, nothing recorded
    python -m app.scripts.sync_products --dry-run

    # Only some vendors, or another window
    python -m app.scripts.sync_products --vendor qnap --vendor nutanix --days 60

Advisories read: those collected or published since the start of the last
successful run (minus a day), or the last --days days (default 32) if
there is none or --days is given.

--state-dir (default: $STATE_DIRECTORY, set by systemd; shared with the
collection) holds
  product-sync.lock  a run that finds it held by another sync skips
  product-sync.last  start of the last successful run (ISO, UTC)

Each run (not a dry run or a skipped one) is recorded in job_runs as
"product-sync" for the System Health page. Exit 0 ok, 1 every vendor
failed, 2 some vendors failed or partial (the unit then shows failed).
"""

import argparse
import fcntl
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.scripts.collect import ERR, INFO, WARNING, _record, log
from app.services.scheduled_collection import JOBS

DEFAULT_DAYS = 32
MARGIN = timedelta(days=1)
LAST_FILE = "product-sync.last"


def _default_state_dir() -> Path | None:
    value = os.environ.get("STATE_DIRECTORY", "").split(":")[0]
    return Path(value) if value else None


def acquire_lock(state_dir: Path):
    handle = open(state_dir / "product-sync.lock", "w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


def window_start(state_dir: Path | None, now: datetime, days: float | None) -> datetime:
    if days is None and state_dir is not None:
        try:
            last = datetime.fromisoformat((state_dir / LAST_FILE).read_text().strip())
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            return min(last - MARGIN, now - timedelta(days=1))
        except (OSError, ValueError):
            pass
    return now - timedelta(days=DEFAULT_DAYS if days is None else days)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Add new vendor products (monthly).")
    parser.add_argument("--dry-run", action="store_true", help="counts only; nothing is saved")
    parser.add_argument("--vendor", action="append", choices=sorted(JOBS),
                        help="only this vendor (repeatable)")
    parser.add_argument("--days", type=float, help=f"advisories of the last N days (default: "
                                                   f"since the last run, else {DEFAULT_DAYS})")
    parser.add_argument("--state-dir", type=Path, default=_default_state_dir())
    args = parser.parse_args(argv)

    lock = None
    if args.state_dir is not None:
        args.state_dir.mkdir(parents=True, exist_ok=True)
        lock = acquire_lock(args.state_dir)
        if lock is None:
            log(WARNING, "another product sync is still going -- skipping this one")
            return 0

    from app.db.session import SessionLocal
    from app.services import job_runs, product_sync

    now = datetime.now(timezone.utc)
    since = window_start(args.state_dir, now, args.days)
    slugs = sorted(args.vendor or JOBS)
    log(INFO, f"product sync{' (dry run)' if args.dry_run else ''}: {len(slugs)} vendors, "
              f"advisories since {since:%Y-%m-%d %H:%M} UTC")

    job_run_id = None
    if not args.dry_run:
        job_run_id = _record("record the run's start", job_runs.start_job_run,
                             job_runs.PRODUCT_SYNC, started_at=now)
    try:
        results = product_sync.run(SessionLocal, slugs=slugs, since=since,
                                   job_run_id=job_run_id, dry_run=args.dry_run)
    except BaseException as exc:
        if job_run_id is not None:
            _record("record the run's end", job_runs.finish_job_run, job_run_id,
                    status="failed", finished_at=datetime.now(timezone.utc),
                    summary=f"run stopped: {type(exc).__name__}")
        raise

    for r in results:
        log(INFO if r.status == "ok" else WARNING,
            f"{r.slug}: {r.status} listed={r.listed} advisories={r.advisories} found={r.found} "
            f"junk={r.junk} {'would add' if args.dry_run else 'added'}={r.added} linked={r.linked}"
            + (f" ({r.result})" if r.result else ""))
    status, summary = product_sync.outcome(results, dry_run=args.dry_run)
    if job_run_id is not None:
        _record("record the run's result", job_runs.finish_job_run, job_run_id,
                status=status, finished_at=datetime.now(timezone.utc), summary=summary,
                details={"since": since.isoformat(), "vendors": [r.as_dict() for r in results]})
    if status == "ok" and not args.dry_run and args.state_dir is not None and not args.vendor:
        (args.state_dir / LAST_FILE).write_text(now.isoformat() + "\n")

    log({"ok": INFO, "partial": WARNING}.get(status, ERR), f"product sync {status}: {summary}")
    return {"ok": 0, "failed": 1}.get(status, 2)


if __name__ == "__main__":
    sys.exit(main())
