"""
Run the collectors for every vendor (or some), each in its own process.

    # An update window (security-monitor-collect.service, 3x a day):
    python -m app.scripts.collect --since-days 2 --product-sync daily

    # One-off catch-up: each vendor from its last successful run minus
    # --margin-days (or 2026-01-01 if it never succeeded) up to now
    python -m app.scripts.collect --catch-up --margin-days 3

    # Only some vendors
    python -m app.scripts.collect --since-days 2 --vendor cisco --vendor qnap

Vendors run in the lanes of app.services.scheduled_collection: lanes run
side by side, vendors within a lane one after another, and every
NVD/OpenCVE vendor is in the same lane. A vendor that fails or hangs
(--vendor-timeout) doesn't stop the others; the run exits 1 if any vendor
failed, which marks the systemd unit failed (systemctl --failed).

--state-dir (default: $STATE_DIRECTORY, set by systemd) holds
  collect.lock       a run that finds it held by another run skips
                     instead of overlapping
  product-sync.date  --product-sync daily syncs product lists only in the
                     first run of each Europe/Rome day (the 07:30 window)

Each run (not a skipped one) is recorded in job_runs for the System
Health page: "running" at the start, then ok / partial / failed with each
vendor's result; the vendors' collector_runs rows carry its id. Recording
is best effort -- if it fails, a warning is logged and collection goes on.
"""

import argparse
import fcntl
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from app.services.scheduled_collection import JOBS, LANES, check_lanes

LOCAL_TZ = ZoneInfo("Europe/Rome")

# Exit codes of app.scripts.collect_vendor
VENDOR_EXIT_MEANING = {
    1: "failed",
    2: "failed (partial, nothing fetched)",
    3: "product list sync failed",
    4: "failed (incomplete: window not read to its end)",
}

# syslog priorities, understood by journald as a "<N>" line prefix
ERR, WARNING, INFO = 3, 4, 6


def _stdout_is_journal() -> bool:
    stream = os.environ.get("JOURNAL_STREAM", "")
    try:
        stat = os.fstat(sys.stdout.fileno())
    except OSError:
        return False
    return stream == f"{stat.st_dev}:{stat.st_ino}"


_JOURNAL = _stdout_is_journal()
_print_lock = threading.Lock()


def log(priority: int, message: str) -> None:
    with _print_lock:
        print(f"<{priority}>{message}" if _JOURNAL else message, flush=True)


@dataclass
class VendorResult:
    slug: str
    exit_code: int | None  # None: timed out
    seconds: float

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def describe(self) -> str:
        if self.exit_code is None:
            return "failed (timed out, killed)"
        if self.exit_code == 0:
            return "ok"
        return VENDOR_EXIT_MEANING.get(self.exit_code, f"failed (exit {self.exit_code})")


def vendor_command(slug: str, since: datetime, product_sync: bool) -> list[str]:
    command = [
        sys.executable, "-m", "app.scripts.collect_vendor", slug,
        "--since", since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    ]
    if product_sync:
        command.append("--product-sync")
    return command


def run_vendor(slug: str, command: list[str], timeout: float | None) -> VendorResult:
    """Runs one vendor's process, relaying its output line by line with
    the vendor's name in front."""
    started = time.monotonic()
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        text=True,
        errors="replace",
        # Its own process group, so a timeout also kills its browser.
        start_new_session=True,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )

    timed_out = threading.Event()

    def kill() -> None:
        timed_out.set()
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    timer = threading.Timer(timeout, kill) if timeout else None
    if timer:
        timer.daemon = True
        timer.start()
    try:
        for line in process.stdout:
            line = line.rstrip()
            if line.startswith("ERROR"):
                priority = ERR
            elif line.startswith("WARNING"):
                priority = WARNING
            else:
                priority = INFO
            log(priority, f"{slug}: {line}")
        process.wait()
    finally:
        if timer:
            timer.cancel()

    return VendorResult(
        slug=slug,
        exit_code=None if timed_out.is_set() else process.returncode,
        seconds=time.monotonic() - started,
    )


def run_lanes(
    lanes,
    commands: dict[str, list[str]],
    *,
    timeout: float | None,
) -> list[VendorResult]:
    """Lanes side by side; the vendors in a lane one after another."""
    results: list[VendorResult] = []
    results_lock = threading.Lock()

    def run_lane(slugs) -> None:
        for slug in slugs:
            if slug not in commands:
                continue
            try:
                result = run_vendor(slug, commands[slug], timeout)
            except Exception as exc:  # e.g. the process couldn't start
                log(ERR, f"{slug}: couldn't run: {exc!r}")
                result = VendorResult(slug, -1, 0.0)
            log(INFO if result.ok else ERR,
                f"{slug}: {result.describe()} after {result.seconds:.0f}s")
            with results_lock:
                results.append(result)

    threads = [
        threading.Thread(target=run_lane, args=(slugs,), name=name)
        for name, slugs in lanes
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def acquire_lock(state_dir: Path):
    """The open lock file (keep it open), or None if another run holds it."""
    handle = open(state_dir / "collect.lock", "w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


def product_sync_due(state_dir: Path, today: str) -> bool:
    stamp = state_dir / "product-sync.date"
    return not stamp.exists() or stamp.read_text().strip() != today


def _record(action: str, function, *args, **kwargs):
    """Runs a job_runs write; on failure logs a warning and returns
    None instead of stopping the collection."""
    from app.db.session import SessionLocal

    try:
        with SessionLocal() as db:
            return function(db, *args, **kwargs)
    except Exception as exc:
        log(WARNING, f"couldn't {action} for the System Health page: {exc!r}")
        return None


def finish_collection_record(db, job_run_id: int, results: list[VendorResult]) -> None:
    from app.services import job_runs

    run_statuses = job_runs.collector_run_statuses(db, job_run_id)
    vendors = []
    for result in sorted(results, key=lambda r: r.slug):
        job = JOBS.get(result.slug)
        name = job.collector_class().vendor if job else result.slug
        vendors.append({
            "slug": result.slug,
            "status": job_runs.vendor_status(result.exit_code, run_statuses.get(name)),
            "result": result.describe(),
            "seconds": round(result.seconds),
        })
    status, summary = job_runs.collection_outcome(vendors)
    job_runs.finish_job_run(
        db, job_run_id, status=status, finished_at=datetime.now(timezone.utc),
        summary=summary, details={"vendors": vendors},
    )


def _default_state_dir() -> Path | None:
    # systemd may list several, separated by ':'.
    value = os.environ.get("STATE_DIRECTORY", "").split(":")[0]
    return Path(value) if value else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the collectors for every vendor.")
    window = parser.add_mutually_exclusive_group(required=True)
    window.add_argument("--since-days", type=float,
                        help="collect what was published/updated in the last N days")
    window.add_argument("--catch-up", action="store_true",
                        help="each vendor from its last successful run (minus --margin-days)")
    parser.add_argument("--margin-days", type=int, default=3)
    parser.add_argument("--vendor", action="append", choices=sorted(JOBS),
                        help="only this vendor (repeatable)")
    parser.add_argument("--product-sync", choices=("always", "never", "daily"), default="never",
                        help="daily: only in the first run of the Europe/Rome day")
    parser.add_argument("--vendor-timeout", type=float, default=60,
                        help="minutes before a vendor is killed (0: no limit)")
    parser.add_argument("--state-dir", type=Path, default=_default_state_dir())
    args = parser.parse_args(argv)

    check_lanes()

    if args.state_dir is None:
        if args.product_sync == "daily":
            parser.error("--product-sync daily needs --state-dir (or $STATE_DIRECTORY)")
        lock = None
    else:
        args.state_dir.mkdir(parents=True, exist_ok=True)
        lock = acquire_lock(args.state_dir)
        if lock is None:
            log(WARNING, "another collection run is still going -- skipping this one")
            return 0

    now = datetime.now(timezone.utc)
    from app.services import job_runs

    job_run_id = _record(
        "record the run's start", job_runs.start_job_run,
        job_runs.CATCH_UP if args.catch_up else job_runs.COLLECTION_WINDOW, started_at=now,
    )
    try:
        results = _collect(args, now, job_run_id)
    except BaseException as exc:
        if job_run_id is not None:
            _record("record the run's end", job_runs.finish_job_run, job_run_id,
                    status="failed", finished_at=datetime.now(timezone.utc),
                    summary=f"run stopped: {type(exc).__name__}")
        raise
    if job_run_id is not None:
        _record("record the run's result", finish_collection_record, job_run_id, results)

    failed = sorted(r.slug for r in results if not r.ok)
    if failed:
        log(ERR, f"collection run finished: {len(failed)} of {len(results)} vendors failed: "
                 f"{', '.join(failed)}")
        return 1
    log(INFO, f"collection run finished: all {len(results)} vendors ok")
    return 0


def _collect(args, now: datetime, job_run_id: int | None) -> list[VendorResult]:
    today = now.astimezone(LOCAL_TZ).date().isoformat()
    slugs = sorted(set(args.vendor or JOBS))

    if args.catch_up:
        from app.db.session import SessionLocal
        from app.services.scheduled_collection import catch_up_starts

        with SessionLocal() as db:
            starts = catch_up_starts(
                db, {slug: JOBS[slug] for slug in slugs}, margin_days=args.margin_days,
            )
    else:
        starts = {slug: now - timedelta(days=args.since_days) for slug in slugs}

    if args.product_sync == "daily":
        product_sync = product_sync_due(args.state_dir, today)
    else:
        product_sync = args.product_sync == "always"

    log(INFO, f"collection run: {len(slugs)} vendors, "
              f"{'catch-up' if args.catch_up else f'last {args.since_days:g} days'}, "
              f"product sync {'yes' if product_sync else 'no'}")
    for slug in slugs:
        if JOBS[slug].window == "full":
            log(INFO, f"{slug}: full range (its window can't be narrowed)")
        else:
            log(INFO, f"{slug}: from {starts[slug]:%Y-%m-%d %H:%M} UTC")

    commands = {slug: vendor_command(slug, starts[slug], product_sync) for slug in slugs}
    if job_run_id is not None:
        for command in commands.values():
            command += ["--job-run-id", str(job_run_id)]
    results = run_lanes(
        LANES, commands, timeout=args.vendor_timeout * 60 if args.vendor_timeout else None,
    )

    if product_sync and args.state_dir is not None:
        # Attempted today; failures show up as failed vendors above.
        (args.state_dir / "product-sync.date").write_text(today + "\n")

    return results


if __name__ == "__main__":
    sys.exit(main())
