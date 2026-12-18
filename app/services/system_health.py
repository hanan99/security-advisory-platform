"""
The System Health page (GET /api/system-health/): are the automatic jobs
working? Built from job_runs (collection windows, catch-ups, the nightly
backup, the monthly product sync, the nightly audit log retention),
collector_runs (per vendor) and the
systemd timers (schedule).

Besides failures it finds jobs that didn't run at all:
- a vendor with no successful run in VENDOR_OVERDUE_AFTER (a "partial"
  run whose fallback source read the whole window counts as one here)
- no successful backup in BACKUP_OVERDUE_AFTER
- no successful product sync in PRODUCT_SYNC_OVERDUE_AFTER (once it has
  run at least once; before that it shows "never")
- no successful audit log retention in AUDIT_RETENTION_OVERDUE_AFTER
  (also when it never ran: the timer isn't installed)
- a scheduled collection window with no run recorded for it
- a run still "running" long after it must have ended (killed, timed
  out, or the machine restarted): shown as "interrupted"

No client data is read. Error messages come from collector_runs (vendor
pages and HTTP errors); they are shortened, and anything that looks like
a credential is masked before they're returned.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from functools import cache
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import CollectorRun, JobRun
from app.services.job_runs import (
    AUDIT_RETENTION, BACKUP, CATCH_UP, COLLECTION_JOBS, COLLECTION_WINDOW, PRODUCT_SYNC,
)


VENDOR_OVERDUE_AFTER = timedelta(hours=24)
BACKUP_OVERDUE_AFTER = timedelta(hours=26)
# Monthly, so a month plus a day or so.
PRODUCT_SYNC_OVERDUE_AFTER = timedelta(days=32)
# Nightly: about two days.
AUDIT_RETENTION_OVERDUE_AFTER = timedelta(hours=50)

# A scheduled window counts as missed once this long has passed without
# a run (systemd may start it a little late).
WINDOW_GRACE = timedelta(minutes=30)
# A run that started this much before its scheduled time still counts.
WINDOW_EARLY = timedelta(minutes=2)

# "running" for longer than this means it was stopped without recording
# its end. The window unit's TimeoutStartSec is 170 min; the catch-up has
# no limit, but even a first catch-up takes a few hours.
STALE_AFTER = {
    COLLECTION_WINDOW: timedelta(hours=3),
    CATCH_UP: timedelta(hours=12),
    BACKUP: timedelta(hours=2),
    # The unit's TimeoutStartSec is 3 h.
    PRODUCT_SYNC: timedelta(hours=4),
    # The unit's TimeoutStartSec is 30 min.
    AUDIT_RETENTION: timedelta(hours=1),
}

WINDOW_HISTORY = 20
# Windows searched for each vendor's latest result (3 a day: ~3 weeks).
VENDOR_WINDOW_LOOKBACK = 60
ERROR_MESSAGE_LIMIT = 600

COLLECT_TIMER = "security-monitor-collect.timer"
BACKUP_TIMER = "security-monitor-backup.timer"
PRODUCT_SYNC_TIMER = "security-monitor-product-sync.timer"
AUDIT_RETENTION_TIMER = "security-monitor-audit-retention.timer"
# The live copies systemd uses; the repo's copies if those can't be read
# (development).
LIVE_TIMER_DIR = Path("/etc/systemd/system")
REPO_TIMER_DIR = Path(__file__).resolve().parents[2] / "deploy" / "systemd"


def utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; every stored time is UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# --------------------------------------------------
# Error messages
# --------------------------------------------------

_SECRET_PATTERNS = (
    # user:password@ in URLs
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), r"\1***@"),
    # Authorization: Bearer xyz / Basic xyz
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 ***"),
    # api_key=..., token=..., password: ...
    (re.compile(
        r"(?i)\b(api[_-]?key|apikey|access[_-]?token|token|secret|password|passwd|pwd)"
        r"(\s*[=:]\s*|=)[^\s&,;'\"]+"
    ), r"\1\2***"),
)


def clean_error_message(message: str | None) -> str | None:
    if not message:
        return None
    for pattern, replacement in _SECRET_PATTERNS:
        message = pattern.sub(replacement, message)
    message = message.strip()
    if len(message) > ERROR_MESSAGE_LIMIT:
        message = message[:ERROR_MESSAGE_LIMIT].rstrip() + " …"
    return message


# --------------------------------------------------
# Schedule (systemd timers)
# --------------------------------------------------

_ON_CALENDAR = re.compile(
    r"^\*-\*-\*\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s+(\S+))?$"
)
_DURATION_PART = re.compile(r"(\d+)\s*(h|hr|hours?|min|minutes?|m|s|sec|seconds?)?", re.IGNORECASE)


def _parse_duration(value: str) -> timedelta | None:
    total = timedelta()
    matched = False
    for number, unit in _DURATION_PART.findall(value):
        matched = True
        unit = (unit or "s").lower()
        if unit.startswith("h"):
            total += timedelta(hours=int(number))
        elif unit.startswith("m"):
            total += timedelta(minutes=int(number))
        else:
            total += timedelta(seconds=int(number))
    return total if matched else None


@dataclass(frozen=True)
class Schedule:
    """Daily times from a timer's OnCalendar= lines. Anything but
    "*-*-* HH:MM[:SS] [Zone]" or "daily" goes to `unsupported`, and then
    no next run is computed (it would be wrong)."""

    times: tuple[tuple[time, ZoneInfo], ...] = ()
    random_delay: timedelta = timedelta()
    source: str = ""  # path of the timer file read; "" if none
    unsupported: tuple[str, ...] = ()

    @property
    def usable(self) -> bool:
        return bool(self.times) and not self.unsupported

    def _occurrences(self, around: datetime) -> list[datetime]:
        result = []
        for at, zone in self.times:
            local_day = around.astimezone(zone).date()
            for offset in (-2, -1, 0, 1, 2):
                day = local_day + timedelta(days=offset)
                result.append(datetime.combine(day, at, tzinfo=zone).astimezone(timezone.utc))
        return sorted(result)

    def next_after(self, now: datetime) -> datetime | None:
        if not self.usable:
            return None
        return next((t for t in self._occurrences(now) if t > now), None)

    def last_before(self, moment: datetime) -> datetime | None:
        if not self.usable:
            return None
        earlier = [t for t in self._occurrences(moment) if t <= moment]
        return earlier[-1] if earlier else None


def parse_timer(text: str, source: str = "") -> Schedule:
    times = []
    unsupported = []
    random_delay = timedelta()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith(("#", ";")) or "=" not in line:
            continue
        key, _, value = (part.strip() for part in line.partition("="))
        if key == "OnCalendar":
            if value.lower() == "daily":
                times.append((time(0, 0), ZoneInfo("UTC")))
                continue
            match = _ON_CALENDAR.match(value)
            if match is None:
                unsupported.append(value)
                continue
            hour, minute, second, zone_name = match.groups()
            try:
                # No zone: systemd uses the server's local time, which is UTC here.
                zone = ZoneInfo(zone_name or "UTC")
            except (ZoneInfoNotFoundError, ValueError):
                unsupported.append(value)
                continue
            times.append((time(int(hour), int(minute), int(second or 0)), zone))
        elif key == "RandomizedDelaySec":
            random_delay = _parse_duration(value) or timedelta()
    return Schedule(tuple(times), random_delay, source, tuple(unsupported))


_ON_CALENDAR_MONTHLY = re.compile(
    r"^\*-\*-(\d{1,2})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s+(\S+))?$"
)


@dataclass(frozen=True)
class MonthlySchedule:
    """One "*-*-DD HH:MM[:SS] [Zone]" OnCalendar= line (the product
    sync's timer). Anything else: not usable, no next run computed."""

    day: int = 0
    at: time | None = None
    zone: ZoneInfo | None = None
    source: str = ""

    @property
    def usable(self) -> bool:
        return self.at is not None and 1 <= self.day <= 28

    def next_after(self, now: datetime) -> datetime | None:
        if not self.usable:
            return None
        local = now.astimezone(self.zone)
        year, month = local.year, local.month
        for _ in range(3):
            moment = datetime(year, month, self.day, self.at.hour, self.at.minute, self.at.second,
                              tzinfo=self.zone).astimezone(timezone.utc)
            if moment > now:
                return moment
            year, month = (year + 1, 1) if month == 12 else (year, month + 1)
        return None


def parse_monthly_timer(text: str, source: str = "") -> MonthlySchedule:
    found = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith(("#", ";")) or "=" not in line:
            continue
        key, _, value = (part.strip() for part in line.partition("="))
        if key == "OnCalendar":
            found.append(value)
    if len(found) != 1:
        return MonthlySchedule(source=source)
    match = _ON_CALENDAR_MONTHLY.match(found[0])
    if match is None:
        return MonthlySchedule(source=source)
    day, hour, minute, second, zone_name = match.groups()
    try:
        zone = ZoneInfo(zone_name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return MonthlySchedule(source=source)
    return MonthlySchedule(int(day), time(int(hour), int(minute), int(second or 0)), zone, source)


def read_monthly_timer(name: str, directories: tuple[Path, ...] | None = None) -> MonthlySchedule:
    for directory in directories or (LIVE_TIMER_DIR, REPO_TIMER_DIR):
        path = directory / name
        try:
            return parse_monthly_timer(path.read_text(), str(path))
        except OSError:
            continue
    return MonthlySchedule()


def read_timer(name: str, directories: tuple[Path, ...] | None = None) -> Schedule:
    for directory in directories or (LIVE_TIMER_DIR, REPO_TIMER_DIR):
        path = directory / name
        try:
            return parse_timer(path.read_text(), str(path))
        except OSError:
            continue
    return Schedule()


# --------------------------------------------------
# Vendors
# --------------------------------------------------

@cache
def vendor_names() -> dict[str, str]:
    """Vendor slug -> the name collector_runs stores (collector.vendor).
    Imports every collector module once per process."""
    from app.services.scheduled_collection import JOBS

    return {slug: job.collector_class().vendor for slug, job in sorted(JOBS.items())}


# --------------------------------------------------
# The report
# --------------------------------------------------

@dataclass
class _Context:
    db: Session
    now: datetime
    names: dict[str, str]
    problems: list[str] = field(default_factory=list)


def effective_status(run: JobRun, now: datetime) -> str:
    if run.status == "running" and now - utc(run.started_at) > STALE_AFTER.get(
        run.job, timedelta(hours=3)
    ):
        return "interrupted"
    return run.status


def _duration_seconds(run_start: datetime | None, run_end: datetime | None) -> int | None:
    if run_start is None or run_end is None:
        return None
    return max(0, round((utc(run_end) - utc(run_start)).total_seconds()))


def _window_vendors(run: JobRun, runs: list[CollectorRun], names: dict[str, str]) -> list[dict]:
    """A window's vendors: its own record of each vendor's result, plus
    counts and error message from the vendor's collector_runs row."""
    slug_for = {name: slug for slug, name in names.items()}
    by_slug = {slug_for.get(r.vendor, r.vendor): r for r in runs}

    entries = (run.details or {}).get("vendors") or []
    if not entries:
        # Still running (or interrupted): what the vendors recorded so far.
        entries = [
            {"slug": slug, "status": r.status, "result": r.status, "seconds": None}
            for slug, r in sorted(by_slug.items())
        ]

    vendors = []
    for entry in entries:
        slug = entry.get("slug", "")
        collector_run = by_slug.get(slug)
        error = None
        if collector_run is not None and collector_run.status != "success":
            error = clean_error_message(collector_run.error_message)
        if error is None and entry.get("status") != "success":
            error = entry.get("result")
        vendors.append({
            "slug": slug,
            "vendor": names.get(slug, slug),
            "status": entry.get("status", "failed"),
            "result": entry.get("result", ""),
            "seconds": entry.get("seconds"),
            "fetched": collector_run.fetched_count if collector_run else None,
            "saved": collector_run.saved_count if collector_run else None,
            "error_message": error,
            "info_message": collector_run.info_message if collector_run else None,
        })
    return vendors


def _windows(ctx: _Context) -> list[dict]:
    runs = ctx.db.scalars(
        select(JobRun)
        .where(JobRun.job.in_(COLLECTION_JOBS))
        .order_by(JobRun.started_at.desc(), JobRun.id.desc())
        .limit(WINDOW_HISTORY)
    ).all()
    collector_runs: dict[int, list[CollectorRun]] = {}
    if runs:
        for collector_run in ctx.db.scalars(
            select(CollectorRun)
            .where(CollectorRun.job_run_id.in_([r.id for r in runs]))
            .order_by(CollectorRun.id)
        ):
            collector_runs.setdefault(collector_run.job_run_id, []).append(collector_run)

    windows = []
    for run in runs:
        status = effective_status(run, ctx.now)
        windows.append({
            "id": run.id,
            "job": run.job,
            "started_at": utc(run.started_at),
            "finished_at": utc(run.finished_at),
            "duration_seconds": _duration_seconds(
                run.started_at,
                run.finished_at or (ctx.now if status == "running" else None),
            ),
            "status": status,
            "summary": run.summary or (
                "no result recorded (stopped, timed out or the machine restarted)"
                if status == "interrupted" else ""
            ),
            "vendors": _window_vendors(run, collector_runs.get(run.id, []), ctx.names),
        })

    if windows and windows[0]["status"] == "interrupted":
        label = "Catch-up" if windows[0]["job"] == CATCH_UP else "Collection window"
        ctx.problems.append(
            f"{label} started {_local(windows[0]['started_at'])} never finished"
        )
    return windows


def _missed_window(ctx: _Context, schedule: Schedule) -> None:
    """Problem if the last scheduled window has no run. Only checked from
    the first recorded collection run on, so the page doesn't report
    windows from before job_runs existed."""
    scheduled = schedule.last_before(ctx.now - WINDOW_GRACE)
    if scheduled is None:
        return
    first_recorded = utc(ctx.db.scalar(
        select(func.min(JobRun.started_at)).where(JobRun.job.in_(COLLECTION_JOBS))
    ))
    if first_recorded is None or scheduled < first_recorded:
        return

    covered = ctx.db.scalar(
        select(func.count()).select_from(JobRun).where(
            JobRun.job.in_(COLLECTION_JOBS),
            (
                (JobRun.started_at >= scheduled - WINDOW_EARLY)
                # A run going on at that time (the window was skipped
                # because of it -- that's expected).
                | (
                    (JobRun.started_at <= scheduled)
                    & ((JobRun.finished_at.is_(None)) | (JobRun.finished_at >= scheduled))
                )
            ),
        )
    )
    if not covered:
        ctx.problems.append(
            f"The collection window of {_local(scheduled)} didn't run"
        )


def _vendors(ctx: _Context) -> list[dict]:
    names = ctx.names
    last_success = {
        vendor: utc(finished)
        for vendor, finished in ctx.db.execute(
            select(
                CollectorRun.vendor,
                func.max(func.coalesce(CollectorRun.finished_at, CollectorRun.started_at)),
            )
            .where(CollectorRun.status == "success")
            .where(CollectorRun.vendor.in_(names.values()))
            .group_by(CollectorRun.vendor)
        ).all()
    }
    # For the overdue check only: a "partial" run whose fallback source
    # read the whole window also received data (VMware's NVD fallback
    # while Broadcom blocks it). last_success_at stays the real success.
    last_data = {
        vendor: utc(finished)
        for vendor, finished in ctx.db.execute(
            select(
                CollectorRun.vendor,
                func.max(func.coalesce(CollectorRun.finished_at, CollectorRun.started_at)),
            )
            .where(
                (CollectorRun.status == "success")
                | ((CollectorRun.status == "partial") & CollectorRun.fallback_complete.is_(True))
            )
            .where(CollectorRun.vendor.in_(names.values()))
            .group_by(CollectorRun.vendor)
        ).all()
    }

    # Each vendor's entry in the latest finished window that ran it.
    latest_window: dict[str, tuple[JobRun, dict]] = {}
    for run in ctx.db.scalars(
        select(JobRun)
        .where(JobRun.job.in_(COLLECTION_JOBS), JobRun.status != "running")
        .order_by(JobRun.started_at.desc(), JobRun.id.desc())
        .limit(VENDOR_WINDOW_LOOKBACK)
    ):
        for entry in (run.details or {}).get("vendors") or []:
            latest_window.setdefault(entry.get("slug"), (run, entry))

    vendors = []
    for slug, name in names.items():
        last_run = ctx.db.scalars(
            select(CollectorRun)
            .where(CollectorRun.vendor == name)
            .order_by(CollectorRun.started_at.desc(), CollectorRun.id.desc())
            .limit(1)
        ).first()

        status, last_run_at, error, info = "never", None, None, None
        window = latest_window.get(slug)
        window_is_latest = window is not None and (
            last_run is None
            or last_run.job_run_id == window[0].id
            or utc(last_run.started_at) < utc(window[0].started_at)
        )
        if window_is_latest:
            run, entry = window
            status = entry.get("status", "failed")
            if last_run is not None and last_run.job_run_id == run.id:
                last_run_at = utc(last_run.started_at)
                info = last_run.info_message
                if last_run.status != "success":
                    error = clean_error_message(last_run.error_message)
            else:
                # No collector_runs row: killed, or couldn't start.
                last_run_at = utc(run.started_at)
            if status != "success" and error is None:
                error = entry.get("result")
        elif last_run is not None:
            status = last_run.status
            last_run_at = utc(last_run.started_at)
            info = last_run.info_message
            if status != "success":
                error = clean_error_message(last_run.error_message)

        success_at = last_success.get(name)
        data_at = last_data.get(name)
        overdue = data_at is None or ctx.now - data_at > VENDOR_OVERDUE_AFTER

        if overdue:
            since = (
                f"since {_local(success_at)}" if success_at else "recorded ever"
            )
            ctx.problems.append(f"{name}: no successful run {since} (overdue)")
        elif status == "failed":
            ctx.problems.append(f"{name}: last run failed")

        vendors.append({
            "slug": slug,
            "vendor": name,
            "status": status,
            "last_run_at": last_run_at,
            "last_success_at": success_at,
            "overdue": overdue,
            "error_message": error,
            "info_message": info,
        })
    return vendors


def _backup(ctx: _Context) -> dict:
    last = ctx.db.scalars(
        select(JobRun)
        .where(JobRun.job == BACKUP)
        .order_by(JobRun.started_at.desc(), JobRun.id.desc())
        .limit(1)
    ).first()
    last_success_at = utc(ctx.db.scalar(
        select(func.max(JobRun.finished_at))
        .where(JobRun.job == BACKUP, JobRun.status == "ok")
    ))

    status = effective_status(last, ctx.now) if last else "never"
    details = (last.details or {}) if last else {}
    restore_test_passed = details.get("restore_test_passed")
    backups_kept = details.get("backups_kept")
    overdue = last_success_at is None or ctx.now - last_success_at > BACKUP_OVERDUE_AFTER

    issues = []
    if overdue:
        since = f"since {_local(last_success_at)}" if last_success_at else "recorded yet"
        issues.append(f"no successful backup {since} (overdue)")
    if status == "failed":
        issues.append("last run failed")
    elif status == "interrupted":
        issues.append("last run never finished")
    elif status == "ok" and restore_test_passed is False:
        issues.append("last restore test didn't pass")
    if issues:
        ctx.problems.append("Backup: " + "; ".join(issues))

    return {
        "status": status,
        "last_run_at": utc(last.started_at) if last else None,
        "last_finished_at": utc(last.finished_at) if last else None,
        "duration_seconds": _duration_seconds(last.started_at, last.finished_at) if last else None,
        "last_success_at": last_success_at,
        "restore_test_passed": restore_test_passed,
        "backups_kept": backups_kept,
        "summary": (last.summary or "") if last else "",
        "overdue": overdue,
    }


def _product_sync(ctx: _Context) -> dict:
    last = ctx.db.scalars(
        select(JobRun)
        .where(JobRun.job == PRODUCT_SYNC)
        .order_by(JobRun.started_at.desc(), JobRun.id.desc())
        .limit(1)
    ).first()
    last_success_at = utc(ctx.db.scalar(
        select(func.max(JobRun.finished_at))
        .where(JobRun.job == PRODUCT_SYNC, JobRun.status == "ok")
    ))

    status = effective_status(last, ctx.now) if last else "never"
    details = (last.details or {}) if last else {}
    vendors = details.get("vendors") or []
    added = sum(int(v.get("added") or 0) for v in vendors) if status not in ("running", "never") else None
    overdue = last is not None and (
        last_success_at is None or ctx.now - last_success_at > PRODUCT_SYNC_OVERDUE_AFTER
    )

    issues = []
    if overdue:
        since = f"since {_local(last_success_at)}" if last_success_at else "recorded yet"
        issues.append(f"no successful run {since} (overdue)")
    if status in ("failed", "partial"):
        issues.append(f"last run {status}")
    elif status == "interrupted":
        issues.append("last run never finished")
    if issues:
        ctx.problems.append("Product sync: " + "; ".join(issues))

    return {
        "status": status,
        "last_run_at": utc(last.started_at) if last else None,
        "last_finished_at": utc(last.finished_at) if last else None,
        "duration_seconds": _duration_seconds(last.started_at, last.finished_at) if last else None,
        "last_success_at": last_success_at,
        "products_added": added,
        "summary": (last.summary or "") if last else "",
        "overdue": overdue,
    }


def _audit_retention(ctx: _Context) -> dict:
    last = ctx.db.scalars(
        select(JobRun)
        .where(JobRun.job == AUDIT_RETENTION)
        .order_by(JobRun.started_at.desc(), JobRun.id.desc())
        .limit(1)
    ).first()
    last_success_at = utc(ctx.db.scalar(
        select(func.max(JobRun.finished_at))
        .where(JobRun.job == AUDIT_RETENTION, JobRun.status == "ok")
    ))

    status = effective_status(last, ctx.now) if last else "never"
    overdue = last_success_at is None or ctx.now - last_success_at > AUDIT_RETENTION_OVERDUE_AFTER

    issues = []
    if overdue:
        since = f"since {_local(last_success_at)}" if last_success_at else "recorded yet"
        issues.append(f"no successful run {since} (overdue)")
    if status == "failed":
        issues.append("last run failed")
    elif status == "interrupted":
        issues.append("last run never finished")
    if issues:
        ctx.problems.append("Audit log retention: " + "; ".join(issues))

    return {
        "status": status,
        "last_run_at": utc(last.started_at) if last else None,
        "last_finished_at": utc(last.finished_at) if last else None,
        "duration_seconds": _duration_seconds(last.started_at, last.finished_at) if last else None,
        "last_success_at": last_success_at,
        "summary": (last.summary or "") if last else "",
        "overdue": overdue,
    }


def _local(value: datetime | None) -> str:
    if value is None:
        return "—"
    return utc(value).astimezone(ZoneInfo("Europe/Rome")).strftime("%d-%m-%Y %H:%M")


def build_report(
    db: Session,
    *,
    now: datetime | None = None,
    collect_schedule: Schedule | None = None,
    backup_schedule: Schedule | None = None,
    product_sync_schedule: MonthlySchedule | None = None,
    audit_retention_schedule: Schedule | None = None,
    names: dict[str, str] | None = None,
) -> dict:
    now = now or datetime.now(timezone.utc)
    collect_schedule = collect_schedule or read_timer(COLLECT_TIMER)
    backup_schedule = backup_schedule or read_timer(BACKUP_TIMER)
    product_sync_schedule = product_sync_schedule or read_monthly_timer(PRODUCT_SYNC_TIMER)
    audit_retention_schedule = audit_retention_schedule or read_timer(AUDIT_RETENTION_TIMER)
    ctx = _Context(db=db, now=now, names=vendor_names() if names is None else names)

    windows = _windows(ctx)
    _missed_window(ctx, collect_schedule)
    vendors = _vendors(ctx)
    backup = _backup(ctx)
    product_sync = _product_sync(ctx)
    audit_retention = _audit_retention(ctx)

    next_backup = backup_schedule.next_after(now)
    return {
        "generated_at": now,
        "ok": not ctx.problems,
        "problems": ctx.problems,
        "windows": windows,
        "vendors": vendors,
        "backup": backup,
        "product_sync": product_sync,
        "audit_retention": audit_retention,
        "schedule": {
            "next_window_at": collect_schedule.next_after(now),
            "window_times": [
                f"{at:%H:%M} {zone.key}" for at, zone in collect_schedule.times
            ],
            "collect_timer": collect_schedule.source,
            "next_backup_at": next_backup,
            "backup_random_delay_minutes": round(
                backup_schedule.random_delay.total_seconds() / 60
            ),
            "backup_timer": backup_schedule.source,
            "next_product_sync_at": product_sync_schedule.next_after(now),
            "product_sync_timer": product_sync_schedule.source,
            "next_audit_retention_at": audit_retention_schedule.next_after(now),
            "audit_retention_timer": audit_retention_schedule.source,
        },
    }


def problem_count(db: Session, *, now: datetime | None = None) -> int:
    return len(build_report(db, now=now)["problems"])
