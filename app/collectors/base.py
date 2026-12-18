import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx

from app.collectors.http_retry import get_with_retry
from app.models.advisory import AdvisoryRecord


# A collector's window without lookback_days / since (a full run, the
# catch-up for a vendor that never succeeded): the last 365 days, rolling,
# so it never shrinks to a few days on 1 January (docs/collectors.md,
# problem 12).
DEFAULT_WINDOW_DAYS = 365


def default_window_start(now: datetime | None = None) -> datetime:
    return (now or datetime.now(timezone.utc)) - timedelta(days=DEFAULT_WINDOW_DAYS)


@dataclass(frozen=True)
class CollectorIssue:
    item_id: str | None
    message: str


class BaseCollector(ABC):
    vendor: str

    def __init__(self) -> None:
        self.issues: list[CollectorIssue] = []
        # Set by a collector that couldn't read its whole window (e.g.
        # pagination stopped early): what it returns is saved, but part
        # of the window is missing -- worse than an ordinary partial run.
        self.incomplete = False
        # Set by a collector whose own source failed but whose fallback
        # source read the whole window: the run stays "partial" (never
        # "success"), but nothing fetched then means nothing new, not
        # that every item failed.
        self.fallback_complete = False
        # Set by a collector whose own source failed but whose fallback
        # counts as a proper source (VMware: CERT alerts while Broadcom
        # blocks it): the run can be "success", but the catch-up still
        # starts from the last run without it.
        self.via_fallback = False
        # A short note for System Health, shown in grey (not a problem).
        self.info_message: str | None = None
        # Set by a collector that counts its whole source each run (HPE:
        # bulletins in the library), saved on the run; the next run
        # compares against it to spot a source that suddenly shrank.
        self.source_total: int | None = None
        # Items saved with their details still to come (Fortinet: from
        # the RSS feed while the CVRF couldn't be fetched): the run is
        # "partial" with info_message saying so, though nothing failed.
        self.details_pending = 0

    def add_issue(
        self,
        *,
        item_id: str | None,
        message: str,
    ) -> None:
        self.issues.append(
            CollectorIssue(
                item_id=item_id,
                message=message,
            )
        )

    def add_note(self, text: str) -> None:
        """Add a grey note for System Health (info_message), keeping any
        note already set: a fallback that worked, not a problem."""
        self.info_message = f"{self.info_message}; {text}" if self.info_message else text

    def require_items(self, count: int, source: str) -> bool:
        """A source that always lists something (a vendor's whole advisory
        archive, OpenCVE's vendor list) listing nothing means it's broken
        or changed, not that there's nothing new: record an issue so the
        run is never "success". Returns True when count > 0."""
        if count > 0:
            return True
        self.add_issue(
            item_id=None,
            message=f"{source} listed nothing (it never should): treated as a failed read, not 'nothing new'",
        )
        return False

    # Retries of http_get: waits between attempts (a longer Retry-After
    # wins, up to RETRY_AFTER_CAP). Tests set retry_sleep to a no-op.
    RETRY_WAITS: tuple[float, ...] = (5.0, 15.0, 45.0)
    RETRY_AFTER_CAP = 120.0
    retry_sleep = staticmethod(time.sleep)

    def http_get(self, client: httpx.Client, url: str, **kwargs) -> httpx.Response:
        """GET with the shared retries (http_retry.get_with_retry: 429 /
        5xx / dropped connections / timeouts, honouring Retry-After);
        raises on a final 4xx/5xx, so the caller sees one clear error."""
        kwargs.setdefault("waits", self.RETRY_WAITS)
        kwargs.setdefault("retry_after_cap", self.RETRY_AFTER_CAP)
        response = get_with_retry(client, url, sleep=self.retry_sleep, **kwargs)
        response.raise_for_status()
        return response

    @abstractmethod
    def fetch(self) -> list[AdvisoryRecord]:
        """Fetch and normalize advisories."""
        raise NotImplementedError