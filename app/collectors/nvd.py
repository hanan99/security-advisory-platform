"""
Shared NVD API access for the collectors (ManageEngine, Ivanti, Rubrik,
VMware fallback). Trend Micro and Ruckus don't call the NVD API (they
read NVD's JSON embedded in OpenCVE pages).

- nvd_get: one GET of NVD's CVE API through the shared get_with_retry:
  dropped connections, timeouts, 403/429 (NVD's rate limiting) and 5xx
  (NVD's frequent 503 "Service Unavailable") are retried after 10, 30,
  60 s, or NVD's Retry-After when longer (up to 120 s). Raises
  httpx.HTTPStatusError / TransportError once every attempt failed; the
  callers keep their own handling of that (issue / grey note, partial).
- Optional API key: NVD_API_KEY in the collector's environment
  (/etc/security-monitor/collector.env in production) is sent as NVD's
  "apiKey" header -- never in the URL, so it never shows up in an error
  message or a log line. With a key NVD allows 50 requests per 30 s
  instead of 5, so the pause between requests drops from ~6 s to 1 s.
  Without one, everything works as before.
"""

import os
import time
from typing import Callable

import httpx

from app.collectors.http_retry import RETRY_STATUSES, get_with_retry

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RETRY_WAITS = (10.0, 30.0, 60.0)
NVD_RETRY_AFTER_CAP = 120.0
# NVD answers a rate-limited request with 403 as well as 429.
NVD_RETRY_STATUSES = RETRY_STATUSES | {403}
# NVD's public limits: 5 requests per rolling 30 s without a key, 50 with one.
GAP_WITHOUT_KEY = 6.5
GAP_WITH_KEY = 1.0


def api_key() -> str | None:
    """The NVD API key from NVD_API_KEY, None when unset or blank."""
    return (os.environ.get("NVD_API_KEY") or "").strip() or None


def request_gap() -> float:
    """Seconds to wait between two NVD requests."""
    return GAP_WITH_KEY if api_key() else GAP_WITHOUT_KEY


def is_outage(exc: Exception) -> bool:
    """NVD didn't answer usefully after the retries (connection, timeout,
    rate limit, 5xx), as opposed to e.g. a 404 for one CVE."""
    if isinstance(exc, httpx.TransportError):
        return True
    return (
        isinstance(exc, httpx.HTTPStatusError)
        and exc.response.status_code in NVD_RETRY_STATUSES
    )


def new_client() -> httpx.Client:
    """The client nvd_get uses when none is given (tests replace it)."""
    return httpx.Client(follow_redirects=True)


def nvd_get(
    params: dict,
    *,
    client: httpx.Client | None = None,
    timeout: float = 60.0,
    waits: tuple[float, ...] = NVD_RETRY_WAITS,
    sleep: Callable[[float], None] | None = None,
    retry_timeouts: bool = True,
) -> httpx.Response:
    """GET NVD_API with params, retried; raises for a non-2xx answer once
    the retries are used up (raise_for_status). sleep defaults to
    time.sleep looked up at call time (tests replace it)."""
    key = api_key()
    headers = {"apiKey": key} if key else {}
    own_client = client is None
    client = client or new_client()
    try:
        response = get_with_retry(
            client,
            NVD_API,
            params=params,
            headers=headers,
            timeout=timeout,
            waits=waits,
            retry_after_cap=NVD_RETRY_AFTER_CAP,
            statuses=NVD_RETRY_STATUSES,
            sleep=sleep or (lambda seconds: time.sleep(seconds)),
            retry_timeouts=retry_timeouts,
        )
        response.raise_for_status()
        return response
    finally:
        if own_client:
            client.close()
