"""
GET with retries for transient failures: rate limiting (429, honouring
Retry-After), 5xx gateway errors, and dropped connections / timeouts /
TLS EOFs ("Server disconnected without sending a response",
"[SSL: UNEXPECTED_EOF_WHILE_READING]"), which httpx raises as
TransportError subclasses.
"""

import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable

import httpx

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})


def retry_after_seconds(response: httpx.Response) -> float | None:
    """A response's Retry-After as seconds (delta-seconds or HTTP date)."""
    value = (response.headers.get("Retry-After") or "").strip()
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def get_with_retry(
    client: httpx.Client,
    url: str,
    *,
    waits: tuple[float, ...],
    retry_after_cap: float,
    sleep: Callable[[float], None] = time.sleep,
    statuses: frozenset[int] = RETRY_STATUSES,
    retry_timeouts: bool = True,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    **kwargs,
) -> httpx.Response:
    """GET url; after a retryable failure wait waits[i] (or the server's
    Retry-After, up to retry_after_cap, when longer) and try again. Returns
    the first non-retryable response (the caller checks its status);
    raises the last error when every attempt failed.

    retry_timeouts=False: a timeout is raised at once (a slow server
    doesn't get faster by asking again). deadline (a clock() value): no
    retry whose wait would end after it; the last error is raised."""
    last_error: Exception | None = None
    retry_after: float | None = None

    for attempt in range(len(waits) + 1):
        if attempt:
            wait = waits[attempt - 1]
            if retry_after is not None:
                wait = max(wait, min(retry_after, retry_after_cap))
            if deadline is not None and clock() + wait > deadline:
                break
            sleep(wait)

        retry_after = None
        try:
            response = client.get(url, **kwargs)
        except httpx.TimeoutException as exc:
            if not retry_timeouts:
                raise
            last_error = exc
            continue
        except httpx.TransportError as exc:
            last_error = exc
            continue

        if response.status_code in statuses:
            last_error = httpx.HTTPStatusError(
                f"HTTP {response.status_code} for {url}",
                request=response.request,
                response=response,
            )
            retry_after = retry_after_seconds(response)
            continue

        return response

    raise last_error  # type: ignore[misc]
