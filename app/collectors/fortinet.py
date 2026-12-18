# app\collectors\fortinet.py

import hashlib
import html

import random
import time
import xml.etree.ElementTree as ET
import re
import httpx
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Callable

from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, default_window_start
from app.collectors.http_retry import get_with_retry


# Fortinet's product list: the product filter on the PSIRT listing page
# (fortiguard.fortinet.com/psirt), which uses the same product names as
# the CVRF documents. fetch_product_list() reads it live; this snapshot
# (taken 2026-09-29) is the fallback if that page can't be read.
FORTINET_PRODUCTS: list[str] = [
    'FortiOS',
    'FortiSwitchManager',
    'FortiSwitch',
    'FortiSwitchAXFixed',
    'FortiAP',
    'FortiAP-U',
    'FortiAP-W2',
    'FortiAP-C',
    'FortiAP-S',
    'FortiManager',
    'FortiAnalyzer',
    'FortiManager Cloud',
    'FortiAnalyzer-BigData',
    'FortiAnalyzer Cloud',
    'FortiClientWindows',
    'FortiClientEMS',
    'FortiClientMac',
    'FortiClientLinux',
    'FortiClientiOS',
    'FortiClientAndroid',
    'FortiClientEMS Cloud',
    'FortiWeb',
    'FortiWebManager',
    'FortiProxy',
    'FortiSandbox',
    'FortiADC',
    'FortiSOAR on-premise',
    'FortiPAM',
    'FortiNAC',
    'FortiMail',
    'FortiPortal',
    'FortiSIEM',
    'FortiVoice',
    'FortiRecorder',
    'FortiTester',
    'FortiAuthenticator',
    'FortiNDR',
    'FortiDDoS-F',
    'FortiSASE',
    'FortiSOAR PaaS',
    'FortiExtender',
    'FortiSandbox PaaS',
    'FortiDeceptor',
    'FortiSandbox Cloud',
    'FortiAIOps',
    'FortiDDoS',
    'FortiIsolator',
    'FortiNAC-F',
    'FortiWLM',
    'FortiDLP',
    'FortiEDR',
    'FortiSRA',
    'FortiGuest',
    'FortiTokenAndroid',
    'FortiWAN',
    'FortiADCManager',
    'FortiCamera',
    'FortiEDR CollectorWindows',
    'FortiEDR Manager',
    'FortiPresence',
    'FortiWLC',
    'AV Engine',
    'FortiAuthenticator OutlookAgent',
    'FortiConverter',
    'FortiDDoS-CM',
    'FortiFone',
    'FortiMonitorOnSight',
    'FortiPAM Chrome Extension',
    'FortiSIEMWindowsAgent',
    'FortiSOAR Agent Communication Bridge',
    'FortiTokenIOS',
    'FortiTokenMobileWP',
    'FortiVoiceUCDesktop',
    'IPS Engine',
]

PSIRT_LISTING_URL = "https://fortiguard.fortinet.com/psirt"


def fetch_product_list() -> list[str]:
    """Fortinet's current product names from the PSIRT page's product
    filter, or the FORTINET_PRODUCTS snapshot if the page can't be read."""
    try:
        response = httpx.get(
            PSIRT_LISTING_URL,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) "
                    "Gecko/20100101 Firefox/130.0"
                )
            },
            timeout=30.0,
            follow_redirects=True,
        )
        response.raise_for_status()
        select = BeautifulSoup(response.text, "html.parser").find(
            "select", id="product_filter"
        )
        names = [
            option.get_text(strip=True)
            for option in (select.find_all("option") if select else [])
        ]
        names = list(dict.fromkeys(name for name in names if name))
        if names:
            return names
    except httpx.HTTPError:
        pass
    return list(FORTINET_PRODUCTS)


@dataclass(frozen=True)
class ListingItem:
    """One row of the PSIRT listing (fortiguard.fortinet.com/psirt?page=N,
    newest published first, 15 per page)."""
    advisory_id: str
    title: str
    cves: tuple[str, ...]
    published_at: datetime | None
    updated_at: datetime | None

    @property
    def newest_date(self) -> datetime:
        return max(
            (d for d in (self.published_at, self.updated_at) if d),
            default=datetime.min.replace(tzinfo=timezone.utc),
        )


_LISTING_DATE = r"[A-Z][a-z]{2} \d{1,2}, \d{4}"


def _listing_date(value: str | None) -> datetime | None:
    try:
        return datetime.strptime(value, "%b %d, %Y").replace(tzinfo=timezone.utc) if value else None
    except ValueError:
        return None


def parse_psirt_listing_page(html_text: str) -> list[ListingItem]:
    """The rows of one PSIRT listing page (div.row#fwb_id_N): ID and title
    in the first <b>, the CVEs, "<updated> Published: <published>"."""
    rows = []
    soup = BeautifulSoup(html_text, "html.parser")
    for row in soup.select("div.row[id^=fwb_id_]"):
        head = row.find("b")
        heading = head.get_text(" ", strip=True) if head else ""
        match = re.search(r"FG-IR-\d{2}-\d+", heading, flags=re.IGNORECASE)
        if not match:
            continue
        text = " | ".join(row.stripped_strings)
        published = re.search(rf"Published:\s*\|?\s*({_LISTING_DATE})", text)
        updated = re.search(rf"({_LISTING_DATE})\s*\|\s*Published:", text)
        rows.append(ListingItem(
            advisory_id=match.group(0).upper(),
            title=heading[match.end():].strip(),
            cves=tuple(dict.fromkeys(c.upper() for c in re.findall(r"CVE-\d{4}-\d+", text, flags=re.I))),
            published_at=_listing_date(published.group(1) if published else None),
            updated_at=_listing_date(updated.group(1) if updated else None),
        ))
    return rows


# Wording of a WAF block or captcha page (fortiguard's WAF answered
# headless Chromium with "Web Page Blocked!"). Looked for in the title and
# visible text only, not in scripts (its CSP allows hcaptcha/recaptcha).
_BLOCK_WORDS = (
    "web page blocked",
    "captcha",
    "access denied",
    "request rejected",
    "are you a robot",
    "verify you are human",
    "unusual traffic",
)


def describe_listing_answer(response: httpx.Response) -> tuple[str, bool]:
    """(what a listing answer without rows was, whether it looks like a
    block/captcha page), for the run's issue. Not retried either way."""
    soup = BeautifulSoup(response.text, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    visible = " ".join(soup.get_text(" ", strip=True).split())
    lowered = f"{title} {visible}".lower()
    blocked = next((word for word in _BLOCK_WORDS if word in lowered), None)

    parts = [f"HTTP {response.status_code}", f"{len(response.content) / 1024:.0f} KB"]
    if title:
        parts.append(f'title "{title[:80]}"')
    if response.history:
        parts.append(f"redirected to {response.url}")
    if blocked:
        return f'block/captcha page ("{blocked}"; ' + ", ".join(parts) + ")", True
    if "fwb_id_" in response.text:
        parts.append("div.row#fwb_id_ rows present but unreadable")
    else:
        parts.append("no div.row#fwb_id_ rows")
    return ", ".join(parts), False


class FortinetHostFailed(httpx.HTTPError):
    """A request not sent: its host failed hard earlier this run."""


def _highest_numbers(advisory_ids) -> dict[str, int]:
    """Per ID prefix ("26"), the highest number among FG-IR-<YY>-<NNN> IDs."""
    highest: dict[str, int] = {}
    for advisory_id in advisory_ids:
        match = re.fullmatch(
            r"FG-IR-(\d{2})-(\d+)", (advisory_id or "").strip().upper()
        )
        if match:
            prefix, number = match.group(1), int(match.group(2))
            highest[prefix] = max(highest.get(prefix, 0), number)
    return highest


def details_pending_note(source_data: dict | None) -> str | None:
    """The advisory page's note for a Fortinet advisory saved from its RSS
    feed item while its CVRF couldn't be fetched yet. None otherwise."""
    if not isinstance(source_data, dict) or not source_data.get(
        "details_pending"
    ):
        return None
    if source_data.get("source") == "fortinet_feed":
        return (
            "From the Fortinet RSS feed; details pending (affected "
            "versions, per-CVE scores and fixes come with the advisory's "
            "CVRF document, which fortiguard.fortinet.com hasn't "
            "delivered yet)"
        )
    return (
        "Details pending: the affected products come from the advisory's "
        "PSIRT page, which fortiguard.fortinet.com hasn't delivered yet"
    )


@dataclass(frozen=True)
class FeedItem:
    advisory_id: str
    title: str
    link: str
    text: str
    published_at: datetime | None
    revised_at: datetime | None
    cvss: float | None
    cves: tuple[str, ...]
    products: tuple[str, ...]
    feed_hash: str

    @property
    def newest_date(self) -> datetime:
        return max(
            (d for d in (self.published_at, self.revised_at) if d),
            default=datetime.min.replace(tzinfo=timezone.utc),
        )


class FortinetCollector(BaseCollector):
    """
    fortiguard.fortinet.com throttles hard (11.2026: 429s, dropped
    connections, TLS EOFs; then a single advisory page took 137 s), while
    the RSS feed (served from filestore.fortinet.com) answers in under a
    second. So:

    1. RSS feed (read first; the run fails only if the feed fails): the
       ~50 most recently published-or-revised advisories. Every feed item
       in the window is saved -- from its CVRF document when that could be
       fetched, else from the feed item itself (ID, title, dates, CVSS,
       CVEs, products named in the text, link) marked "details pending"
       (source_data.details_pending; a note on the advisory page). Later
       runs fetch the CVRF and fill in the same advisory; that fill-in is
       recorded as an invisible change (no "Updated").

    2. CVRF documents, adaptive: one at a time with 1-2 s pauses while
       fortiguard.fortinet.com answers quickly, up to MAX_CVRF_PER_RUN,
       in this order: new or pending items, newest first; then saved
       advisories whose feed item changed (a revision;
       source_data.feed_hash). The first slow answer (over
       SLOW_ANSWER_SECONDS; it is still used), timeout, 429/5xx, 403 or
       dropped connection stops all fortiguard requests for the run (no
       retries there); the rest waits for the next run. The run note says
       how many were fetched and why it stopped.

    3. PSIRT listing (plain GET of fortiguard.fortinet.com/psirt?page=N,
       newest published first; LISTING_PAGES pages, fewer once past the
       window): advisories in the window that are neither saved nor in
       the feed get their CVRF. The feed leaves some out (2026-11-10:
       FG-IR-26-270, -272, -273, -274 of a ~52-advisory release), and
       their IDs can be below the highest known one, which the ID scan
       never reaches (CVE-2026-126258 was missed so). A listing page
       that can't be read stops fortiguard requests like a CVRF does.

    4. ID scan (safety net, only while CVRFs can still be fetched): IDs
       after the highest saved or listed one, until a few misses in a row.

    All fortiguard.fortinet.com requests stop RUN_BUDGET_SECONDS after the
    start (the collection kills a vendor at 60 min). A run with details
    pending is "partial" with a grey note; "success" once none are. A run
    that read the feed sets fallback_complete: System Health doesn't call
    it overdue (the catch-up still starts from the last "success").

    The PSIRT listing's WAF blocks headless Chromium ("Web Page
    Blocked!"); plain HTTP GETs of it are answered (11.2026).
    """

    vendor = "Fortinet"

    RSS_URL = "https://fortiguard.fortinet.com/rss/ir.xml"

    CVRF_URL_TEMPLATE = (
        "https://fortiguard.fortinet.com/"
        "psirt/cvrf/{advisory_id}"
    )

    # The feed answers in under a second; an advisory page took 137 s.
    HTTP_TIMEOUT = 30.0
    CVRF_TIMEOUT = 180.0

    HEADERS = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) "
            "Gecko/20100101 Firefox/130.0"
        ),
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;"
            "q=0.9,*/*;q=0.8"
        ),
        "Accept-Language": "en-US,en;q=0.5",
    }

    # Pause before every request after the first (seconds, random in range).
    REQUEST_PAUSE = (1.0, 2.0)
    # Waits before the retries of a failed feed request; a longer
    # Retry-After (up to the cap) wins. CVRF / PSIRT requests aren't
    # retried: a failure there stops fortiguard for the run.
    RETRY_WAITS = (30.0, 60.0, 120.0)
    RETRY_AFTER_CAP = 300.0

    # CVRF documents (feed items and ID scan together) and PSIRT pages
    # per run; no fortiguard request starts later than RUN_BUDGET_SECONDS
    # minus its timeout after the start. Worst case ~40 min + a 3 min
    # request + the feed: under the 60-minute vendor limit.
    MAX_CVRF_PER_RUN = 50
    # An answer slower than this stops fortiguard requests for the run.
    SLOW_ANSWER_SECONDS = 10.0
    MAX_PSIRT_PAGES_PER_RUN = 2
    RUN_BUDGET_SECONDS = 40 * 60

    # ID scan: misses in a row before a prefix is done.
    ID_SCAN_MISS_LIMIT = 5
    # PSIRT listing pages read per run (15 advisories each, newest first):
    # 90 covers a monthly release with room (2026-11-10: ~52, pages 1-4).
    LISTING_PAGES = 6

    def __init__(
        self,
        *,
        lookback_days: int | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        listing_pages: int | None = None,
        max_cvrf: int | None = None,
    ) -> None:
        """listing_pages / max_cvrf: more than a scheduled run reads (the
        one-off catch-up, app/scripts/fortinet_catch_up.py)."""
        super().__init__()
        self.listing_pages = listing_pages or self.LISTING_PAGES
        self.max_cvrf = max_cvrf or self.MAX_CVRF_PER_RUN
        # PSIRT listing IDs in the window, neither saved nor in the feed
        # (set by fetch).
        self.listing_missing: list[str] = []
        # describe_listing_answer() of the last listing page without rows.
        self.listing_empty_answer: tuple[str, bool] | None = None

        if (
            lookback_days is not None
            and lookback_days < 1
        ):
            raise ValueError(
                "lookback_days must be at least 1"
            )

        self.lookback_days = lookback_days
        self._sleep = sleep
        self._clock = clock
        self._client: httpx.Client | None = None
        self._deadline: float | None = None
        # Every HTTP request sent (retries and redirects included).
        self.request_count = 0
        # host -> error, for a host that failed hard (403, or a failure
        # after every retry).
        self._failed_hosts: dict[str, str] = {}
        # Seconds the last _get took (pause excluded).
        self.last_answer_seconds = 0.0

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------

    def _new_client(self) -> httpx.Client:
        return httpx.Client(
            timeout=self.HTTP_TIMEOUT,
            follow_redirects=True,
            headers=self.HEADERS,
        )

    def _count_request(self, request: httpx.Request) -> None:
        self.request_count += 1

    def _http(self) -> httpx.Client:
        if self._client is None:
            self._client = self._new_client()
            self._client.event_hooks = {
                "request": [self._count_request],
                "response": [],
            }
        return self._client

    def _close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _time_left(self) -> float:
        if self._deadline is None:
            return float("inf")
        return self._deadline - self._clock()

    def _get(
        self,
        url: str,
        timeout: float | None = None,
        retry: bool = True,
    ) -> httpx.Response:
        """One paced GET, with retries unless retry=False. A timeout is
        raised at once (not retried, the host stays usable); a 403 or a
        failure after every retry marks the host failed for the rest of
        the run. Other error statuses (404, ...) are returned for the
        caller to check."""
        host = httpx.URL(url).host
        if host in self._failed_hosts:
            raise FortinetHostFailed(
                f"skipped, {host} failed earlier this run: "
                f"{self._failed_hosts[host]}"
            )

        if self.request_count:
            self._sleep(random.uniform(*self.REQUEST_PAUSE))

        started = self._clock()
        try:
            response = get_with_retry(
                self._http(),
                url,
                waits=self.RETRY_WAITS if retry else (),
                retry_after_cap=self.RETRY_AFTER_CAP,
                sleep=self._sleep,
                retry_timeouts=False,
                deadline=self._deadline,
                clock=self._clock,
                timeout=timeout or self.HTTP_TIMEOUT,
            )
        except httpx.TimeoutException:
            raise
        except httpx.HTTPError as exc:
            # The host that failed: the RSS feed redirects to
            # filestore.fortinet.com, whose failure says nothing about
            # fortiguard.fortinet.com.
            try:
                failed_host = exc.request.url.host
            except RuntimeError:
                failed_host = host
            self._failed_hosts[failed_host] = (
                str(exc) or type(exc).__name__
            )
            raise
        finally:
            self.last_answer_seconds = self._clock() - started

        if response.status_code == 403:
            self._failed_hosts[response.url.host] = (
                f"HTTP 403 for {response.url}"
            )
            response.raise_for_status()

        return response

    # ------------------------------------------------------------------
    # Sources
    # ------------------------------------------------------------------

    def _fetch_cvrf_xml(
        self,
        advisory_id: str,
    ) -> bytes:
        advisory_id = advisory_id.upper().strip()

        if not re.fullmatch(
            r"FG-IR-\d{2}-\d+",
            advisory_id,
        ):
            raise ValueError(
                f"Invalid Fortinet advisory ID: {advisory_id}"
            )

        url = self.CVRF_URL_TEMPLATE.format(
            advisory_id=advisory_id
        )

        response = self._get(
            url, timeout=self.CVRF_TIMEOUT, retry=False
        )
        response.raise_for_status()

        content_type = (
            response.headers
            .get("content-type", "")
            .lower()
        )

        if "xml" not in content_type:
            raise ValueError(
                "Fortinet CVRF endpoint returned "
                f"unexpected content type: {content_type}"
            )

        return response.content

    def _fetch_advisory(
        self,
        advisory_id: str,
    ) -> AdvisoryRecord | None:
        """Fetch+parse one advisory ID; None means it doesn't exist
        (Fortinet's CVRF endpoint returns an empty placeholder document,
        not a 404, for unassigned IDs -- `_parse_cvrf_xml` raises on that
        since it has no title/ID of its own; a 404 counts the same).
        Request failures and timeouts are raised."""
        try:
            cvrf_xml = self._fetch_cvrf_xml(
                advisory_id
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        except ValueError:
            return None

        try:
            return self._parse_cvrf_xml(
                cvrf_xml
            )
        except ValueError:
            return None

    def _listing_page(self, page: int) -> list[ListingItem]:
        response = self._get(
            f"{PSIRT_LISTING_URL}?page={page}", retry=False
        )
        response.raise_for_status()
        rows = parse_psirt_listing_page(response.text)
        # What came back instead, for the run's issue (03.12.2026: one
        # run got a page without rows; nothing said what it was).
        self.listing_empty_answer = (
            None if rows else describe_listing_answer(response)
        )
        return rows

    def _read_feed(self) -> list[FeedItem]:
        """The RSS feed's items, in feed order. Raises when the feed
        can't be read; an empty feed is an empty list."""
        response = self._get(self.RSS_URL)
        response.raise_for_status()

        try:
            root = ET.fromstring(response.content)
        except ET.ParseError as exc:
            raise ValueError(
                f"Fortinet RSS feed isn't XML: {exc}"
            ) from exc

        channel = root.find("channel")
        if self._xml_local_name(root.tag) != "rss" or channel is None:
            raise ValueError(
                "Fortinet RSS feed has no <rss><channel>"
            )

        items: dict[str, FeedItem] = {}
        for element in channel.iter("item"):
            item = self._feed_item(element)
            if item is not None and item.advisory_id not in items:
                items[item.advisory_id] = item
        return list(items.values())

    @classmethod
    def _feed_item(cls, element: ET.Element) -> FeedItem | None:
        title = " ".join((element.findtext("title") or "").split())
        link = (element.findtext("link") or "").strip()
        match = re.search(
            r"FG-IR-\d{2}-\d+",
            " ".join((link, element.findtext("guid") or "", title)),
            flags=re.IGNORECASE,
        )
        if not match:
            return None
        advisory_id = match.group(0).upper()

        raw_description = element.findtext("description") or ""
        text = cls._clean_html(raw_description)

        try:
            published_at = parsedate_to_datetime(
                (element.findtext("pubDate") or "").strip()
            ).astimezone(timezone.utc)
        except (TypeError, ValueError):
            published_at = None

        revised = re.search(
            r"Revised on (\d{4}-\d{2}-\d{2})", text
        )
        revised_at = (
            datetime.fromisoformat(revised.group(1)).replace(
                tzinfo=timezone.utc
            )
            if revised
            else None
        )

        score = re.search(
            r"CVSS\s*v?\d?(?:\.\d)?\s*Score:\s*(\d+(?:\.\d+)?)",
            text,
            flags=re.IGNORECASE,
        )
        cvss = float(score.group(1)) if score else None
        if cvss is not None and not 0 <= cvss <= 10:
            cvss = None

        cves = tuple(
            dict.fromkeys(
                cve.upper()
                for cve in re.findall(
                    r"CVE-\d{4}-\d{4,}", f"{title} {text}", re.IGNORECASE
                )
            )
        )

        # Products named in the text: known Fortinet product names, the
        # longest first so "FortiClientEMS" isn't also "FortiClient...".
        products: list[str] = []
        remaining = f" {title} {text} "
        for name in sorted(FORTINET_PRODUCTS, key=len, reverse=True):
            pattern = rf"(?<![\w-]){re.escape(name)}(?![\w-])"
            if re.search(pattern, remaining):
                products.append(name)
                remaining = re.sub(pattern, " ", remaining)

        feed_hash = hashlib.sha256(
            "\n".join(
                (title, raw_description, element.findtext("pubDate") or "")
            ).encode()
        ).hexdigest()[:16]

        return FeedItem(
            advisory_id=advisory_id,
            title=title or advisory_id,
            link=link or f"https://fortiguard.fortinet.com/psirt/{advisory_id}",
            text=text,
            published_at=published_at,
            revised_at=revised_at,
            cvss=cvss,
            cves=cves,
            products=tuple(sorted(products, key=str.lower)),
            feed_hash=feed_hash,
        )

    def _record_from_feed(self, item: FeedItem) -> AdvisoryRecord:
        """A "details pending" advisory from the feed item alone."""
        severity = (
            self._severity_from_cvss(item.cvss)
            if item.cvss is not None
            else None
        )
        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=item.advisory_id,
            title=item.title,
            description=item.text or None,
            cves=list(item.cves),
            products=[
                ProductImpact(name=name, status="affected")
                for name in item.products
            ],
            cvss=item.cvss,
            severity=severity,
            published_at=item.published_at,
            updated_at=item.revised_at or item.published_at,
            source_url=item.link,
            source_type="rss",
            source_data={
                "source": "fortinet_feed",
                "details_pending": True,
                "feed_hash": item.feed_hash,
            },
            collected_at=datetime.now(timezone.utc),
        )

    @classmethod
    def _load_saved(cls) -> dict[str, dict]:
        """The saved Fortinet advisories: ID -> source_data ({} if none)."""
        from sqlalchemy import select

        from app.db.models import Advisory, Vendor
        from app.db.session import SessionLocal

        with SessionLocal() as db:
            rows = db.execute(
                select(Advisory.advisory_id, Advisory.source_data)
                .join(Vendor, Vendor.id == Advisory.vendor_id)
                .where(Vendor.name == cls.vendor)
            ).all()

        return {
            advisory_id: (data if isinstance(data, dict) else {})
            for advisory_id, data in rows
        }

    def fetch(self) -> list[AdvisoryRecord]:
        try:
            return self._fetch()
        finally:
            self._close()

    def _fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        self.request_count = 0
        self._failed_hosts.clear()
        self.details_pending = 0
        self.info_message = None
        self.fallback_complete = False
        self._deadline = self._clock() + self.RUN_BUDGET_SECONDS

        now = datetime.now(timezone.utc)

        # Default: everything published in the last 365
        # days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        def in_scope(advisory: AdvisoryRecord) -> bool:
            # published OR updated within the window (not just
            # published) -- an older advisory actively revised this
            # year is still current, not stale.
            return (
                (
                    advisory.published_at is not None
                    and advisory.published_at >= cutoff
                )
                or (
                    advisory.updated_at is not None
                    and advisory.updated_at >= cutoff
                )
                or (
                    advisory.published_at is None
                    and advisory.updated_at is None
                )
            )

        def has_content(advisory: AdvisoryRecord) -> bool:
            return bool(
                advisory.cves
                or advisory.cvss is not None
                or advisory.products
            )

        # 1. The feed. Without it the run fails.
        try:
            feed = self._read_feed()
        except (httpx.HTTPError, ValueError) as exc:
            raise RuntimeError(
                f"Fortinet RSS feed couldn't be read: {exc}"
            ) from exc
        # The feed was read: System Health's overdue check counts this
        # run as having received data even while CVRF details are
        # pending (the run stays "partial").
        self.fallback_complete = True

        saved = self._load_saved()

        def is_pending(advisory_id: str) -> bool:
            return bool(saved.get(advisory_id, {}).get("details_pending"))

        # Feed items saved from the feed if their CVRF doesn't come:
        # new ones in the window, and those still pending.
        needs_record = [
            item
            for item in feed
            if is_pending(item.advisory_id)
            or (
                item.advisory_id not in saved
                and (item.newest_date >= cutoff or item.published_at is None)
            )
        ]
        # Saved, complete advisories whose feed item changed: revised.
        revised = [
            item
            for item in feed
            if item.advisory_id in saved
            and not is_pending(item.advisory_id)
            and saved[item.advisory_id].get("feed_hash") != item.feed_hash
        ]

        def newest_first(items: list[FeedItem]) -> list[FeedItem]:
            return sorted(items, key=lambda i: i.newest_date, reverse=True)

        queue = newest_first(needs_record) + newest_first(revised)

        # 2. CVRF documents while fortiguard answers quickly.
        budget = self.max_cvrf
        fetched = 0
        # Why fortiguard requests stopped this run (None: they didn't).
        stopped: str | None = None
        # A hard failure (403, 429/5xx, dropped connection): an issue.
        fortiguard_down: str | None = None
        cvrf_records: dict[str, AdvisoryRecord] = {}

        def can_request(timeout: float) -> bool:
            nonlocal stopped
            if stopped is not None:
                return False
            if self._time_left() <= timeout:
                stopped = "time limit"
                return False
            return True

        def ask(fetch, advisory_id: str):
            """(answered, result) of one fortiguard request; anything but
            a quick answer stops fortiguard requests for the run."""
            nonlocal stopped, fortiguard_down
            try:
                result = fetch(advisory_id)
            except httpx.TimeoutException:
                stopped = f"timeout ({self.last_answer_seconds:.0f} s)"
                return False, None
            except httpx.HTTPError as exc:
                fortiguard_down = str(exc) or type(exc).__name__
                if isinstance(exc, httpx.HTTPStatusError):
                    stopped = f"HTTP {exc.response.status_code}"
                elif isinstance(exc, FortinetHostFailed):
                    stopped = "fortiguard failed earlier"
                else:
                    stopped = f"connection dropped ({type(exc).__name__})"
                return False, None
            if self.last_answer_seconds > self.SLOW_ANSWER_SECONDS:
                stopped = (
                    f"slow answer ({self.last_answer_seconds:.0f} s)"
                )
            return True, result

        for item in queue:
            if budget <= 0 or not can_request(self.CVRF_TIMEOUT):
                break
            budget -= 1
            answered, record = ask(self._fetch_advisory, item.advisory_id)
            if not answered:
                break
            fetched += 1
            if record is not None:
                cvrf_records[item.advisory_id] = record.model_copy(
                    update={
                        "source_data": {
                            "source": "cvrf",
                            "feed_hash": item.feed_hash,
                        },
                        # A saved advisory fetched again: Fortinet edits
                        # CVRF version lists without a revision, so a
                        # change is visible only with a new updated date.
                        "quiet_unless_revised": (
                            item.advisory_id in saved
                        ),
                    }
                )

        advisories: list[AdvisoryRecord] = []
        pending_ids: list[str] = []

        for item in feed:
            record = cvrf_records.get(item.advisory_id)
            if record is not None:
                # A saved advisory (pending or revised) is always
                # updated; a new one only when in the window.
                if item.advisory_id in saved or (
                    in_scope(record) and has_content(record)
                ):
                    advisories.append(record)
            elif item in needs_record:
                advisories.append(self._record_from_feed(item))
                pending_ids.append(item.advisory_id)

        # 3. PSIRT listing: in-window advisories the feed left out.
        feed_ids = {item.advisory_id for item in feed}
        listed: dict[str, ListingItem] = {}
        for page in range(1, self.listing_pages + 1):
            if not can_request(self.HTTP_TIMEOUT):
                break
            answered, rows = ask(self._listing_page, page)
            if not answered:
                break
            if page == 1 and not rows:
                what, blocked = self.listing_empty_answer or ("no details", False)
                self.add_issue(
                    item_id=None,
                    message=(
                        "PSIRT listing page 1 lists no advisories: "
                        + (
                            f"Fortinet answered with a {what}; not retried, next run reads it again"
                            if blocked
                            else f"page changed or a one-off bad answer? ({what})"
                        )
                    ),
                )
                break
            for row in rows:
                listed.setdefault(row.advisory_id, row)
            if not rows or all(row.newest_date < cutoff for row in rows):
                break
        self.listing_missing = [
            row.advisory_id
            for row in listed.values()
            if row.advisory_id not in saved
            and row.advisory_id not in feed_ids
            and row.newest_date >= cutoff
        ]
        listing_left: list[str] = []
        for advisory_id in self.listing_missing:
            if budget <= 0 or not can_request(self.CVRF_TIMEOUT):
                listing_left.append(advisory_id)
                continue
            budget -= 1
            answered, record = ask(self._fetch_advisory, advisory_id)
            if not answered:
                listing_left.append(advisory_id)
                continue
            fetched += 1
            if record is None:
                self.add_issue(
                    item_id=advisory_id,
                    message="On the PSIRT listing, but its CVRF document is empty",
                )
            elif has_content(record):
                advisories.append(
                    record.model_copy(
                        update={"source_data": {"source": "cvrf", "found_via": "psirt_listing"}}
                    )
                )

        # 4. ID scan with what's left of the budget.
        seen = feed_ids | set(listed)
        highest = _highest_numbers(list(saved) + list(seen))
        prefix = f"{now.year % 100:02d}"
        number = highest.get(prefix, 0) + 1
        misses = 0
        while (
            budget > 0
            and misses < self.ID_SCAN_MISS_LIMIT
            and can_request(self.CVRF_TIMEOUT)
        ):
            advisory_id = f"FG-IR-{prefix}-{number:03d}"
            number += 1
            if advisory_id in seen:
                misses = 0
                continue
            budget -= 1
            answered, record = ask(self._fetch_advisory, advisory_id)
            if not answered:
                break
            fetched += 1
            if record is None:
                misses += 1
                continue
            misses = 0
            if in_scope(record) and has_content(record):
                advisories.append(
                    record.model_copy(
                        update={"source_data": {"source": "cvrf"}}
                    )
                )

        # Some CVRF documents carry no product section at all (e.g.
        # third-party Linux kernel / OpenSSL advisories); their products
        # are only listed on the advisory's PSIRT page. Not fetched (no
        # budget, timeout): the advisory stays pending.
        pages_left = self.MAX_PSIRT_PAGES_PER_RUN
        for index, advisory in enumerate(advisories):
            data = advisory.source_data or {}
            if advisory.products or data.get("source") == "fortinet_feed":
                continue
            products = None
            if pages_left > 0 and can_request(self.CVRF_TIMEOUT):
                pages_left -= 1
                _, products = ask(
                    self._products_from_psirt_page, advisory.advisory_id
                )
            if products:
                advisories[index] = advisory.model_copy(
                    update={"products": products}
                )
            elif products is None:
                advisories[index] = advisory.model_copy(
                    update={
                        "source_data": {**data, "details_pending": True},
                        # Not loaded: keep any products already linked.
                        "products_complete": False,
                    }
                )
                pending_ids.append(advisory.advisory_id)
            else:
                self.add_issue(
                    item_id=advisory.advisory_id,
                    message="No affected products in CVRF or on the PSIRT page",
                )

        if fortiguard_down is not None:
            self.add_issue(
                item_id=None,
                message=(
                    "fortiguard.fortinet.com stopped answering "
                    f"(the rest waits for the next run): {fortiguard_down}"
                ),
            )

        if stopped is None and budget <= 0:
            stopped = f"limit of {self.max_cvrf} reached"
        cvrf_note = f"CVRF: {fetched} fetched" + (
            f", stopped: {stopped}" if stopped else ""
        )
        self.details_pending = len(pending_ids)
        if pending_ids:
            self.info_message = (
                f"Details pending for {len(pending_ids)} "
                f"(saved from the RSS feed; {cvrf_note}): "
                + ", ".join(pending_ids)
            )
        elif fetched or stopped:
            self.info_message = cvrf_note
        if listing_left:
            # Still on the listing next run: fetched then.
            self.add_note(
                "On the PSIRT listing, not in the feed, CVRF not fetched yet: "
                + ", ".join(listing_left)
            )

        print(
            f"  Fortinet: {self.request_count} HTTP requests, "
            f"{cvrf_note}, {len(pending_ids)} pending"
        )
        return advisories


    PSIRT_PAGE_URL_TEMPLATE = (
        "https://fortiguard.fortinet.com/psirt/{advisory_id}"
    )

    # Section headings on a PSIRT page that list products, and the status
    # each implies. "Products confirmed NOT Impacted:" is deliberately not
    # here -- those products aren't affected.
    _PAGE_PRODUCT_SECTIONS = {
        "affected products": "affected",
        "products impacted": "affected",
        "impacted products": "affected",
        "products under investigation": "under_investigation",
    }

    def _products_from_psirt_page(
        self,
        advisory_id: str,
    ) -> list[ProductImpact]:
        """Products listed on the advisory's PSIRT page: "Affected
        Products" lines ("FortiOS version 7.0.0 through 7.0.5") and
        "Products Under Investigation:" names ("FortiNAC-F"). A request
        that failed or timed out is raised."""
        response = self._get(
            self.PSIRT_PAGE_URL_TEMPLATE.format(
                advisory_id=advisory_id
            ),
            timeout=self.CVRF_TIMEOUT,
            retry=False,
        )
        if response.status_code == 404:
            return []
        response.raise_for_status()

        lines = [
            " ".join(line.split())
            for line in BeautifulSoup(
                response.text, "html.parser"
            ).get_text("\n").splitlines()
            if line.strip()
        ]

        by_name: dict[str, ProductImpact] = {}
        section_status: str | None = None

        for line in lines:
            heading = line.rstrip(":").strip().lower()
            if heading in self._PAGE_PRODUCT_SECTIONS:
                section_status = self._PAGE_PRODUCT_SECTIONS[heading]
                continue
            if section_status is None:
                continue
            # A section is a run of product lines; anything else (the
            # next heading, "Products confirmed NOT Impacted:", body text)
            # ends it.
            match = re.match(
                r"^(Forti[\w-]+(?: (?!version\b)[\w-]+)*?)(?: version (.+))?$",
                line,
            )
            if not match or len(line) > 90:
                section_status = None
                continue
            name = match.group(1).strip()
            version = (match.group(2) or "").strip()
            impact = by_name.setdefault(
                name,
                ProductImpact(name=name, status=section_status),
            )
            if version and version not in impact.affected_versions:
                impact.affected_versions.append(version)

        return sorted(by_name.values(), key=lambda p: p.name.lower())

    def _fetch_csaf_json(
        self,
        csaf_url: str,
    ) -> dict:
        with httpx.Client(
            timeout=self.HTTP_TIMEOUT,
            follow_redirects=True,
            headers=self.HEADERS,
        ) as client:
            response = client.get(
                csaf_url
            )

            response.raise_for_status()

            try:
                data = response.json()

            except ValueError as exc:
                raise ValueError(
                    "Fortinet CSAF response "
                    "was not valid JSON"
                ) from exc

        if not isinstance(data, dict):
            raise ValueError(
                "Fortinet CSAF response "
                "was not a JSON object"
            )

        return data

    
    @staticmethod
    def _extract_cves(text: str) -> list[str]:
        matches = re.findall(
            r"CVE-\d{4}-\d{4,7}",
            text,
            flags=re.IGNORECASE,
        )

        return sorted(
            {
                match.upper()
                for match in matches
            }
        )


    @staticmethod
    def _parse_psirt_listing(
        html_text: str,
    ) -> dict[str, dict]:

        soup = BeautifulSoup(
            html_text,
            "html.parser",
        )

        results = {}

        rows = soup.select(
            "section.table-body "
            "div.container-xxl > div.row[onclick]"
        )

        print(
            f"PSIRT rows found: {len(rows)}"
        )

        for row in rows:
            onclick = row.get(
                "onclick",
                "",
            )

            advisory_match = re.search(
                r"FG-IR-\d{2}-\d+",
                onclick,
                flags=re.IGNORECASE,
            )

            if not advisory_match:
                continue

            advisory_id = (
                advisory_match
                .group(0)
                .upper()
            )

            # --------------------------------------------------
            # TITLE + CVEs
            # --------------------------------------------------

            first_column = row.find(
                "div",
                class_="col-md-3",
            )

            if first_column is None:
                continue

            heading = first_column.find(
                "b",
                class_=False,
            )

            heading_text = (
                heading.get_text(
                    " ",
                    strip=True,
                )
                if heading
                else ""
            )

            title = re.sub(
                rf"^{re.escape(advisory_id)}\s*",
                "",
                heading_text,
                flags=re.IGNORECASE,
            )

            cves = sorted(
                {
                    tag.get_text(
                        strip=True
                    ).upper()
                    for tag in first_column.select(
                        "b.cve"
                    )
                }
            )

            # --------------------------------------------------
            # DESCRIPTION
            # --------------------------------------------------

            direct_columns = row.find_all(
                "div",
                recursive=False,
            )

            if len(direct_columns) < 3:
                continue

            description = (
                direct_columns[1]
                .get_text(
                    " ",
                    strip=True,
                )
            )

            # --------------------------------------------------
            # AFFECTED PRODUCTS
            # --------------------------------------------------

            product_column = direct_columns[2]

            products = []

            for group in product_column.select(
                ".item-group"
            ):

                product_tag = group.find(
                    "b"
                )

                versions_tag = (
                    group.select_one(
                        ".item-sub"
                    )
                )

                if product_tag is None:
                    continue

                product_name = (
                    product_tag.get_text(
                        " ",
                        strip=True,
                    )
                )

                versions = ""

                if versions_tag:
                    versions = (
                        versions_tag
                        .get_text(
                            " ",
                            strip=True,
                        )
                    )

                products.append(
                    {
                        "name": product_name,
                        "versions": versions,
                    }
                )

            # --------------------------------------------------
            # SEVERITY
            # --------------------------------------------------

            row_text = row.get_text(
                " ",
                strip=True,
            )

            severity = None

            for level in (
                "Critical",
                "High",
                "Medium",
                "Low",
                "Info",
            ):
                if re.search(
                    rf"\b{level}\b",
                    row_text,
                    flags=re.IGNORECASE,
                ):
                    # Informational rows are stored as "None", the
                    # same as every other collector.
                    severity = (
                        "None"
                        if level == "Info"
                        else level
                    )
                    break

            # --------------------------------------------------
            # RESULT
            # --------------------------------------------------

            results[advisory_id] = {
                "advisory_id": advisory_id,
                "title": title,
                "cves": cves,
                "description_short": description,
                "products": products,
                "severity": severity,
            }

        return results


    @staticmethod
    def _xml_local_name(tag: str) -> str:
        if "}" in tag:
            return tag.split("}", 1)[1]

        return tag


    @staticmethod
    def _xml_text(
        element: ET.Element | None,
    ) -> str | None:
        if element is None:
            return None

        if element.text is None:
            return None

        value = element.text.strip()

        return value or None


    @classmethod
    def _xml_child(
        cls,
        element: ET.Element,
        name: str,
    ) -> ET.Element | None:
        for child in element:
            if cls._xml_local_name(
                child.tag
            ) == name:
                return child

        return None

    @staticmethod
    def _version_sort_key(
        value: str,
    ) -> tuple:
        parts = re.split(
            r"(\d+)",
            value.lower(),
        )

        return tuple(
            (
                0,
                int(part),
            )
            if part.isdigit()
            else (
                1,
                part,
            )
            for part in parts
        )


    @staticmethod
    def _normalize_product_version(
        product_name: str,
        version_name: str,
    ) -> str:
        product_name = product_name.strip()
        version_name = version_name.strip()

        prefix_pattern = re.compile(
            rf"^{re.escape(product_name)}\s+",
            flags=re.IGNORECASE,
        )

        normalized = prefix_pattern.sub(
            "",
            version_name,
            count=1,
        ).strip()

        return normalized or version_name


    @classmethod
    def _parse_cvrf_xml(
        cls,
        xml_data: bytes,
    ) -> AdvisoryRecord:
        try:
            root = ET.fromstring(
                xml_data
            )

        except ET.ParseError as exc:
            raise ValueError(
                "Fortinet CVRF contains invalid XML"
            ) from exc

        # --------------------------------------------------
        # Document metadata
        # --------------------------------------------------

        document_title_element = cls._xml_child(
            root,
            "DocumentTitle",
        )

        title = cls._xml_text(
            document_title_element
        )

        tracking = cls._xml_child(
            root,
            "DocumentTracking",
        )

        if tracking is None:
            raise ValueError(
                "Fortinet CVRF has no DocumentTracking"
            )

        identification = cls._xml_child(
            tracking,
            "Identification",
        )

        advisory_id = None

        if identification is not None:
            advisory_id = cls._xml_text(
                cls._xml_child(
                    identification,
                    "ID",
                )
            )

        if not advisory_id:
            raise ValueError(
                "Fortinet CVRF has no advisory ID"
            )

        if not title:
            raise ValueError(
                f"Fortinet CVRF {advisory_id} "
                "has no title"
            )

        published_at = cls._parse_csaf_datetime(
            cls._xml_text(
                cls._xml_child(
                    tracking,
                    "InitialReleaseDate",
                )
            )
        )

        updated_at = cls._parse_csaf_datetime(
            cls._xml_text(
                cls._xml_child(
                    tracking,
                    "CurrentReleaseDate",
                )
            )
        )

        # --------------------------------------------------
        # Description
        # --------------------------------------------------

        description = None

        document_notes = cls._xml_child(
            root,
            "DocumentNotes",
        )

        if document_notes is not None:
            for note in document_notes:
                if cls._xml_local_name(
                    note.tag
                ) != "Note":
                    continue

                note_type = (
                    note.attrib
                    .get("Type", "")
                    .lower()
                )

                note_title = (
                    note.attrib
                    .get("Title", "")
                    .lower()
                )

                if (
                    note_type == "summary"
                    or note_title == "summary"
                ):
                    description = cls._xml_text(
                        note
                    )

                    if description:
                        break

        # --------------------------------------------------
        # Build ProductID lookup from ProductTree
        # --------------------------------------------------

        product_lookup: dict[
            str,
            dict[str, str],
        ] = {}

        product_tree = cls._xml_child(
            root,
            "ProductTree",
        )

        def walk_branch(
            branch: ET.Element,
            product_name: str | None = None,
            version_name: str | None = None,
        ) -> None:
            branch_type = branch.attrib.get(
                "Type"
            )

            branch_name = branch.attrib.get(
                "Name"
            )

            if (
                branch_type == "Product Name"
                and branch_name
            ):
                product_name = branch_name

            elif (
                branch_type == "Product Version"
                and branch_name
            ):
                version_name = branch_name

            for child in branch:
                child_name = cls._xml_local_name(
                    child.tag
                )

                if child_name == "Branch":
                    walk_branch(
                        child,
                        product_name,
                        version_name,
                    )

                elif child_name == "FullProductName":
                    product_id = child.attrib.get(
                        "ProductID"
                    )

                    if not product_id:
                        continue

                    product_lookup[product_id] = {
                        "product_name": (
                            product_name
                            or cls._xml_text(child)
                            or product_id
                        ),
                        "version_name": (
                            version_name
                            or cls._xml_text(child)
                            or product_id
                        ),
                    }

        if product_tree is not None:
            for child in product_tree:
                if cls._xml_local_name(
                    child.tag
                ) == "Branch":
                    walk_branch(child)

        # --------------------------------------------------
        # Parse vulnerabilities
        # --------------------------------------------------

        cves: set[str] = set()

        cvss_scores: list[float] = []

        # Each <Vulnerability> is one CVE with its own score set, so the
        # score is kept per CVE (not only the advisory-wide maximum).
        cve_scores: dict[str, float] = {}

        source_url = None

        products_by_name: dict[
            str,
            dict[str, set[str]],
        ] = {}

        vulnerabilities = [
            child
            for child in root
            if cls._xml_local_name(
                child.tag
            ) == "Vulnerability"
        ]

        for vulnerability in vulnerabilities:
            # ----------------------------------------------
            # CVE
            # ----------------------------------------------

            cve = cls._xml_text(
                cls._xml_child(
                    vulnerability,
                    "CVE",
                )
            )

            if cve:
                cves.add(
                    cve.upper()
                )

            # ----------------------------------------------
            # Product statuses
            # ----------------------------------------------

            product_statuses = cls._xml_child(
                vulnerability,
                "ProductStatuses",
            )

            if product_statuses is not None:
                for status in product_statuses:
                    if cls._xml_local_name(
                        status.tag
                    ) != "Status":
                        continue

                    status_type = (
                        status.attrib
                        .get("Type", "")
                        .strip()
                        .lower()
                    )

                    for product_id_element in status:
                        if cls._xml_local_name(
                            product_id_element.tag
                        ) != "ProductID":
                            continue

                        product_id = cls._xml_text(
                            product_id_element
                        )

                        if not product_id:
                            continue

                        product_info = product_lookup.get(
                            product_id
                        )

                        if product_info is None:
                            raise ValueError(
                                "Fortinet CVRF references "
                                "an unknown ProductID: "
                                f"{product_id}"
                            )

                        product_name = product_info[
                            "product_name"
                        ]

                        version_name = cls._normalize_product_version(
                            product_name,
                            product_info["version_name"],
                        )

                        if (
                            product_name
                            not in products_by_name
                        ):
                            products_by_name[
                                product_name
                            ] = {
                                "affected": set(),
                                "not_affected": set(),
                            }

                        if status_type == "known affected":
                            products_by_name[
                                product_name
                            ]["affected"].add(
                                version_name
                            )

                        elif (
                            status_type
                            == "known not affected"
                        ):
                            products_by_name[
                                product_name
                            ]["not_affected"].add(
                                version_name
                            )

            # ----------------------------------------------
            # CVSS
            # ----------------------------------------------

            for element in vulnerability.iter():
                element_name = cls._xml_local_name(
                    element.tag
                )

                if element_name not in {
                    "BaseScoreV3",
                    "BaseScore",
                }:
                    continue

                score_text = cls._xml_text(
                    element
                )

                if not score_text:
                    continue

                try:
                    score = float(
                        score_text
                    )

                except ValueError:
                    continue

                if 0.0 <= score <= 10.0:
                    cvss_scores.append(
                        score
                    )

                    if cve:
                        cve_key = cve.upper()
                        cve_scores[cve_key] = max(
                            score,
                            cve_scores.get(cve_key, score),
                        )

            # ----------------------------------------------
            # Official reference URL
            # ----------------------------------------------

            references = cls._xml_child(
                vulnerability,
                "References",
            )

            if (
                references is not None
                and source_url is None
            ):
                for reference in references:
                    if cls._xml_local_name(
                        reference.tag
                    ) != "Reference":
                        continue

                    url = cls._xml_text(
                        cls._xml_child(
                            reference,
                            "URL",
                        )
                    )

                    if url:
                        source_url = url
                        break

        # --------------------------------------------------
        # Convert products into ProductImpact objects
        # --------------------------------------------------

        products: list[ProductImpact] = []

        for product_name, product_data in (
            products_by_name.items()
        ):
            affected_versions = sorted(
                product_data["affected"],
                key=cls._version_sort_key,
            )

            not_affected_versions = sorted(
                product_data["not_affected"],
                key=cls._version_sort_key,
            )

            if affected_versions:
                status = "affected"

            elif not_affected_versions:
                status = "not_affected"

            else:
                status = "unknown"

            products.append(
                ProductImpact(
                    name=product_name,
                    affected_versions=affected_versions,
                    not_affected_versions=(
                        not_affected_versions
                    ),
                    remediation=None,
                    status=status,
                )
            )

        products.sort(
            key=lambda product: (
                product.name.lower()
            )
        )

        # --------------------------------------------------
        # Advisory-level CVSS / severity
        # --------------------------------------------------

        cvss = (
            max(cvss_scores)
            if cvss_scores
            else None
        )

        severity = (
            cls._severity_from_cvss(
                cvss
            )
            if cvss is not None
            else None
        )

        # --------------------------------------------------
        # Source URL fallback
        # --------------------------------------------------

        if source_url is None:
            source_url = (
                "https://fortiguard.fortinet.com/"
                f"psirt/{advisory_id}"
            )

        # --------------------------------------------------
        # Final normalized record
        # --------------------------------------------------

        cve_details = [
            CVEImpact(
                cve_id=cve_id,
                cvss=cve_scores.get(cve_id),
                severity=(
                    cls._severity_from_cvss(cve_scores[cve_id])
                    if cve_id in cve_scores
                    else severity
                ),
            )
            for cve_id in sorted(cves)
        ]

        return AdvisoryRecord(
            vendor=cls.vendor,
            advisory_id=advisory_id,
            title=title,
            description=description,
            cves=sorted(cves),
            cve_details=cve_details,
            products=products,
            cvss=cvss,
            severity=severity,
            published_at=published_at,
            # Mirror published_at when the CVRF tracking block has no
            # CurrentReleaseDate of its own, same as the other collectors
            # do without a real update date to offer.
            updated_at=updated_at or published_at,
            source_url=source_url,
            source_type="cvrf",
            collected_at=datetime.now(
                timezone.utc
            ),
        )

    @classmethod
    def _parse_csaf_document(
        cls,
        data: dict,
    ) -> AdvisoryRecord:
        document = data.get("document", {})
        tracking = document.get("tracking", {})
        vulnerabilities = data.get("vulnerabilities", [])

        advisory_id = tracking.get("id")

        if not advisory_id:
            raise ValueError(
                "Fortinet CSAF document has no tracking ID"
            )

        title = document.get("title")

        if not title:
            raise ValueError(
                f"Fortinet CSAF {advisory_id} has no title"
            )

        cves: set[str] = set()

        products_by_name: dict[str, dict] = {}

        cvss_scores: list[float] = []
        severities: list[str] = []

        description = None
        source_url = None

        for vulnerability in vulnerabilities:
            # --------------------------------------------------
            # CVE
            # --------------------------------------------------

            cve = vulnerability.get("cve")

            if cve:
                cves.add(
                    cve.upper()
                )

            # --------------------------------------------------
            # CVSS + severity
            # --------------------------------------------------

            scores = vulnerability.get(
                "scores",
                [],
            )

            for score in scores:
                cvss_data = score.get(
                    "cvss_v3",
                    {},
                )

                base_score = cvss_data.get(
                    "baseScore"
                )

                if base_score is not None:
                    cvss_scores.append(
                        float(base_score)
                    )

                base_severity = cvss_data.get(
                    "baseSeverity"
                )

                if base_severity:
                    severities.append(
                        base_severity.capitalize()
                    )

            # --------------------------------------------------
            # Description + official reference
            # --------------------------------------------------

            for reference in vulnerability.get(
                "references",
                [],
            ):
                if description is None:
                    summary = reference.get(
                        "summary"
                    )

                    if summary:
                        description = (
                            summary.strip()
                        )

                if source_url is None:
                    url = reference.get(
                        "url"
                    )

                    if url:
                        source_url = url

            # Fallback description from CSAF notes
            if description is None:
                for note in vulnerability.get(
                    "notes",
                    [],
                ):
                    if (
                        note.get("category")
                        == "summary"
                    ):
                        text = note.get("text")

                        if text:
                            description = (
                                text.strip()
                            )
                            break

            # --------------------------------------------------
            # Product information
            # --------------------------------------------------

            product_status = vulnerability.get(
                "product_status",
                {},
            )

            affected_versions = (
                product_status.get(
                    "known_affected",
                    [],
                )
            )

            not_affected_versions = (
                product_status.get(
                    "known_not_affected",
                    [],
                )
            )

            product_names: set[str] = set()

            # Product names from CVSS score records
            for score in scores:
                for product_name in score.get(
                    "products",
                    [],
                ):
                    if product_name:
                        product_names.add(
                            product_name
                        )

            # Product names can also occur in remediation
            remediations = vulnerability.get(
                "remediations",
                [],
            )

            for remediation in remediations:
                for product_name in remediation.get(
                    "product_ids",
                    [],
                ):
                    if product_name:
                        product_names.add(
                            product_name
                        )

            for product_name in product_names:
                if product_name not in products_by_name:
                    products_by_name[product_name] = {
                        "affected_versions": [],
                        "not_affected_versions": [],
                        "remediations": [],
                    }

                product_data = products_by_name[
                    product_name
                ]

                for version in affected_versions:
                    if version.startswith(
                        product_name
                    ):
                        if (
                            version
                            not in product_data[
                                "affected_versions"
                            ]
                        ):
                            product_data[
                                "affected_versions"
                            ].append(version)

                for version in not_affected_versions:
                    if version.startswith(
                        product_name
                    ):
                        if (
                            version
                            not in product_data[
                                "not_affected_versions"
                            ]
                        ):
                            product_data[
                                "not_affected_versions"
                            ].append(version)

                for remediation in remediations:
                    remediation_products = (
                        remediation.get(
                            "product_ids",
                            [],
                        )
                    )

                    if (
                        product_name
                        not in remediation_products
                    ):
                        continue

                    details = remediation.get(
                        "details"
                    )

                    if (
                        details
                        and details
                        not in product_data[
                            "remediations"
                        ]
                    ):
                        product_data[
                            "remediations"
                        ].append(details)

        # --------------------------------------------------
        # Convert product data into ProductImpact objects
        # --------------------------------------------------

        products = []

        for product_name, product_data in (
            products_by_name.items()
        ):
            remediation = None

            if product_data["remediations"]:
                remediation = "\n".join(
                    product_data[
                        "remediations"
                    ]
                )

            products.append(
                ProductImpact(
                    name=product_name,
                    affected_versions=product_data[
                        "affected_versions"
                    ],
                    not_affected_versions=product_data[
                        "not_affected_versions"
                    ],
                    remediation=remediation,
                    status="affected",
                )
            )

        products.sort(
            key=lambda product: product.name.lower()
        )

        # --------------------------------------------------
        # CVSS
        # --------------------------------------------------

        cvss = (
            max(cvss_scores)
            if cvss_scores
            else None
        )

        severity = None

        if cvss is not None:
            severity = cls._severity_from_cvss(
                cvss
            )
        elif severities:
            severity = severities[0]

        # --------------------------------------------------
        # Dates
        # --------------------------------------------------

        published_at = cls._parse_csaf_datetime(
            tracking.get(
                "initial_release_date"
            )
        )

        updated_at = cls._parse_csaf_datetime(
            tracking.get(
                "current_release_date"
            )
        )

        # --------------------------------------------------
        # Source URL
        # --------------------------------------------------

        if source_url is None:
            source_url = (
                "https://fortiguard.fortinet.com/"
                f"psirt/{advisory_id}"
            )

        return AdvisoryRecord(
            vendor=cls.vendor,
            advisory_id=advisory_id,
            title=title,
            description=description,
            cves=sorted(cves),
            products=products,
            cvss=cvss,
            severity=severity,
            published_at=published_at,
            # Mirror published_at when the CSAF tracking block has no
            # current_release_date of its own, same as the other
            # collectors do without a real update date to offer.
            updated_at=updated_at or published_at,
            source_url=source_url,
            source_type="csaf",
            collected_at=datetime.now(
                timezone.utc
            ),
        )


    @staticmethod
    def _extract_cvss(
        text: str,
    ) -> float | None:

        match = re.search(
            r"CVSSv?\d*(?:\.\d+)?\s+Score:\s*"
            r"(\d+(?:\.\d+)?)",
            text,
            flags=re.IGNORECASE,
        )

        if not match:
            return None

        value = float(
            match.group(1)
        )

        if 0.0 <= value <= 10.0:
            return value

        return None

    @staticmethod
    def _extract_severity(
        text: str,
    ) -> str | None:

        match = re.search(
            r"\b("
            r"Critical|High|Medium|Low"
            r")\b",
            text,
            flags=re.IGNORECASE,
        )

        if not match:
            return None

        return (
            match.group(1)
            .capitalize()
        )

    @staticmethod
    def _parse_csaf_datetime(
        value: str | None,
    ) -> datetime | None:
        if not value:
            return None

        parsed = datetime.fromisoformat(
            value.replace(
                "Z",
                "+00:00",
            )
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=timezone.utc
            )

        return parsed.astimezone(
            timezone.utc
        )


    @staticmethod
    def _severity_from_cvss(
        cvss: float,
    ) -> str:

        if cvss >= 9.0:
            return "Critical"

        if cvss >= 7.0:
            return "High"

        if cvss >= 4.0:
            return "Medium"

        if cvss > 0:
            return "Low"

        return "None"

    @staticmethod
    def _parse_date(parsed_date) -> datetime | None:
        if parsed_date is None:
            return None

        return datetime(
            parsed_date.tm_year,
            parsed_date.tm_mon,
            parsed_date.tm_mday,
            parsed_date.tm_hour,
            parsed_date.tm_min,
            parsed_date.tm_sec,
            tzinfo=timezone.utc,
        )

    @staticmethod
    def _clean_html(
        text: str,
    ) -> str:

        if not text:
            return ""

        unescaped = html.unescape(
            text
        )

        soup = BeautifulSoup(
            unescaped,
            "html.parser",
        )

        return soup.get_text(
            separator=" ",
            strip=True,
        )