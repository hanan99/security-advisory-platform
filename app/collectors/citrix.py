import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from app.collectors.base import BaseCollector, default_window_start
from app.collectors.cvss import best_cveorg_cvss, severity_from_score, vendor_word
from typing import Any, Callable

import httpx
from bs4 import BeautifulSoup

from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

from urllib.parse import parse_qs, urlparse
from playwright.sync_api import sync_playwright

CITRIX_PRODUCT_DISCOVERY_LIMIT = 500

CITRIX_ARTICLE_API = (
    "https://api-csm.citrix.com/"
    "es/cau/articles/get_article_details/enduser"
)

HTTP_TIMEOUT = 30.0

CITRIX_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Referer": "https://support.citrix.com/",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/151.0.0.0 Safari/537.36"
    ),
}

CITRIX_BULLETIN_LIST_URL = (
    "https://support.citrix.com/support-home/"
    "topic-article-list"
    "?trendingCategory=20"
    "&trendingTopicName=Security%20Bulletin"
)

CVE_PATTERN = re.compile(
    r"CVE-\d{4}-\d{4,}",
    re.IGNORECASE,
)

CITRIX_ARTICLE_PATH_PATTERN = re.compile(
    r"/external/article/(?:CTX)?(\d+)(?:/|$)",
    re.IGNORECASE,
)

CVSS_SCORE_PATTERN = re.compile(
    r"Base\s+Score:\s*([0-9]+(?:\.[0-9]+)?)",
    re.IGNORECASE,
)

def _citrix_article_activity_at(
    article: dict[str, Any],
) -> datetime | None:
    other = (
        article.get(
            "articleOtherInfoVO"
        )
        or {}
    )

    published_at = (
        _parse_citrix_datetime(
            other.get(
                "firstPublishedDateVal"
            )
        )
        or _parse_citrix_datetime(
            other.get(
                "publishedDateVal"
            )
        )
        or _parse_citrix_datetime(
            article.get(
                "publishedDateVal"
            )
        )
    )

    updated_at = (
        _parse_citrix_datetime(
            article.get(
                "updatedTime"
            )
        )
        or _parse_citrix_datetime(
            article.get(
                "updateddatetime"
            ),
            CITRIX_UPDATEDDATETIME_TZ,
        )
    )

    dates = [
        value
        for value in (
            published_at,
            updated_at,
        )
        if value is not None
    ]

    if not dates:
        return None

    return max(dates)


class CitrixCollectorError(RuntimeError):
    pass



def _extract_section_list_items(
    html: str,
    heading_text: str,
) -> list[str]:
    soup = BeautifulSoup(
        html,
        "html.parser",
    )

    target = heading_text.lower()

    heading = None

    for candidate in soup.find_all(
        ["h1", "h2", "h3", "h4", "h5"]
    ):
        text = _clean_text(
            candidate.get_text(
                " ",
                strip=True,
            )
        ).lower()

        if target in text:
            heading = candidate
            break

    if heading is None:
        return []

    items: list[str] = []

    sibling = heading.find_next_sibling()

    while sibling is not None:
        if sibling.name in {
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
        }:
            break

        # Tables can contain nested lists such as
        # vulnerability pre-conditions. Those are
        # not section list items.
        if sibling.name == "table":
            sibling = sibling.find_next_sibling()
            continue

        for li in sibling.find_all(
            "li"
        ):
            if li.find_parent("table") is not None:
                continue

            text = _clean_text(
                li.get_text(
                    " ",
                    strip=True,
                )
            )

            if text:
                items.append(text)

        sibling = sibling.find_next_sibling()

    return items

# Citrix's product lines (from the docs.citrix.com / docs.netscaler.com
# product indexes), so the vendor's full product list is known without
# depending on which products happened to get a bulletin. Bulletin
# product names ("Citrix Workspace app for Windows", "Windows Virtual
# Delivery Agent for CVAD", ...) map to the first line whose pattern
# they match, so more specific lines come first (WAF before ADC, VDA
# before Virtual Apps and Desktops, Secure Private Access before Secure
# Access). NetScaler ADC / NetScaler Gateway keep the names already in
# use so existing monitoring stays attached.
PRODUCT_LINES: list[tuple[str, str]] = [
    # NetScaler
    ("NetScaler Web App Firewall (WAF)", r"Web App(?:lication)? Firewall|\bWAF\b"),
    ("NetScaler Console (ADM)", r"NetScaler Console|NetScaler Agent|Application Delivery Management|\bADM\b"),
    ("NetScaler SDX", r"\bSDX\b"),
    ("NetScaler Secure Web Gateway", r"Secure Web Gateway"),
    ("NetScaler Kubernetes Gateway / Ingress Controller", r"Kubernetes|Ingress Controller"),
    ("Gateway Service", r"Gateway Service"),
    ("NetScaler Gateway", r"NetScaler Gateway|Citrix Gateway"),
    ("NetScaler ADC", r"NetScaler ADC|Citrix ADC|NetScaler (?:VPX|MPX|CPX|BLX)|Application Delivery Controller"),
    # Virtual apps and desktops
    ("Virtual Delivery Agent (VDA)", r"Virtual Delivery Agent|\bVDA\b"),
    ("Virtual Apps and Desktops (VDI)", r"Virtual Apps and Desktops|\bCVAD\b|XenApp|XenDesktop|Delivery Controller"),
    ("DaaS", r"\bDaaS\b"),
    ("Workspace app", r"Workspace app|Receiver"),
    ("StoreFront", r"StoreFront"),
    ("Workspace Environment Management (WEM)", r"Workspace Environment Management|\bWEM\b"),
    ("Profile Management", r"Profile Management"),
    ("Provisioning", r"Provisioning|\bPVS\b"),
    ("Session Recording", r"Session Recording"),
    ("App Layering", r"App Layering"),
    ("Federated Authentication Service", r"Federated Authentication"),
    ("HDX RealTime Optimization Pack", r"\bHDX\b|RealTime Optimization"),
    ("Licensing", r"Licens"),
    # Secure access and endpoints
    ("Secure Private Access", r"Secure Private Access"),
    ("Secure Access Client", r"Secure Access"),
    ("Enterprise Browser", r"Enterprise Browser"),
    ("Remote Browser Isolation", r"Remote Browser Isolation|Secure Browser"),
    ("Endpoint Management", r"Endpoint Management|XenMobile|Secure Hub|Secure Mail|Secure Web|MAM SDK"),
    ("deviceTRUST", r"deviceTRUST"),
    ("uberAgent", r"uberAgent"),
    # Platform
    ("XenServer", r"XenServer|Citrix Hypervisor"),
    ("Citrix Cloud", r"Citrix Cloud"),
    ("Analytics", r"Analytics"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]


def product_line(name: str) -> str:
    """The product line a bulletin's product name belongs to. Names no
    line covers keep their own name, so they still show up rather than
    being dropped."""
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        if pattern.search(name):
            return line
    return name


def _split_citrix_products(
    value: str,
) -> list[str]:
    value = _clean_text(value)

    if not value:
        return []

    parts = re.split(
        r"\s+(?:AND|and)\s+",
        value,
    )

    return [
        part.strip()
        for part in parts
        if part.strip()
    ]


def _extract_products_from_cve_table(
    rows: list[dict[str, str]],
) -> list[str]:
    products: set[str] = set()

    for row in rows:
        affected_products = None

        for key, value in row.items():
            if (
                _clean_text(key).lower()
                == "affected products"
            ):
                affected_products = value
                break

        if not affected_products:
            continue

        products.update(
            _split_citrix_products(
                affected_products
            )
        )

    return sorted(products)


def _build_cve_product_map(
    rows: list[dict[str, str]],
) -> dict[str, list[str]]:
    result: dict[str, set[str]] = {}

    for row in rows:
        row_text = " ".join(
            row.values()
        )

        cves = {
            cve.upper()
            for cve in CVE_PATTERN.findall(
                row_text
            )
        }


        affected_products = None

        for key, value in row.items():
            if (
                _clean_text(key).lower()
                == "affected products"
            ):
                affected_products = value
                break

        if not affected_products:
            continue

        products = _split_citrix_products(
            affected_products
        )

        for cve_id in cves:
            result.setdefault(
                cve_id,
                set(),
            ).update(products)

    return {
        cve_id: sorted(products)
        for cve_id, products in result.items()
    }




def _assign_lines_to_products(
    lines: list[str],
    product_names: list[str],
) -> dict[str, list[str]]:
    result = {
        product: []
        for product in product_names
    }

    for line in lines:
        cleaned_line = _clean_text(
            line
        )

        normalized_line = (
            cleaned_line.lower()
        )

        for product in product_names:
            if (
                product.lower()
                in normalized_line
            ):
                if (
                    cleaned_line
                    not in result[product]
                ):
                    result[
                        product
                    ].append(
                        cleaned_line
                    )

    return result


def _extract_products_from_title(
    title: str,
) -> list[str]:
    title = _clean_text(title)

    if not title:
        return []

    product_part = re.split(
        r"\s+Security\s+"
        r"(?:Bulletin|Update|Advisory)\b",
        title,
        maxsplit=1,
        flags=re.IGNORECASE,
    )[0]

    return _split_citrix_products(
        product_part
    )


def _extract_change_log(
    additional_info_html: str,
) -> list[list[str]]:
    soup = BeautifulSoup(
        additional_info_html,
        "html.parser",
    )

    rows: list[list[str]] = []

    for table in soup.find_all("table"):
        for row in table.find_all("tr"):
            values = [
                _clean_text(
                    cell.get_text(
                        " ",
                        strip=True,
                    )
                )
                for cell in row.find_all(
                    ["th", "td"]
                )
            ]

            if values:
                rows.append(values)

    return rows


def _clean_text(value: str) -> str:
    return " ".join(
        value.replace("\xa0", " ").split()
    )


def _plain_article_get(url: str, **kwargs) -> httpx.Response:
    """One GET without retries (product discovery)."""
    response = httpx.get(
        url,
        headers=CITRIX_HEADERS,
        timeout=HTTP_TIMEOUT,
        follow_redirects=True,
        **kwargs,
    )
    response.raise_for_status()
    return response


def fetch_citrix_article(
    article_number: str,
    get: Callable[..., httpx.Response] = _plain_article_get,
) -> dict[str, Any]:
    """The article's details from Citrix's article API. `get` fetches a
    URL (keyword params=) and raises on failure; the collector passes its
    retrying http_get."""
    try:
        response = get(
            CITRIX_ARTICLE_API,
            params={
                "articleNumber": article_number,
            },
        )

    except httpx.HTTPError as exc:
        raise CitrixCollectorError(
            f"Citrix article request failed: {exc}"
        ) from exc

    try:
        payload = response.json()
    except ValueError as exc:
        raise CitrixCollectorError(
            "Citrix returned invalid JSON."
        ) from exc

    if payload.get("status") != "success":
        raise CitrixCollectorError(
            f"Citrix API reported failure for {article_number}."
        )

    article = (
        payload.get("data", {})
        .get("articledetails")
    )

    if not isinstance(article, dict):
        raise CitrixCollectorError(
            f"Missing article details for {article_number}."
        )

    return article


# Citrix's article times ("09-27-2026 15:22") carry no zone. They're UTC:
# firstPublishedDateVal / publishedDateVal equal the article's epoch
# timestamps (firstPublishedDate / publishedDate, ms) read as UTC, and
# updatedTime matches them. Only updateddatetime is in another zone, a
# fixed 7 hours behind (UTC-07:00, the same in January, March, July and
# October -- no daylight saving), checked on 14 bulletins in October 2026.
CITRIX_UPDATEDDATETIME_TZ = timezone(timedelta(hours=-7))


def _parse_citrix_datetime(
    value: str | None,
    tz: timezone = timezone.utc,
) -> datetime | None:
    """A Citrix article time in `tz` (UTC unless the field says
    otherwise), returned as UTC."""
    if not value:
        return None

    value = value.strip()

    for fmt in (
        "%m-%d-%Y %H:%M",
        "%m-%d-%Y",
        "%Y-%m-%d",
    ):
        try:
            parsed = datetime.strptime(
                value,
                fmt,
            )

            return parsed.replace(
                tzinfo=tz
            ).astimezone(timezone.utc)

        except ValueError:
            continue

    return None


CVEORG_API = "https://cveawg.mitre.org/api/cve/{cve_id}"

_CVEORG_CVSS_CACHE: dict[str, float | None] = {}


def _cveorg_cvss(cve_id: str, failures: list[str] | None = None) -> float | None:
    """A CVE's base score from its cve.org record: the CNA's own CVSS
    (newest version first), else an ADP's (CISA's). None when the record
    has no score or isn't published yet. A failed request or an answer
    other than 200 / 404 is also None, not cached, and its CVE added to
    `failures` (the collector reports them)."""
    if cve_id in _CVEORG_CVSS_CACHE:
        return _CVEORG_CVSS_CACHE[cve_id]

    def first_score(metrics: list[dict] | None) -> float | None:
        # The newest version across all the entries (cvss.py).
        return best_cveorg_cvss(metrics)[0]

    score = None
    try:
        response = httpx.get(
            CVEORG_API.format(cve_id=cve_id),
            timeout=HTTP_TIMEOUT,
        )
        if response.status_code not in (200, 404):
            raise httpx.HTTPStatusError(
                f"HTTP {response.status_code}", request=response.request, response=response
            )
        if response.status_code == 200:
            containers = response.json().get("containers") or {}
            score = first_score((containers.get("cna") or {}).get("metrics"))
            if score is None:
                for adp in containers.get("adp") or []:
                    score = first_score(adp.get("metrics"))
                    if score is not None:
                        break
    except (httpx.HTTPError, ValueError):
        if failures is not None:
            failures.append(cve_id)
        return None

    _CVEORG_CVSS_CACHE[cve_id] = score
    return score


def _normalize_severity(
    value: str | None,
    cvss: float | None,
) -> str | None:
    if value:
        mapping = {
            "critical": "Critical",
            "high": "High",
            "important": "High",
            "medium": "Medium",
            "moderate": "Medium",
            "low": "Low",
            "informational": "None",
            "info": "None",
            "none": "None",
        }

        normalized = mapping.get(
            value.strip().lower()
        )

        if normalized:
            return normalized

    if cvss is None:
        return None

    if cvss >= 9:
        return "Critical"

    if cvss >= 7:
        return "High"

    if cvss >= 4:
        return "Medium"

    if cvss > 0:
        return "Low"

    return "None"


def _extract_citrix_article_number(
    href: str,
) -> str | None:
    if not href:
        return None

    parsed = urlparse(
        href
    )

    query = parse_qs(
        parsed.query
    )

    # ---------------------------------
    # Older Citrix URL format:
    #
    # ?articleNumber=CTX123456
    # ---------------------------------
    for value in query.get(
        "articleNumber",
        [],
    ):
        value = (
            value
            .strip()
            .upper()
        )

        match = re.search(
            r"CTX\d+",
            value,
        )

        if match:
            return match.group(0)

        if value.isdigit():
            return f"CTX{value}"

    # ---------------------------------
    # Another Citrix URL format:
    #
    # ?articleUrl=CTX123456-...
    # ---------------------------------
    for value in query.get(
        "articleUrl",
        [],
    ):
        match = re.search(
            r"CTX\d+",
            value,
            re.IGNORECASE,
        )

        if match:
            return (
                match.group(0)
                .upper()
            )

    # ---------------------------------
    # Current Citrix URL format:
    #
    # /external/article/CTX697034/...
    #
    # Some older pages also use:
    #
    # /external/article/694938/...
    # ---------------------------------
    match = (
        CITRIX_ARTICLE_PATH_PATTERN
        .search(
            parsed.path
        )
    )

    if match:
        return (
            f"CTX{match.group(1)}"
        )

    return None

CITRIX_DISCOVERY_MAX_ATTEMPTS = 3

# support.citrix.com is an Angular app of ~6 MB of JavaScript/CSS bundles
# that the server sometimes sends at ~15 KB/s (measured 12.10: main.js,
# 2.6 MB, took 187 s, while the HTML and the article API answered in 1-2
# s). A 45 s page load then never gets past "Loading...", every retry of
# every discovery URL fails the same way, and the run ends with "discovery
# returned no results" (failed windows 10.10 10:30 and 13:30, 12.10 07:30
# and 10:30).
#
# The bundles' names carry a content hash, so a given name never changes:
# CitrixAssetCache keeps them on disk and serves them to Chromium. A slow
# download then costs time only once per Citrix release (with a long
# timeout of its own, not the page's), and every later load is instant.
CITRIX_SITE = "https://support.citrix.com"
CITRIX_ASSET_PATTERN = re.compile(
    r"^/[\w.-]*\.[0-9a-f]{16,}\.(?:js|css)$"
)
CITRIX_ASSET_FETCH_TIMEOUT_MS = 10 * 60 * 1000
# Unused cached bundles are removed after this many days.
CITRIX_ASSET_MAX_AGE_DAYS = 60

# A page load: navigation, then waiting for the article links (the app
# renders them after its bundles and an API call).
CITRIX_PAGE_TIMEOUT_MS = 5 * 60 * 1000
CITRIX_LINKS_TIMEOUT_MS = 3 * 60 * 1000
# All discovery page loads together stop retrying after this, well inside
# the collection window's 60 min per vendor (--vendor-timeout).
CITRIX_DISCOVERY_BUDGET_SECONDS = 30 * 60


def citrix_asset_cache_dir() -> Path:
    """The collect service's state directory (systemd StateDirectory=,
    which survives between runs), else the user's cache folder."""
    base = os.environ.get("STATE_DIRECTORY")
    if base:
        return Path(base.split(":")[0]) / "citrix-assets"
    return Path.home() / ".cache" / "security-monitor" / "citrix-assets"


class CitrixAssetCache:
    """Serves support.citrix.com's content-hashed bundles from disk
    (see above). Other requests go to the network unchanged."""

    def __init__(
        self,
        directory: Path,
        *,
        site: str = CITRIX_SITE,
        fetch_timeout_ms: int = CITRIX_ASSET_FETCH_TIMEOUT_MS,
    ) -> None:
        self.directory = directory
        self.site = site.rstrip("/")
        self.fetch_timeout_ms = fetch_timeout_ms
        self.hits = 0
        self.stored = 0
        self.directory.mkdir(parents=True, exist_ok=True)
        self._prune()

    def _prune(self) -> None:
        cutoff = time.time() - CITRIX_ASSET_MAX_AGE_DAYS * 86400
        for path in self.directory.glob("*"):
            try:
                if path.is_file() and path.stat().st_mtime < cutoff:
                    path.unlink()
            except OSError:
                pass

    def install(self, page) -> None:
        page.route(f"{self.site}/**", self._handle)

    def _cache_path(self, url: str) -> Path | None:
        parsed = urlparse(url)
        if parsed.query or not CITRIX_ASSET_PATTERN.match(parsed.path):
            return None
        return self.directory / parsed.path.lstrip("/")

    def _handle(self, route) -> None:
        path = self._cache_path(route.request.url)
        if path is None:
            route.continue_()
            return

        content_type = (
            "text/css" if path.suffix == ".css"
            else "application/javascript"
        )

        if path.is_file():
            try:
                body = path.read_bytes()
                os.utime(path)  # recently used: keep
            except OSError:
                body = None
            if body is not None:
                self.hits += 1
                _quietly(route.fulfill, status=200, body=body, content_type=content_type)
                return

        try:
            response = route.fetch(timeout=self.fetch_timeout_ms)
        except Exception:
            _quietly(route.abort)
            return

        body = response.body()
        if response.status == 200 and body:
            # Written whole, then renamed: a half-written file is never
            # served.
            partial = path.with_name(path.name + ".part")
            try:
                partial.write_bytes(body)
                partial.replace(path)
                self.stored += 1
            except OSError:
                pass
        # Saved even if the page has moved on meanwhile (a navigation
        # timeout): the next attempt gets it from disk.
        _quietly(route.fulfill, response=response, body=body)


def _quietly(action, **kwargs) -> None:
    """A route answered after its page went away raises; nothing to do."""
    try:
        action(**kwargs)
    except Exception:
        pass


_ARTICLE_LINK_COUNT_JS = (
    "() => [...document.links].filter(a => "
    "/\\/article\\/|[?&]article(Number|Url)=/i"
    ".test(a.href)).length"
)


def _wait_until_links_settle(
    page,
    *,
    stable_ms: int = 3000,
    max_ms: int = 30000,
    step_ms: int = 500,
) -> None:
    count, stable, waited = -1, 0, 0
    while waited < max_ms and stable < stable_ms:
        current = page.evaluate(_ARTICLE_LINK_COUNT_JS)
        stable = stable + step_ms if current == count else 0
        count = current
        page.wait_for_timeout(step_ms)
        waited += step_ms


def _load_citrix_page(
    page,
    url: str,
    *,
    min_links: int = 1,
    page_timeout_ms: int = CITRIX_PAGE_TIMEOUT_MS,
    links_timeout_ms: int = CITRIX_LINKS_TIMEOUT_MS,
    max_attempts: int = CITRIX_DISCOVERY_MAX_ATTEMPTS,
    deadline: float | None = None,
) -> bool:
    """Load a page and wait until it shows article links, retrying on
    navigation failures and on the "loaded but empty" render
    support.citrix.com sometimes returns under automation. No retry
    starts after `deadline` (time.monotonic()).
    """
    for attempt in range(1, max_attempts + 1):
        if deadline is not None and time.monotonic() >= deadline:
            return False
        try:
            page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=page_timeout_ms,
            )
            # Links in any form _extract_citrix_article_number reads
            # (/external/article/CTX..., ?articleNumber=, ?articleUrl=).
            page.wait_for_function(
                f"n => ({_ARTICLE_LINK_COUNT_JS})() >= n",
                arg=min_links,
                timeout=links_timeout_ms,
            )
            # The list renders in steps: wait until the count of links
            # stops growing (same for 3 s, at most 30 s).
            _wait_until_links_settle(page)
            return True

        except Exception:
            pass

        if attempt < max_attempts:
            page.wait_for_timeout(2000 * attempt)

    return False


# The "Security Bulletin" list's own data: the JSON the list page
# (CITRIX_BULLETIN_LIST_URL) asks api-csm.citrix.com for, the same host as
# the article API, anonymously. Found 12.10: the page renders its ~37
# bulletins as clickable items without links, so the browser discovery
# below only ever saw the few that are links (2 of 37 that day).
CITRIX_BULLETIN_LIST_API = (
    "https://api-csm.citrix.com/wlkn-reports/cau/ext_data_push/pull"
)
CITRIX_BULLETIN_LIST_QUERY = {
    "topicCategory": 11,
    "trendingCategory": 20,
}
CITRIX_BULLETIN_LIST_PAGE_SIZE = 100
CITRIX_BULLETIN_LIST_MAX_PAGES = 10
CITRIX_API_MAX_ATTEMPTS = 3


def fetch_citrix_bulletin_list(
    client: httpx.Client | None = None,
    *,
    retry_delay: float = 2.0,
) -> list[dict[str, str]]:
    """Every bulletin on the "Security Bulletin" list, from its JSON
    (paged), each request retried. Raises CitrixCollectorError when it
    can't be read."""
    own_client = client is None
    client = client or httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True)
    headers = {
        **CITRIX_HEADERS,
        "Origin": "https://support.citrix.com",
        "domain": "support.citrix.com",
    }
    found: dict[str, dict[str, str]] = {}

    try:
        for page_number in range(CITRIX_BULLETIN_LIST_MAX_PAGES):
            query = {
                "offset": page_number * CITRIX_BULLETIN_LIST_PAGE_SIZE,
                "limit": CITRIX_BULLETIN_LIST_PAGE_SIZE,
                **CITRIX_BULLETIN_LIST_QUERY,
            }
            items = None
            error: Exception | None = None

            for attempt in range(1, CITRIX_API_MAX_ATTEMPTS + 1):
                try:
                    response = client.post(
                        CITRIX_BULLETIN_LIST_API,
                        files={
                            "data": (None, json.dumps(query)),
                            "dataApiName": (None, "getTrendingArticleList"),
                        },
                        headers=headers,
                    )
                    response.raise_for_status()
                    payload = response.json()
                    if payload.get("status") != "success" or not isinstance(payload.get("data"), list):
                        raise CitrixCollectorError(
                            f"unexpected answer: status {payload.get('status')!r}"
                        )
                    items = payload["data"]
                    break
                except (httpx.HTTPError, ValueError, CitrixCollectorError) as exc:
                    error = exc
                    if attempt < CITRIX_API_MAX_ATTEMPTS:
                        time.sleep(retry_delay * attempt)

            if items is None:
                raise CitrixCollectorError(
                    f"Citrix bulletin list request failed: {error}"
                )

            for item in items:
                number = _extract_citrix_article_number(
                    f"?articleNumber={item.get('articleNumber') or ''}"
                )
                if number is None:
                    continue
                found[number] = {
                    "article_number": number,
                    "title": _clean_text(str(item.get("articleTitle") or "")),
                    "url": str(item.get("externalUrl") or ""),
                }

            if len(items) < CITRIX_BULLETIN_LIST_PAGE_SIZE:
                break
    finally:
        if own_client:
            client.close()

    return list(found.values())


def discover_citrix_bulletins() -> list[dict[str, str]]:
    """
    Discover Citrix security bulletin article numbers.

    Primary source: the "Security Bulletin" list's JSON
    (fetch_citrix_bulletin_list): every bulletin on it, over plain HTTP
    like the article API, in about a second.

    Fallback, only when that fails: the browser (_discover_in_browser),
    as before -- the list page and the keyword search pages, with the
    bundle cache and long timeouts (support.citrix.com's bundles are
    sometimes very slow).

    The discovery result is intentionally historical. We do NOT apply
    the daily lookback here because products may receive bulletins only
    every few months.
    """
    try:
        discovered = fetch_citrix_bulletin_list()
    except CitrixCollectorError:
        discovered = []

    if not discovered:
        discovered = _discover_in_browser()

    return sorted(
        discovered,
        key=lambda item: item["article_number"],
        reverse=True,
    )[:CITRIX_PRODUCT_DISCOVERY_LIMIT]


def _discover_in_browser() -> list[dict[str, str]]:
    """The bulletin links on the list page and the keyword search pages
    (only bulletins shown as links: see CITRIX_BULLETIN_LIST_API)."""

    discovered: dict[str, dict[str, str]] = {}

    discovery_urls = [
        CITRIX_BULLETIN_LIST_URL,
        (
            "https://support.citrix.com/"
            "support-home/kbsearch"
            "?q=security%20bulletin"
        ),
        (
            "https://support.citrix.com/"
            "support-home/kbsearch"
            "?q=security"
        ),
    ]

    deadline = (
        time.monotonic()
        + CITRIX_DISCOVERY_BUDGET_SECONDS
    )

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        try:
            page = browser.new_page()

            try:
                CitrixAssetCache(
                    citrix_asset_cache_dir()
                ).install(page)
            except OSError:
                # No writable cache folder: load from the network as
                # before (slower when the site is slow).
                pass

            for discovery_url in discovery_urls:
                if not _load_citrix_page(
                    page,
                    discovery_url,
                    deadline=deadline,
                ):
                    continue

                links = page.locator("a").all()

                for link in links:
                    try:
                        href = (
                            link.get_attribute("href")
                            or ""
                        )
                        title = _clean_text(
                            link.inner_text()
                        )
                    except Exception:
                        continue

                    article_number = (
                        _extract_citrix_article_number(
                            href
                        )
                    )

                    if article_number is None:
                        continue

                    # Only retain actual security-bulletin-like
                    # results. This prevents normal KB articles
                    # from becoming advisories.
                    combined = (
                        f"{title} {href}"
                    ).lower()

                    if (
                        "security" not in combined
                        and "bulletin" not in combined
                        and "cve" not in combined
                    ):
                        continue

                    discovered[
                        article_number
                    ] = {
                        "article_number": article_number,
                        "title": title,
                        "url": href,
                    }

        finally:
            browser.close()

    return list(discovered.values())


def discover_citrix_products() -> set[str]:
    """
    Discover all products appearing in Citrix security bulletins.

    This intentionally scans historical bulletins rather than only
    recent advisories. The purpose is to populate the vendor's
    available-product inventory.
    """

    products: set[str] = set()

    discovered = discover_citrix_bulletins()

    for item in discovered:
        article_number = item["article_number"]

        try:
            article = fetch_citrix_article(
                article_number
            )

            record = normalize_citrix_article(
                article_number,
                article,
            )

            for product in record.products:
                name = _clean_text(product.name)

                if name:
                    products.add(name)

        except Exception:
            continue

    return products


def _extract_bulletin_severity(
    *sources: str,
) -> str | None:
    # Different bulletin templates put this in different fields and
    # phrasings: NetScaler-style bulletins use "Severity of Bulletin:"
    # in the description; XenServer-style bulletins use a plain
    # "Severity:" in the introduction instead.
    pattern = re.compile(
        r"Severity(?:\s+of\s+Bulletin)?\s*:\s*"
        r"(Critical|High|Important|Medium|Moderate|Low)",
        re.IGNORECASE,
    )

    for html in sources:
        if not html:
            continue

        text = BeautifulSoup(
            html,
            "html.parser",
        ).get_text(
            " ",
            strip=True,
        )

        match = pattern.search(text)

        if match:
            return match.group(1)

    return None


def _extract_cve_details(
    description_html: str,
) -> tuple[list[CVEImpact], list[dict[str, str]]]:
    soup = BeautifulSoup(
        description_html,
        "html.parser",
    )

    parsed_rows: list[dict[str, str]] = []
    scores: dict[str, float] = {}

    for table in soup.find_all("table"):
        rows = table.find_all("tr")

        if not rows:
            continue

        headers = [
            _clean_text(
                cell.get_text(
                    " ",
                    strip=True,
                )
            )
            for cell in rows[0].find_all(
                ["th", "td"]
            )
        ]

        if not any(
            "CVE" in header.upper()
            for header in headers
        ):
            continue

        if not any(
            "CVSS" in header.upper()
            for header in headers
        ):
            continue

        for row in rows[1:]:
            values = [
                _clean_text(
                    cell.get_text(
                        " ",
                        strip=True,
                    )
                )
                for cell in row.find_all(
                    ["th", "td"]
                )
            ]

            if len(values) != len(headers):
                continue

            row_data = dict(
                zip(
                    headers,
                    values,
                )
            )

            parsed_rows.append(
                row_data
            )

            row_text = " ".join(values)

            cves = {
                cve.upper()
                for cve in CVE_PATTERN.findall(
                    row_text
                )
            }

            score_match = (
                CVSS_SCORE_PATTERN.search(
                    row_text
                )
            )

            score = None

            if score_match:
                score = float(
                    score_match.group(1)
                )

            for cve_id in cves:
                existing = scores.get(
                    cve_id
                )

                if (
                    score is not None
                    and (
                        existing is None
                        or score > existing
                    )
                ):
                    scores[cve_id] = score

    details = [
        CVEImpact(
            cve_id=cve_id,
            cvss=score,
            severity=None,
        )
        for cve_id, score in sorted(
            scores.items()
        )
    ]

    return details, parsed_rows

def _extract_section_from_sources(
    sources: list[str],
    heading_text: str,
) -> list[str]:
    for html in sources:
        if not html:
            continue

        items = _extract_section_list_items(
            html,
            heading_text,
        )

        if items:
            return items

    return []

def normalize_citrix_article(
    article_number: str,
    article: dict[str, Any],
    cveorg_failures: list[str] | None = None,
) -> AdvisoryRecord:
    other = (
        article.get(
            "articleOtherInfoVO"
        )
        or {}
    )

    description_html = (
        article.get("description")
        or ""
    )

    introduction_html = (
        other.get("introduction")
        or ""
    )

    additional_info_html = (
        other.get("additionalInfo")
        or ""
    )

    cve_details, cve_table = (
        _extract_cve_details(
            description_html
        )
    )

    all_cves = {
        detail.cve_id
        for detail in cve_details
    }

    # Capture CVEs from every relevant Citrix content field.
    # Some bulletins put the CVE identifiers in the introduction,
    # while others put them in the description or title.
    cve_sources = (
        description_html,
        introduction_html,
        article.get("articleTitle") or "",
    )

    all_cves.update(
        cve.upper()
        for source in cve_sources
        for cve in CVE_PATTERN.findall(source)
    )

    existing_detail_ids = {
        detail.cve_id
        for detail in cve_details
    }

    for cve_id in sorted(all_cves):
        if cve_id not in existing_detail_ids:
            cve_details.append(
                CVEImpact(
                    cve_id=cve_id,
                    cvss=None,
                    severity=None,
                )
            )

    # Citrix doesn't score every CVE it lists (XenServer bulletins carry
    # no CVSS at all -- those CVEs are Xen's, and Xen doesn't score
    # them). Missing scores come from the CVE's cve.org record: the CNA's
    # own score, else CISA's (ADP) score. Citrix's own severity rating
    # still takes precedence for the advisory below.
    cve_details = [
        (
            detail
            if detail.cvss is not None
            else detail.model_copy(
                update={"cvss": _cveorg_cvss(detail.cve_id, cveorg_failures)}
            )
        )
        for detail in cve_details
    ]
    # Each CVE's severity is its own score's band (Citrix rates only the
    # bulletin as a whole; that rating stays the advisory's severity).
    cve_details = [
        detail.model_copy(update={"severity": severity_from_score(detail.cvss)})
        for detail in cve_details
    ]

    scores = [
        detail.cvss
        for detail in cve_details
        if detail.cvss is not None
    ]

    advisory_cvss = (
        max(scores)
        if scores
        else None
    )

    vendor_severity = (
        _extract_bulletin_severity(
            description_html,
            introduction_html,
        )
    )

    advisory_severity = (
        _normalize_severity(
            vendor_severity,
            advisory_cvss,
        )
    )

    # --------------------------------------------------
    # Products
    # --------------------------------------------------

    product_names = (
        _extract_products_from_cve_table(
            cve_table
        )
    )

    if not product_names:
        product_names = (
            _extract_products_from_title(
                article.get(
                    "articleTitle",
                    "",
                )
            )
        )

    product_names = [
        _clean_text(name)
        for name in product_names
        if _clean_text(name)
    ]

    # --------------------------------------------------
    # Affected versions
    # --------------------------------------------------

    affected_version_lines = (
        _extract_section_from_sources(
            [
                introduction_html,
                description_html,
            ],
            "Affected Versions",
        )
    )

    versions_by_product = (
        _assign_lines_to_products(
            affected_version_lines,
            product_names,
        )
    )

    # --------------------------------------------------
    # Remediation / fixed versions
    # --------------------------------------------------

    remediation_lines = (
        _extract_section_from_sources(
            [
                description_html,
                introduction_html,
            ],
            "What Customers Should Do",
        )
    )

    remediation_by_product = (
        _assign_lines_to_products(
            remediation_lines,
            product_names,
        )
    )

    if not product_names:
        product_names = (
            _extract_products_from_title(
                article.get(
                    "articleTitle",
                    "",
                )
            )
        )

    # Several bulletin names can land on one product line (e.g. Workspace
    # app for Windows and for HTML5), so merge their versions/remediation.
    versions_by_line: dict[str, list[str]] = {}
    remediation_by_line: dict[str, list[str]] = {}

    for product_name in product_names:
        line = product_line(product_name)
        line_versions = versions_by_line.setdefault(line, [])
        line_remediation = remediation_by_line.setdefault(line, [])

        for version in versions_by_product.get(product_name, []):
            if version not in line_versions:
                line_versions.append(version)

        for remediation in remediation_by_product.get(product_name, []):
            if remediation not in line_remediation:
                line_remediation.append(remediation)

    products = []

    for line, line_versions in versions_by_line.items():
        line_remediation = remediation_by_line[line]

        products.append(
            ProductImpact(
                name=line,
                affected_versions=line_versions,
                not_affected_versions=[],
                remediation=(
                    "\n".join(
                        line_remediation
                    )
                    if line_remediation
                    else None
                ),
                status="affected",
            )
        )

    published_at = (
        _parse_citrix_datetime(
            other.get(
                "firstPublishedDateVal"
            )
        )
        or _parse_citrix_datetime(
            other.get(
                "publishedDateVal"
            )
        )
        or _parse_citrix_datetime(
            article.get(
                "publishedDateVal"
            )
        )
    )

    updated_at = (
        _parse_citrix_datetime(
            article.get(
                "updatedTime"
            )
        )
        or _parse_citrix_datetime(
            article.get(
                "updateddatetime"
            ),
            CITRIX_UPDATEDDATETIME_TZ,
        )
        # Mirror published_at when the article carries no update
        # timestamp of its own, same as the other collectors do
        # without a real update date to offer.
        or published_at
    )

    # Citrix's metadata sometimes stamps "updated" a minute before "first
    # published" (seen on CTX696836 and CTX696811), so updated can't be
    # earlier than published.
    if published_at and updated_at and updated_at < published_at:
        updated_at = published_at

    source_url = (
        "https://support.citrix.com/"
        "support-home/kbsearch/article"
        f"?articleNumber={article_number}"
    )

    return AdvisoryRecord(
        vendor="CITRIX",
        advisory_id=article_number.upper(),
        title=(
            article.get("articleTitle")
            or article_number
        ),
        description=(
            other.get("introduction")
            or BeautifulSoup(
                description_html,
                "html.parser",
            ).get_text(
                " ",
                strip=True,
            )
        ),
        cves=sorted(all_cves),
        cve_details=sorted(
            cve_details,
            key=lambda item: item.cve_id,
        ),
        products=products,
        cvss=advisory_cvss,
        severity=advisory_severity,
        published_at=published_at,
        updated_at=updated_at,
        source_url=source_url,
        source_type="api",
        source_data={
            "article_id": article.get(
                "articleId"
            ),
            "article_version": other.get(
                "articleVersion"
            ),
            "product_names": product_names,
            "vendor_bulletin_severity": (
                vendor_severity
            ),
            "vendor_severity": vendor_word(vendor_severity),
            "description_html": (
                description_html
            ),
            "additional_info_html": (
                additional_info_html
            ),
            "affected_versions": (
                affected_version_lines
            ),
            "remediation_lines": (
                remediation_lines
            ),
            "cve_table": cve_table,
            "cve_product_map": (
                _build_cve_product_map(
                    cve_table
                )
            ),
            "affected_versions_by_product": (
                versions_by_product
            ),
            "remediation_by_product": (
                remediation_by_product
            ),
            "introduction_html": (
                introduction_html
            ),
            "change_log": (
                _extract_change_log(
                    additional_info_html
                )
            ),
        },
        collected_at=datetime.now(
            timezone.utc
        ),
    )

class CitrixCollector(BaseCollector):
    vendor = "CITRIX"

    def __init__(
        self,
        *,
        lookback_days: int | None = None,
    ) -> None:
        super().__init__()

        if (
            lookback_days is not None
            and lookback_days < 1
        ):
            raise ValueError(
                "lookback_days must be "
                "at least 1."
            )

        self.lookback_days = lookback_days

    def fetch(
        self,
    ) -> list[AdvisoryRecord]:
        self.issues.clear()

        now = datetime.now(timezone.utc)

        # Default: everything published in the last 365
        # days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        try:
            discovered = (
                discover_citrix_bulletins()
            )

        except Exception as exc:
            self.add_issue(
                item_id=None,
                message=(
                    "Citrix bulletin discovery "
                    f"failed: {exc}"
                ),
            )

            return []

        if not discovered:
            # support.citrix.com is flaky enough under automation that
            # every discovery URL can fail its retries in the same run
            # without raising (each just returns no links). Surface that
            # explicitly rather than silently reporting a clean "0
            # advisories" success.
            self.add_issue(
                item_id=None,
                message=(
                    "Citrix bulletin discovery returned no results "
                    "(support.citrix.com is known to be flaky under "
                    "automation) -- treat this run as failed, not as "
                    "'no new bulletins'."
                ),
            )

            return []

        records: list[AdvisoryRecord] = []
        cveorg_failures: list[str] = []
        client = httpx.Client(
            headers=CITRIX_HEADERS,
            timeout=HTTP_TIMEOUT,
            follow_redirects=True,
        )

        def get(url: str, **kwargs) -> httpx.Response:
            return self.http_get(client, url, **kwargs)

        for item in discovered:
            article_number = item["article_number"]

            try:
                article = fetch_citrix_article(
                    article_number,
                    get,
                )

                # Historical discovery is used to find products, so it
                # isn't cutoff-limited itself; filter here instead.
                # In scope if published OR updated within the window
                # (not just published) -- an older bulletin actively
                # revised this year is still current, not stale.
                # _citrix_article_activity_at is the max of the two, so
                # comparing just that against cutoff already implements
                # the OR.
                activity_at = (
                    _citrix_article_activity_at(
                        article
                    )
                )

                if (
                    activity_at is not None
                    and activity_at < cutoff
                ):
                    continue

                record = normalize_citrix_article(
                    article_number,
                    article,
                    cveorg_failures,
                )

                # Only security bulletins containing at least one CVE
                # should enter the advisory pipeline.
                if not record.cves:
                    continue

                records.append(record)

            except Exception as exc:
                self.add_issue(
                    item_id=article_number,
                    message=str(exc),
                )

        client.close()

        # Citrix's own severity still rates these advisories; only the
        # CVE's score (from cve.org) is missing until a later run.
        if cveorg_failures:
            self.add_note(
                "No CVSS for (cve.org didn't answer): "
                + ", ".join(sorted(set(cveorg_failures)))
            )

        return sorted(
            records,
            key=lambda record: (
                record.updated_at
                or record.published_at
                or datetime.min.replace(
                    tzinfo=timezone.utc
                )
            ),
            reverse=True,
        )