"""
RUCKUS security bulletins collector

Two sources, because RUCKUS only publishes part of each bulletin publicly:

1. The public bulletin list (https://support.ruckuswireless.com/security,
   paged at /security_bulletins?page=N) and each bulletin's own page
   (/security_bulletins/<n>): ID, title, version, release/edit dates, a
   short description and the "Applicable To The Following Products" list.
   The full bulletin text and PDF need a RUCKUS login, so a bulletin's CVEs
   are only the ones its title or description names. Each bulletin becomes
   one AdvisoryRecord keyed by its ID (e.g. "20260313").

2. OpenCVE (https://app.opencve.io/cve/?vendor=...), which lists RUCKUS
   CVEs under three vendor names: "ruckuswireless", "ruckus" and
   "commscope" (the last also covers non-RUCKUS CommScope/ARRIS products,
   so only entries naming RUCKUS are kept). Every CVE there that no
   collected bulletin names becomes its own AdvisoryRecord keyed by its CVE
   ID, so a CVE is never missed just because the public bulletin text
   doesn't name it. Each CVE's detail page embeds its NVD record (CVSS,
   affected CPEs -- also used for every CVE a bulletin names) and its
   official CVE record from cve.org (published/updated dates).

`since` sets the window: a bulletin is collected when released or edited
on/after it, an OpenCVE-only CVE when its CVE record was published or
updated on/after it.
"""

from datetime import datetime, timezone
from typing import Any
import json
import re
import time

import httpx
from bs4 import BeautifulSoup

from app.collectors.opencve import parse_list_page
from app.collectors.base import BaseCollector, default_window_start
from app.collectors.cvss import best_nvd_cvss
from app.collectors.http_retry import get_with_retry
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
    Severity,
)


RUCKUS_BASE_URL = "https://support.ruckuswireless.com"
BULLETIN_LIST_URL = f"{RUCKUS_BASE_URL}/security_bulletins"
OPENCVE_BASE_URL = "https://app.opencve.io/cve/"

OPENCVE_VENDORS = (
    "ruckuswireless",
    "ruckus",
    "commscope",
)

# Without `since`: the last 365 days (default_window_start). The
# scheduled runs pass a more recent `since` to fetch only recent items.

HTTP_TIMEOUT = 30.0
HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
}

# Minimum gap between two requests to the same site. OpenCVE's public
# pages are rate limited, so they get the wider gap; on HTTP 429/5xx, a
# dropped connection or a timeout the request is retried after Retry-After
# (or an exponential backoff).
OPENCVE_REQUEST_INTERVAL = 2.0
RUCKUS_REQUEST_INTERVAL = 1.0
MAX_RETRIES = 4
BACKOFF_SECONDS = 10.0
RETRY_AFTER_CAP = 300.0

MAX_LIST_PAGES = 50  # safety cap; the bulletin list is ~8 pages today

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# A bulletin saying RUCKUS isn't affected (e.g. "RUCKUS APs not affected
# by Qualcomm vulnerabilities") still names the CVEs it assessed.
NOT_AFFECTED_PATTERN = re.compile(
    r"\bnot (?:affected|vulnerable|impacted)\b",
    re.IGNORECASE,
)

# RUCKUS product lines. Bulletin product names ("RUCKUS H350"), NVD CPE
# product codes ("ruckus_smartzone_firmware") and descriptions map to the
# first line whose pattern they match, so more specific lines come first
# (SmartCell Gateway and Network Director before the generic AP models).
PRODUCT_LINES: list[tuple[str, str]] = [
    ("Network Director", r"Network Director|\bRND\b"),
    ("SmartCell Gateway", r"SmartCell Gateway|\bSCG\b"),
    ("SmartZone", r"SmartZone|\bv?SZ\b|\bvSZ-[A-Z]\b|\bSZ\d{3}\b"),
    ("Unleashed", r"Unleashed"),
    ("ZoneDirector", r"ZoneDirector|Zone Director|\bZD\d*\b"),
    ("IoT Controller", r"IoT Controller"),
    ("RUCKUS One", r"RUCKUS One|Ruckus Cloud|Cloud Wi-?Fi"),
    ("RUCKUS Analytics", r"Analytics|SmartCell Insight|\bSCI\b"),
    ("Cloudpath", r"Cloudpath"),
    ("ICX Switches", r"\bICX\b|FastIron"),
    # AP models: R350, T310c, T670sn, T750SE, ...
    ("Access Points", r"Access Points?|\bAPs?\b|ZoneFlex|\b[CEHMPQRT]\d{3,4}[A-Z]{0,3}\b"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]


def product_line(name: str) -> str | None:
    """The product line a bulletin product name, CPE product code or
    description text belongs to, or None if it names no known line."""
    cleaned = " ".join(name.replace("_", " ").split())
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        if pattern.search(cleaned):
            return line
    return None


def _product_lines_in_text(text: str | None) -> list[str]:
    """Every product line a free-text title/description mentions."""
    return [
        line
        for line, pattern in _PRODUCT_LINE_PATTERNS
        if pattern.search(text or "")
    ]


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_list_date(value: str | None) -> datetime | None:
    """Dates like "March 13, 2026" (bulletins) or "2026-03-13" (OpenCVE)."""
    if not value:
        return None
    cleaned = " ".join(value.split())
    for fmt in ("%B %d, %Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(cleaned, fmt).replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            continue
    return None


def _normalize_severity(value: str | None) -> Severity | None:
    if not value:
        return None
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "none": "None",
    }
    return mapping.get(value.strip().lower())


def _cves_in(*texts: str | None) -> list[str]:
    found: list[str] = []
    for text in texts:
        for match in CVE_PATTERN.findall(text or ""):
            cve_id = match.upper()
            if cve_id not in found:
                found.append(cve_id)
    return found


class RuckusCollector(BaseCollector):
    vendor = "Ruckus"

    def __init__(
        self,
        *,
        since: datetime | None = None,
    ) -> None:
        super().__init__()
        since = since or default_window_start()
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        self.since = since
        self._last_request_at: dict[str, float] = {}
        # Records read from each CVE's OpenCVE page, keyed by CVE ID, so a
        # CVE named by a bulletin and also listed on OpenCVE is fetched once.
        self._cve_page_cache: dict[str, dict[str, dict[str, Any] | None]] = {}

    def fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        collected_at = datetime.now(timezone.utc)

        with httpx.Client(
            timeout=HTTP_TIMEOUT,
            headers=HEADERS,
            follow_redirects=True,
        ) as client:
            try:
                bulletins = self._list_bulletins(client)
            except Exception as exc:
                self.add_issue(
                    item_id=None,
                    message=f"Failed to list RUCKUS bulletins: {exc}",
                )
                bulletins = []

            records: list[AdvisoryRecord] = []
            bulletin_cves: set[str] = set()

            for bulletin in bulletins:
                if not self._bulletin_in_window(bulletin):
                    continue

                record = self._build_bulletin_record(
                    client,
                    bulletin,
                    collected_at,
                )

                if record is None:
                    continue

                records.append(record)
                bulletin_cves.update(record.cves)

            # Every RUCKUS CVE in the window that no collected bulletin
            # names gets a record of its own.
            for candidate in self._discover_opencve_candidates(client):
                cve_id = candidate["cve_id"]

                if cve_id in bulletin_cves:
                    continue

                record = self._build_cve_record(
                    client,
                    candidate,
                    collected_at,
                )

                if record is not None:
                    records.append(record)

        return records

    # --------------------------------------------------
    # HTTP
    # --------------------------------------------------

    def _get(
        self,
        client: httpx.Client,
        url: str,
        *,
        params: dict | None = None,
        interval: float,
    ) -> httpx.Response:
        """GET with a minimum gap between requests to the same host and
        the shared retries (429 / 5xx honouring Retry-After, dropped
        connections, timeouts), backing off 10, 20, 40, 80 s. Returns
        the final response whatever its status (callers check it: 404
        ends OpenCVE's paging); raises when every attempt failed."""
        host = httpx.URL(url).host
        wait = (
            self._last_request_at.get(host, 0.0)
            + interval
            - time.monotonic()
        )
        if wait > 0:
            time.sleep(wait)
        try:
            return get_with_retry(
                client,
                url,
                params=params,
                waits=tuple(BACKOFF_SECONDS * 2 ** n for n in range(MAX_RETRIES)),
                retry_after_cap=RETRY_AFTER_CAP,
                sleep=self.retry_sleep,
            )
        finally:
            self._last_request_at[host] = time.monotonic()

    # --------------------------------------------------
    # Bulletins
    # --------------------------------------------------

    def _list_bulletins(
        self,
        client: httpx.Client,
    ) -> list[dict[str, Any]]:
        """Every row of the public bulletin list. The list is ordered by
        release date, but a bulletin released before `since` can still
        have been edited after it, so every page is read (a few pages, one
        request each)."""
        bulletins: list[dict[str, Any]] = []
        seen_urls: set[str] = set()

        for page in range(1, MAX_LIST_PAGES + 1):
            response = self._get(
                client,
                BULLETIN_LIST_URL,
                params={"page": page},
                interval=RUCKUS_REQUEST_INTERVAL,
            )
            response.raise_for_status()

            soup = BeautifulSoup(response.text, "html.parser")
            table = soup.find("table")
            rows = table.find_all("tr") if table else []

            page_entries = 0

            for row in rows:
                cells = row.find_all("td")
                link = row.find("a", href=re.compile(r"^/security_bulletins/\d+"))

                if len(cells) < 5 or link is None:
                    continue

                url = f"{RUCKUS_BASE_URL}{link['href']}"

                if url in seen_urls:
                    continue
                seen_urls.add(url)

                values = [
                    " ".join(cell.get_text(" ", strip=True).split())
                    for cell in cells
                ]

                bulletins.append(
                    {
                        "bulletin_id": values[0],
                        "title": values[1],
                        "version": values[2],
                        "released_at": _parse_list_date(values[3]),
                        "edited_at": _parse_list_date(values[4]),
                        "url": url,
                    }
                )
                page_entries += 1

            if page_entries == 0:
                if page == 1:
                    # The list holds every bulletin since 2017.
                    self.require_items(0, "RUCKUS bulletin list")
                break

        return bulletins

    def _bulletin_in_window(
        self,
        bulletin: dict[str, Any],
    ) -> bool:
        released_at = bulletin["released_at"]
        edited_at = bulletin["edited_at"]

        # A bulletin with no readable date is kept rather than silently
        # dropped.
        if released_at is None and edited_at is None:
            return True

        return any(
            date is not None and date >= self.since
            for date in (released_at, edited_at)
        )

    def _build_bulletin_record(
        self,
        client: httpx.Client,
        bulletin: dict[str, Any],
        collected_at: datetime,
    ) -> AdvisoryRecord | None:
        bulletin_id = bulletin["bulletin_id"]

        try:
            response = self._get(
                client,
                bulletin["url"],
                interval=RUCKUS_REQUEST_INTERVAL,
            )
            response.raise_for_status()
        except Exception as exc:
            self.add_issue(
                item_id=bulletin_id,
                message=f"Failed to fetch {bulletin['url']}: {exc}",
            )
            return None

        detail = self._parse_bulletin_page(response.text)

        title = detail["title"] or bulletin["title"] or bulletin_id
        description = detail["description"]

        # Release/edit dates from the bulletin page itself, falling back
        # to the list row's.
        published_at = detail["released_at"] or bulletin["released_at"]
        updated_at = detail["edited_at"] or bulletin["edited_at"]

        # An edit dated before the release isn't an update (the same case
        # as Veeam's scheduled articles).
        if (
            published_at is not None
            and updated_at is not None
            and updated_at < published_at
        ):
            updated_at = published_at

        not_affected = bool(
            NOT_AFFECTED_PATTERN.search(
                f"{title} {description or ''}"
            )
        )

        cve_ids = _cves_in(
            bulletin["title"],
            title,
            description,
        )

        cve_details = [
            self._cve_impact(client, cve_id)
            for cve_id in cve_ids
        ]

        # The product list names individual models ("RUCKUS H350"); each
        # maps to its product line. With no list, the lines the title and
        # description name are used instead.
        lines: list[str] = []
        for name in detail["products"]:
            line = product_line(name) or name
            if line not in lines:
                lines.append(line)
        if not lines:
            lines = _product_lines_in_text(f"{title} {description or ''}")

        products = [
            ProductImpact(
                name=line,
                status=(
                    "not_affected"
                    if not_affected
                    else "affected"
                ),
            )
            for line in lines
        ]

        # For a "not affected" bulletin the CVEs' own scores don't apply
        # to RUCKUS, so the advisory itself is scored None (per-CVE scores
        # are still kept in cve_details).
        if not_affected:
            cvss = None
            severity: Severity | None = "None"
        else:
            scored = [
                detail_
                for detail_ in cve_details
                if detail_.cvss is not None
            ]
            best = max(scored, key=lambda d: d.cvss) if scored else None
            cvss = best.cvss if best else None
            severity = best.severity if best else None

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=bulletin_id,
            title=title,
            description=description,
            source_data={
                "source": "ruckus_bulletin",
                "version": detail["version"] or bulletin["version"],
                "listed_title": bulletin["title"],
                "applicable_products": detail["products"],
                "not_affected": not_affected,
            },
            cves=cve_ids,
            cve_details=cve_details,
            products=products,
            cvss=cvss,
            severity=severity,
            published_at=published_at,
            updated_at=updated_at,
            source_url=bulletin["url"],
            source_type="html",
            collected_at=collected_at,
        )

    @staticmethod
    def _parse_bulletin_page(html: str) -> dict[str, Any]:
        soup = BeautifulSoup(html, "html.parser")

        title = None
        description = None
        meta = soup.find("div", class_="meta")

        if meta is not None:
            for strong in meta.find_all("strong"):
                label = strong.get_text(strip=True).rstrip(":").lower()

                if label == "title":
                    # The title is the bare text right after its label.
                    text = strong.next_sibling
                    title = (
                        " ".join(str(text).split())
                        if text and not getattr(text, "name", None)
                        else None
                    ) or None

                elif label == "description":
                    parts: list[str] = []
                    for sibling in strong.next_siblings:
                        if getattr(sibling, "name", None) == "strong":
                            break
                        text = (
                            sibling.get_text(" ", strip=True)
                            if getattr(sibling, "name", None)
                            else str(sibling)
                        )
                        text = " ".join(text.split())
                        if text:
                            parts.append(text)
                    description = " ".join(parts) or None

        dates: dict[str, str] = {}
        details = soup.find("dl", class_="document-details")

        if details is not None:
            for dt in details.find_all("dt"):
                dd = dt.find_next_sibling("dd")
                if dd is not None:
                    dates[
                        dt.get_text(strip=True).rstrip(":").lower()
                    ] = dd.get_text(" ", strip=True)

        products: list[str] = []
        heading = soup.find(
            "h2",
            string=lambda text: (
                text
                and "applicable to the following products"
                in text.lower()
            ),
        )

        if heading is not None:
            panel = heading.find_parent(class_="panel") or heading.parent
            for link in panel.find_all("a", class_="title"):
                name = " ".join(link.get_text(" ", strip=True).split())
                if name and name not in products:
                    products.append(name)

        return {
            "title": title,
            "description": description,
            "released_at": _parse_list_date(dates.get("release date")),
            "edited_at": _parse_list_date(dates.get("edit date")),
            "version": dates.get("version"),
            "products": products,
        }

    # --------------------------------------------------
    # OpenCVE
    # --------------------------------------------------

    def _discover_opencve_candidates(
        self,
        client: httpx.Client,
    ) -> list[dict[str, Any]]:
        """RUCKUS CVEs listed on OpenCVE under any of OPENCVE_VENDORS that
        may fall in the window. The list's date column is OpenCVE's
        last-modified date, which is never earlier than the CVE's
        published date -- so a CVE last modified before `since` can't have
        been published after it and needs no detail request."""
        candidates: dict[str, dict[str, Any]] = {}
        # Rows on each vendor's first page that was read: OpenCVE lists
        # every CVE ever tagged with the vendor, so all of them empty means
        # OpenCVE broke or changed (one vendor tag alone may be empty).
        first_page_rows: list[int] = []

        for vendor in OPENCVE_VENDORS:
            for page in range(1, MAX_LIST_PAGES + 1):
                try:
                    response = self._get(
                        client,
                        OPENCVE_BASE_URL,
                        params={"vendor": vendor, "page": page},
                        interval=OPENCVE_REQUEST_INTERVAL,
                    )
                except Exception as exc:
                    self.add_issue(
                        item_id=f"opencve_{vendor}_page_{page}",
                        message=f"Error fetching OpenCVE list page: {exc}",
                    )
                    break

                # OpenCVE answers 404 past the last page.
                if response.status_code == 404:
                    if page == 1:
                        first_page_rows.append(0)
                    break

                if response.status_code != 200:
                    self.add_issue(
                        item_id=f"opencve_{vendor}_page_{page}",
                        message=(
                            "OpenCVE list page returned HTTP "
                            f"{response.status_code}"
                        ),
                    )
                    break

                # OpenCVE's list page, either layout (app/collectors/opencve.py).
                page_entries = 0

                for row in parse_list_page(response.text):
                    page_entries += 1
                    cve_id = row.cve_id
                    description = row.description
                    # This vendor tag's products ("commscope" also lists
                    # CommScope/ARRIS products that aren't RUCKUS).
                    raw_products = row.products_text(vendor)
                    if (
                        vendor == "commscope"
                        and "ruckus" not in raw_products.lower()
                        and "ruckus" not in description.lower()
                    ):
                        continue

                    last_modified = row.updated

                    if (
                        last_modified is not None
                        and last_modified < self.since
                    ):
                        continue

                    candidates.setdefault(
                        cve_id,
                        {
                            "cve_id": cve_id,
                            "raw_products": raw_products,
                            "raw_cvss": row.cvss_text,
                            "description": description,
                            "last_modified": last_modified,
                        },
                    )

                if page == 1:
                    first_page_rows.append(page_entries)

                if page_entries == 0:
                    break

        if first_page_rows and len(first_page_rows) == len(OPENCVE_VENDORS):
            self.require_items(sum(first_page_rows), "OpenCVE (RUCKUS vendor tags)")

        return list(candidates.values())

    def _fetch_cve_page(
        self,
        client: httpx.Client,
        cve_id: str,
    ) -> dict[str, dict[str, Any] | None]:
        """The records OpenCVE embeds in a CVE's detail page:
        "nvd" (NVD's record: CVSS, CPEs) and "cve" (the official cve.org
        record: published/updated dates). Either is None when the page
        has none yet (very recent CVEs) or the page failed."""
        if cve_id in self._cve_page_cache:
            return self._cve_page_cache[cve_id]

        records: dict[str, dict[str, Any] | None] = {
            "nvd": None,
            "cve": None,
        }

        try:
            response = self._get(
                client,
                f"{OPENCVE_BASE_URL}{cve_id}",
                interval=OPENCVE_REQUEST_INTERVAL,
            )

            if response.status_code == 200:
                soup = BeautifulSoup(response.text, "html.parser")

                for key, modal_id in (
                    ("nvd", "modal-nvd-json"),
                    ("cve", "modal-mitre-json"),
                ):
                    modal = soup.find("div", id=modal_id)
                    body = (
                        modal.find("div", class_="codejson")
                        if modal is not None
                        else None
                    )
                    text = body.get_text(strip=True) if body else ""

                    if text:
                        data = json.loads(text)
                        if isinstance(data, dict) and data:
                            records[key] = data

            elif response.status_code != 404:
                self.add_issue(
                    item_id=cve_id,
                    message=(
                        "OpenCVE detail page returned HTTP "
                        f"{response.status_code}"
                    ),
                )

        except Exception as exc:
            self.add_issue(
                item_id=cve_id,
                message=f"Error fetching OpenCVE detail page: {exc}",
            )

        self._cve_page_cache[cve_id] = records
        return records

    @staticmethod
    def _nvd_score(
        nvd: dict[str, Any] | None,
    ) -> tuple[float | None, Severity | None]:
        """Newest CVSS version NVD has for the CVE, across all its score
        entries (app/collectors/cvss.py)."""
        score, severity, _version = best_nvd_cvss((nvd or {}).get("metrics"))
        return score, severity

    @staticmethod
    def _nvd_description(nvd: dict[str, Any] | None) -> str | None:
        descriptions = (nvd or {}).get("descriptions") or []
        for description in descriptions:
            if description.get("lang") == "en" and description.get("value"):
                return description["value"]
        return next(
            (d.get("value") for d in descriptions if d.get("value")),
            None,
        )

    def _cve_impact(
        self,
        client: httpx.Client,
        cve_id: str,
    ) -> CVEImpact:
        cvss, severity = self._nvd_score(
            self._fetch_cve_page(client, cve_id)["nvd"]
        )
        return CVEImpact(
            cve_id=cve_id,
            cvss=cvss,
            severity=severity,
        )

    def _build_cve_record(
        self,
        client: httpx.Client,
        candidate: dict[str, Any],
        collected_at: datetime,
    ) -> AdvisoryRecord | None:
        cve_id = candidate["cve_id"]
        page = self._fetch_cve_page(client, cve_id)
        nvd = page["nvd"]
        cve_metadata = (page["cve"] or {}).get("cveMetadata") or {}

        # Dates from the official CVE record (what OpenCVE shows as
        # Published/Updated). Its dateUpdated changes only when the CVE's
        # issuer (or CISA) edits the record -- unlike NVD's lastModified,
        # which bumps on NVD's own reanalysis and so isn't used.
        published_at = _parse_iso_datetime(
            cve_metadata.get("datePublished")
        ) or _parse_iso_datetime((nvd or {}).get("published"))

        updated_at = (
            _parse_iso_datetime(cve_metadata.get("dateUpdated"))
            or published_at
        )

        if (
            published_at is not None
            and updated_at is not None
            and updated_at < published_at
        ):
            updated_at = published_at

        # A CVE with no readable dates is kept -- OpenCVE's list already
        # showed it changed within the window.
        if (
            published_at is not None
            and published_at < self.since
            and (updated_at is None or updated_at < self.since)
        ):
            return None

        cvss, severity = self._nvd_score(nvd)

        if nvd is None and candidate["raw_cvss"]:
            score = re.search(r"\d+\.\d+", candidate["raw_cvss"])
            if score:
                cvss = float(score.group(0))
            severity = _normalize_severity(
                re.sub(r"[\d.\s]", "", candidate["raw_cvss"])
            )

        description = self._nvd_description(nvd) or candidate["description"] or None

        # Only CPEs NVD marks vulnerable: SmartZone CVEs also list every AP
        # model as the (not vulnerable) hardware it runs on.
        lines: list[str] = []
        for configuration in (nvd or {}).get("configurations") or []:
            for node in configuration.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if not match.get("vulnerable"):
                        continue
                    parts = match.get("criteria", "").split(":")
                    if len(parts) > 4:
                        line = product_line(parts[4])
                        if line and line not in lines:
                            lines.append(line)

        for line in _product_lines_in_text(description):
            if line not in lines:
                lines.append(line)

        products = [ProductImpact(name=line) for line in lines]

        title = (
            f"{', '.join(lines[:2])}: {cve_id}"
            if lines
            else f"RUCKUS: {cve_id}"
        )

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=title,
            description=description,
            source_data={
                "source": "opencve",
                "opencve_products": candidate["raw_products"],
                "nvd_last_modified": (nvd or {}).get("lastModified"),
                "cve_assigner": cve_metadata.get("assignerShortName"),
            },
            cves=[cve_id],
            cve_details=[
                CVEImpact(
                    cve_id=cve_id,
                    cvss=cvss,
                    severity=severity,
                )
            ],
            products=products,
            cvss=cvss,
            severity=severity,
            published_at=published_at,
            updated_at=updated_at,
            source_url=f"{OPENCVE_BASE_URL}{cve_id}",
            source_type="html",
            collected_at=collected_at,
        )
