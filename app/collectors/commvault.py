import re
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from typing import Any, Callable
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, default_window_start
from app.collectors.cvss import vendor_word
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)


COMMVAULT_INDEX_URL = (
    "https://documentation.commvault.com/"
    "securityadvisories/"
)

HTTP_TIMEOUT = 30.0

CVE_PATTERN = re.compile(
    r"CVE-\d{4}-\d{4,}",
    re.IGNORECASE,
)

COMMVAULT_ADVISORY_PATTERN = re.compile(
    r"^CV_\d{4}_\d{2}_\d+$",
    re.IGNORECASE,
)

# Commvault's affected-products table only ever says "Commvault" (the
# whole software release), so the component an advisory really affects
# is read from its title and "Update ..." resolution sentence instead
# ("CommServe Path Traversal", "Update Content Extractor and Index
# Store", "Update all Commvault installations, including Commserve,
# Webserver, Command Center, Media Agents, Clients and HyperScale X").
# The summary is deliberately not searched: it often names components
# only to explain why they are *not* exposed.
#
# This is also Commvault's product list for the products table, so it
# includes offerings no advisory has named yet. An advisory that has an
# affected table but names no component falls back to
# FALLBACK_PRODUCT, so it can still be monitored.
FALLBACK_PRODUCT = "Commvault Software"

PRODUCT_LINES: list[tuple[str, str]] = [
    # Commvault software components
    ("CommServe", r"Comm ?Serve"),
    ("CommCell", r"Comm ?Cell"),
    ("Command Center", r"Command Center"),
    ("Web Server", r"Web ?Server|CVWebService"),
    ("MediaAgent", r"Media ?Agents?"),
    ("Clients / Agents", r"\bClients\b|File System Agent|Commvault File System"),
    ("Access Node", r"Access Nodes?"),
    ("Content Extractor", r"Content Extractor"),
    ("Index Store (DataCube)", r"Index Store|Index Server|DataCube"),
    ("Private Metrics Server", r"Metrics Server|Metrics Reporting"),
    ("HyperScale", r"HyperScale"),
    # Commvault offerings
    ("Commvault Cloud (SaaS / Metallic)", r"Metallic"),
    ("Cloud Rewind", r"Cloud Rewind|Appranix"),
    ("Clumio", r"Clumio"),
    ("Cleanroom Recovery", r"Cleanroom"),
    ("Air Gap Protect", r"Air Gap Protect"),
    ("Threatwise", r"Threatwise"),
    ("Satori", r"Satori"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]


def _detect_components(*texts: str | None) -> list[str]:
    """Every product line named in the given texts, in PRODUCT_LINES
    order (an advisory can affect several components)."""
    combined = " ".join(text for text in texts if text)
    return [
        line
        for line, pattern in _PRODUCT_LINE_PATTERNS
        if pattern.search(combined)
    ]


def _clean_text(
    value: str,
) -> str:
    return " ".join(
        value.replace(
            "\xa0",
            " ",
        ).split()
    )


def _parse_date(
    value: str | None,
) -> datetime | None:
    if not value:
        return None

    try:
        parsed = datetime.strptime(
            value.strip(),
            "%Y-%m-%d",
        )
    except ValueError:
        return None

    return parsed.replace(
        tzinfo=timezone.utc
    )


def _parse_cvss(
    value: str | None,
) -> float | None:
    if not value:
        return None

    match = re.search(
        r"\d+(?:\.\d+)?",
        value,
    )

    if not match:
        return None

    try:
        score = float(
            match.group(0)
        )
    except ValueError:
        return None

    if 0 <= score <= 10:
        return score

    return None



def _extract_cves(
    value: str | None,
) -> list[str]:
    if not value:
        return []

    return sorted(
        {
            match.upper()
            for match in CVE_PATTERN.findall(
                value
            )
        }
    )

def _extract_cves_from_detail(
    soup: BeautifulSoup,
) -> list[str]:
    text = soup.get_text(
        " ",
        strip=True,
    )

    return _extract_cves(text)


def _normalize_severity(
    severity: str | None,
    cvss: float | None,
) -> str | None:
    if severity:
        normalized = (
            severity
            .strip()
            .lower()
        )

        mapping = {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "moderate": "Medium",
            "low": "Low",
            "informational": "None",
            "info": "None",
            "none": "None",
        }

        mapped = mapping.get(
            normalized
        )

        if mapped is not None:
            return mapped

    if cvss is None:
        return None

    if cvss >= 9.0:
        return "Critical"

    if cvss >= 7.0:
        return "High"

    if cvss >= 4.0:
        return "Medium"

    if cvss > 0:
        return "Low"

    return "None"


def _activity_date(
    summary: dict[str, Any],
) -> datetime | None:
    dates = [
        date
        for date in (
            _parse_date(
                summary.get("issued")
            ),
            _parse_date(
                summary.get("updated")
            ),
        )
        if date is not None
    ]

    if not dates:
        return None

    return max(dates)


HEADERS = {"User-Agent": "Security-Advisory-Monitor/0.1"}


def _plain_get(url: str) -> httpx.Response:
    """One GET without retries (callers outside the collector)."""
    response = httpx.get(url, timeout=HTTP_TIMEOUT, follow_redirects=True, headers=HEADERS)
    response.raise_for_status()
    return response


def fetch_commvault_index(
    get: Callable[[str], httpx.Response] = _plain_get,
) -> list[
    dict[str, Any]
]:
    """Every advisory in Commvault's index. `get` fetches a URL and raises
    on failure (the collector passes its retrying http_get)."""
    try:
        response = get(COMMVAULT_INDEX_URL)

    except httpx.HTTPError as exc:
        raise RuntimeError(
            "Commvault advisory index "
            f"request failed: {exc}"
        ) from exc

    soup = BeautifulSoup(
        response.text,
        "html.parser",
    )

    table = soup.find("table")

    if table is None:
        raise RuntimeError(
            "Commvault advisory index "
            "contains no table."
        )

    advisories: list[
        dict[str, Any]
    ] = []

    rows = table.find_all("tr")

    for row in rows[1:]:
        cells = row.find_all("td")

        if len(cells) < 6:
            continue

        values = [
            _clean_text(
                cell.get_text(
                    " ",
                    strip=True,
                )
            )
            for cell in cells
        ]

        advisory_link = (
            cells[0].find(
                "a",
                href=True,
            )
        )

        if advisory_link is None:
            continue

        advisory_id = values[0]

        if not COMMVAULT_ADVISORY_PATTERN.fullmatch(
            advisory_id
        ):
            continue

        advisories.append(
            {
                "advisory_id": advisory_id,
                "impact": values[1],
                "synopsis": values[2],
                "cves": _extract_cves(
                    values[3]
                ),
                "updated": values[4],
                "issued": values[5],
                "url": urljoin(
                    COMMVAULT_INDEX_URL,
                    advisory_link["href"],
                ),
            }
        )

    return advisories


def fetch_commvault_detail_html(
    url: str,
    get: Callable[[str], httpx.Response] = _plain_get,
) -> str:
    try:
        response = get(url)

    except httpx.HTTPError as exc:
        raise RuntimeError(
            "Commvault advisory detail "
            f"request failed: {exc}"
        ) from exc

    return response.text


def _extract_label_value(
    soup: BeautifulSoup,
    label: str,
) -> str | None:
    node = soup.find(
        "strong",
        string=lambda text: (
            text
            and _clean_text(text)
            == label
        ),
    )

    if node is None:
        return None

    parent = node.parent

    if parent is None:
        return None

    full_text = _clean_text(
        parent.get_text(
            " ",
            strip=True,
        )
    )

    prefix = label.rstrip(":")

    if full_text.lower().startswith(
        prefix.lower()
    ):
        value = full_text[
            len(prefix):
        ].lstrip(": ").strip()

        return value or None

    return None


def _extract_cvss(
    soup: BeautifulSoup,
) -> float | None:
    text = soup.get_text(
        " ",
        strip=True,
    )

    match = re.search(
        r"\bCVSS(?:\s+Score)?\s*:\s*([0-9]+(?:\.[0-9]+)?)",
        text,
        re.IGNORECASE,
    )

    if match is None:
        return None

    try:
        score = float(match.group(1))
    except ValueError:
        return None

    if 0 <= score <= 10:
        return score

    return None
    
       
def _extract_summary(
    soup: BeautifulSoup,
) -> str | None:
    heading = soup.find(
        ["h2", "h3"],
        string=lambda text: (
            text
            and _clean_text(text).lower()
            == "summary"
        ),
    )

    if heading is None:
        return None

    parts: list[str] = []

    for sibling in heading.find_next_siblings():
        if sibling.name in {
            "h1",
            "h2",
            "h3",
        }:
            break

        text = _clean_text(
            sibling.get_text(
                " ",
                strip=True,
            )
        )

        if not text:
            continue

        if text.startswith(
            "CVSS Score:"
        ):
            continue

        parts.append(text)

    return (
        " ".join(parts)
        if parts
        else None
    )


def _extract_resolution(
    soup: BeautifulSoup,
) -> str | None:
    heading = soup.find(
        ["h2", "h3"],
        string=lambda text: (
            text
            and _clean_text(text).lower()
            == "resolution"
        ),
    )

    if heading is None:
        return None

    parts: list[str] = []

    for sibling in heading.find_next_siblings():
        if sibling.name in {
            "h1",
            "h2",
            "h3",
        }:
            break

        text = _clean_text(
            sibling.get_text(
                " ",
                strip=True,
            )
        )

        if text:
            parts.append(text)

    return (
        " ".join(parts)
        if parts
        else None
    )


def _parse_products(
    soup: BeautifulSoup,
    resolution: str | None,
) -> tuple[
    list[ProductImpact],
    list[dict[str, str]],
]:
    table = soup.find("table")

    if table is None:
        return [], []

    rows = table.find_all("tr")

    if not rows:
        return [], []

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

    expected = {
        "Product",
        "Platforms",
        "Affected Versions",
        "Resolved Version",
        "Status",
    }

    if not expected.issubset(
        set(headers)
    ):
        return [], []

    raw_rows: list[
        dict[str, str]
    ] = []

    grouped: dict[
        str,
        dict[str, Any],
    ] = {}

    for row in rows[1:]:
        cells = row.find_all(
            ["th", "td"]
        )

        values = [
            _clean_text(
                cell.get_text(
                    " ",
                    strip=True,
                )
            )
            for cell in cells
        ]

        if len(values) != len(headers):
            continue

        item = dict(
            zip(
                headers,
                values,
            )
        )

        product_name = item.get(
            "Product",
            "",
        ).strip()

        if not product_name:
            continue

        raw_rows.append(item)

        product = grouped.setdefault(
            product_name,
            {
                "affected_versions": set(),
                "resolved_versions": set(),
                "platforms": set(),
                "statuses": set(),
            },
        )

        affected_version = item.get(
            "Affected Versions",
            "",
        ).strip()

        resolved_version = item.get(
            "Resolved Version",
            "",
        ).strip()

        platform = item.get(
            "Platforms",
            "",
        ).strip()

        status = item.get(
            "Status",
            "",
        ).strip()

        if affected_version:
            product[
                "affected_versions"
            ].add(
                affected_version
            )

        if resolved_version:
            product[
                "resolved_versions"
            ].add(
                resolved_version
            )

        if platform:
            product[
                "platforms"
            ].add(
                platform
            )

        if status:
            product[
                "statuses"
            ].add(
                status
            )

    impacts: list[
        ProductImpact
    ] = []

    for product_name in sorted(
        grouped
    ):
        data = grouped[
            product_name
        ]

        remediation_parts = []

        if data["resolved_versions"]:
            remediation_parts.append(
                "Resolved versions: "
                + ", ".join(
                    sorted(
                        data[
                            "resolved_versions"
                        ]
                    )
                )
            )

        if resolution:
            remediation_parts.append(
                resolution
            )

        raw_statuses = {
            status.lower()
            for status in data[
                "statuses"
            ]
        }

        status = "affected"

        impacts.append(
            ProductImpact(
                name=product_name,
                affected_versions=sorted(
                    data[
                        "affected_versions"
                    ]
                ),
                not_affected_versions=[],
                remediation=(
                    " | ".join(
                        remediation_parts
                    )
                    if remediation_parts
                    else None
                ),
                status=status,
            )
        )

    return impacts, raw_rows


def parse_commvault_detail(
    html: str,
) -> dict[str, Any]:
    soup = BeautifulSoup(
        html,
        "html.parser",
    )

    detail_cves = _extract_cves_from_detail(
        soup
    )

    title_node = soup.find("h1")

    title = (
        _clean_text(
            title_node.get_text(
                " ",
                strip=True,
            )
        )
        if title_node
        else None
    )

    severity = _extract_label_value(
        soup,
        "Severity:",
    )

    issued = _extract_label_value(
        soup,
        "Issued:",
    )

    updated = _extract_label_value(
        soup,
        "Updated:",
    )

    advisory_id = (
        _extract_label_value(
            soup,
            "AdvisoryID:",
        )
    )

    # CVSS
    cvss = _extract_cvss(soup)

    summary = _extract_summary(
        soup
    )

    resolution = _extract_resolution(
        soup
    )

    products, raw_product_rows = (
        _parse_products(
            soup,
            resolution,
        )
    )

    return {
        "advisory_id": advisory_id,
        "title": title,
        "cves": detail_cves,
        "severity": severity,
        "issued": issued,
        "updated": updated,
        "cvss": cvss,
        "summary": summary,
        "resolution": resolution,
        "products": products,
        "product_rows": raw_product_rows,
    }


def normalize_commvault_advisory(
    summary: dict[str, Any],
    detail: dict[str, Any],
) -> AdvisoryRecord:
    advisory_id = (
        detail.get("advisory_id")
        or summary["advisory_id"]
    )

    cves = sorted(
        set(
            summary.get(
                "cves",
                [],
            )
        )
        | set(
            detail.get(
                "cves",
                [],
            )
        )
    )

    cvss = detail.get(
        "cvss"
    )

    severity = _normalize_severity(
        detail.get("severity"),
        cvss,
    )

    cve_details = [
        CVEImpact(
            cve_id=cve_id,
            cvss=cvss,
            severity=severity,
        )
        for cve_id in cves
    ]

    # The table's "Commvault" rows only carry the affected/resolved
    # release versions; each component named in the title or resolution
    # gets those versions, or FALLBACK_PRODUCT does when none is named.
    # No table means Commvault found no impact, so nothing is linked.
    products: list[ProductImpact] = []
    table_products = detail.get("products", [])
    if table_products:
        release = table_products[0]
        components = _detect_components(
            summary.get("synopsis"),
            detail.get("title"),
            detail.get("resolution"),
        ) or [FALLBACK_PRODUCT]
        products = [
            release.model_copy(update={"name": component})
            for component in components
        ]

    published_at = (
        _parse_date(
            detail.get("issued")
        )
        or _parse_date(
            summary.get("issued")
        )
    )

    updated_at = (
        _parse_date(
            detail.get("updated")
        )
        or _parse_date(
            summary.get("updated")
        )
        # Mirror published_at when neither the detail nor index page
        # carries an update date of its own, same as the other
        # collectors do without a real update date to offer.
        or published_at
    )

    return AdvisoryRecord(
        vendor="Commvault",
        advisory_id=advisory_id,
        title=(
            summary.get("synopsis")
            or detail.get("title")
            or advisory_id
        ),
        description=detail.get(
            "summary"
        ),
        cves=cves,
        cve_details=cve_details,
        products=products,
        cvss=cvss,
        severity=severity,
        published_at=published_at,
        updated_at=updated_at,
        source_url=summary["url"],
        source_type="html",
        source_data={
            "vendor_severity": vendor_word(detail.get("severity")),
            "impact": summary.get(
                "impact"
            ),
            "index_summary": summary,
            "detail_title": detail.get(
                "title"
            ),
            "resolution": detail.get(
                "resolution"
            ),
            "product_rows": detail.get(
                "product_rows",
                [],
            ),
        },
        collected_at=datetime.now(
            timezone.utc
        ),
    )


class CommvaultCollector(
    BaseCollector
):
    vendor = "Commvault"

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

        self.lookback_days = (
            lookback_days
        )

    def fetch(
        self,
    ) -> list[AdvisoryRecord]:
        self.issues.clear()

        records: list[
            AdvisoryRecord
        ] = []

        client = httpx.Client(
            timeout=HTTP_TIMEOUT,
            follow_redirects=True,
            headers=HEADERS,
        )
        try:
            return self._fetch(client, records)
        finally:
            client.close()

    def _get(self, client: httpx.Client) -> Callable[[str], httpx.Response]:
        return lambda url: self.http_get(client, url)

    def _fetch(
        self,
        client: httpx.Client,
        records: list[AdvisoryRecord],
    ) -> list[AdvisoryRecord]:
        try:
            summaries = (
                fetch_commvault_index(self._get(client))
            )

        except Exception as exc:
            self.add_issue(
                item_id=None,
                message=(
                    "Commvault discovery "
                    f"failed: {exc}"
                ),
            )

            return records

        # The index lists every advisory since 2017: empty means the page
        # changed or broke, not "nothing new".
        if not self.require_items(len(summaries), "Commvault advisory index"):
            return records

        now = datetime.now(
            timezone.utc
        )

        # Default: everything issued/updated in the
        # last 365 days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead.
        cutoff = (
            now
            - timedelta(
                days=self.lookback_days
            )
            if self.lookback_days
            is not None
            else default_window_start(now)
        )

        candidates = []

        for summary in summaries:
            activity_date = (
                _activity_date(
                    summary
                )
            )

            if activity_date is None:
                self.add_issue(
                    item_id=summary.get(
                        "advisory_id"
                    ),
                    message=(
                        "Could not determine "
                        "advisory activity date."
                    ),
                )
                continue

            if activity_date >= cutoff:
                candidates.append(
                    summary
                )

        for summary in candidates:
            advisory_id = (
                summary.get(
                    "advisory_id"
                )
            )

            try:
                html = (
                    fetch_commvault_detail_html(
                        summary["url"],
                        self._get(client),
                    )
                )

                detail = (
                    parse_commvault_detail(
                        html
                    )
                )

                record = (
                    normalize_commvault_advisory(
                        summary,
                        detail,
                    )
                )

                records.append(
                    record
                )

            except Exception as exc:
                self.add_issue(
                    item_id=advisory_id,
                    message=(
                        "Commvault advisory "
                        "collection failed: "
                        f"{exc}"
                    ),
                )

        return records