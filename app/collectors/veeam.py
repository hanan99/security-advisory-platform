"""
Veeam security vulnerabilities collector

Source: the JSON API behind https://www.veeam.com/knowledge-base.html's
search widget (type=security), which lists every "Security advisory" KB
article. A single KB article can bundle several CVEs (e.g. KB4679 covers
both CVE-2024-42448 and CVE-2024-42449); this collector emits one
AdvisoryRecord per CVE, all sharing that article's URL, dates, and
affected-product list. Articles with no CVE ID at all (generic "List of
Security Fixes and Improvements in <product>" changelogs) are skipped.
"""

from datetime import datetime, timedelta, timezone
import html
import json
import re

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, default_window_start
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

KB_ARTICLES_API = "https://www.veeam.com/services/kb-articles"

# Veeam's official product list: the knowledge base's product filter,
# which the KB articles API returns under "filters" (read live by
# fetch_product_list(); this snapshot is the fallback).
VEEAM_PRODUCTS = [
    "Veeam Data Platform",
    "Veeam Backup & Replication",
    "Veeam Data Cloud for Microsoft 365",
    "Veeam Data Cloud for Microsoft Entra ID",
    "Veeam Data Cloud for Salesforce",
    "Veeam Data Cloud for Microsoft Azure",
    "Veeam Data Cloud Vault",
    "Veeam Backup for Microsoft 365",
    "Veeam Backup for Microsoft Entra ID",
    "Veeam Backup for Salesforce",
    "Veeam ONE",
    "Veeam Service Provider Console",
    "Veeam Agent for Microsoft Windows",
    "Veeam Agent for Linux",
    "Veeam Backup for Nutanix AHV",
    "Veeam Plug-In for AWS",
    "Veeam Plug-In for Microsoft Azure",
    "Veeam Plug-In for Google Cloud",
    "Veeam Backup for Oracle Linux Virtualization Manager and Red Hat Virtualization",
    "Veeam Management Pack for Microsoft System Center",
    "Veeam Recovery Orchestrator",
    "Veeam Agent for Mac",
    "Veeam Agent for IBM AIX",
    "Veeam Agent for Oracle Solaris",
    "Veeam Cloud Connect",
    "Nutanix Mine with Veeam",
    "Veeam Sangfor aSV Plug-In",
    "Veeam Kasten for Kubernetes",
    "Veeam Plug-In for Xen",
    "Veeam Plug-In for Proxmox VE",
    "Veeam Plug-in for Scale Computing HyperCore",
]

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")

# Matches both the current article format ("Severity:</b>&nbsp;Medium")
# and the older one ("Severity:</b> High").
SEVERITY_PATTERN = re.compile(
    r"Severity:</b>\s*(?:&nbsp;)?\s*([A-Za-z]+)"
)

# Matches every "CVSS ... [Ss]core:" label seen across articles --
# "CVSS v4.0 Score:", "CVSS v3.1 Score:", "CVSS v3 score:" -- with or
# without the tooltip <span> wrapper around the number.
CVSS_PATTERN = re.compile(
    r"CVSS[^<]*?[Ss]core:</b>\s*(?:&nbsp;)?\s*(?:<span[^>]*>)?([\d.]+)"
)

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    # Informational articles carry no CVSS score; stored as "None", the
    # same as every other collector.
    "info": "None",
    "informational": "None",
}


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


def _parse_date_only(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None


def _parse_json_ld_dates(
    html: str,
) -> tuple[datetime | None, datetime | None]:
    for match in re.finditer(
        r'<script type="application/ld\+json">(.*?)</script>',
        html,
        re.S,
    ):
        try:
            data = json.loads(match.group(1))
        except ValueError:
            continue

        if data.get("@type") != "Article":
            continue

        return (
            _parse_iso_datetime(data.get("datePublished")),
            _parse_iso_datetime(data.get("dateModified")),
        )

    return None, None


def _clean_product_name(raw_html: str) -> str:
    # Collapses every whitespace run, including the non-breaking spaces
    # Veeam uses in some names ("Microsoft&nbsp;365"), so the same product
    # never gets two spellings.
    text = BeautifulSoup(raw_html, "html.parser").get_text(
        " ", strip=True
    )
    return " ".join(text.split())


def fetch_product_list() -> list[str]:
    """Veeam's current product names from the knowledge base's product
    filter, or the VEEAM_PRODUCTS snapshot if it can't be read. Names are
    cleaned the same way as article products ("Veeam Agent <i>for
    Linux</i>" -> "Veeam Agent for Linux"), so both match."""
    try:
        response = httpx.get(
            KB_ARTICLES_API,
            params={"type": "security", "offset": 0, "limit": 1},
            timeout=20.0,
        )
        response.raise_for_status()
        filters = response.json().get("filters") or []
        items = next(
            (
                f.get("items") or []
                for f in filters
                if f.get("name") == "product"
            ),
            [],
        )
        names = [
            _clean_product_name(html.unescape(item.get("text") or ""))
            for item in items
        ]
        names = list(dict.fromkeys(name for name in names if name))
        if names:
            return names
    except (httpx.HTTPError, ValueError):
        pass
    return list(VEEAM_PRODUCTS)


def _normalize_severity(raw: str | None) -> str | None:
    if not raw:
        return None
    return SEVERITY_MAP.get(raw.strip().lower())


class VeeamCollector(BaseCollector):
    vendor = "Veeam"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days

    def fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        now = datetime.now(timezone.utc)
        # Default: everything published or updated in the
        # last 365 days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead (e.g. 1
        # for a daily incremental sync).
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        with httpx.Client(timeout=20.0, follow_redirects=True) as client:
            return self._fetch(client, cutoff)

    def _fetch(self, client: httpx.Client, cutoff: datetime) -> list[AdvisoryRecord]:
        try:
            articles = self._discover_security_articles(client)
        except Exception as exc:
            self.add_issue(
                item_id=None,
                message=f"Failed to list KB articles: {exc}",
            )
            return []

        # Veeam lists every security KB article since 2017: none at all
        # means the API broke or changed, not "nothing new".
        if not self.require_items(len(articles), "Veeam KB security article list"):
            return []

        # Keyed by CVE ID -- the same CVE can legitimately be fixed
        # across several separate KB articles (e.g. one per
        # product-version branch), so every article that covers a given
        # CVE is collected here and merged into a single record below,
        # rather than letting a later article's save silently overwrite
        # an earlier one's.
        occurrences: dict[str, list[dict]] = {}

        for article in articles:
            kb_id = article.get("id")
            path = article.get("url")

            if not kb_id or not path:
                continue

            source_url = f"https://www.veeam.com{path}"

            try:
                html = self.http_get(client, source_url).text
            except Exception as exc:
                self.add_issue(
                    item_id=kb_id,
                    message=f"Failed to fetch {source_url}: {exc}",
                )
                continue

            published_at, updated_at = _parse_json_ld_dates(html)

            # Fall back to the listing's own date when the detail page
            # has no JSON-LD block of its own (seen on some older
            # articles).
            published_at = published_at or _parse_date_only(
                article.get("date")
            )
            updated_at = updated_at or published_at

            # Veeam publishes some articles on a scheduled date that is
            # later than their last edit (e.g. KB4905: Published
            # 2026-08-25, Last Modified 2026-08-24 14:23). An edit made
            # before publication isn't an update, so never report an
            # updated date earlier than the published one.
            if (
                published_at is not None
                and updated_at is not None
                and updated_at < published_at
            ):
                updated_at = published_at

            in_range = (
                (
                    published_at is not None
                    and published_at >= cutoff
                )
                or (
                    updated_at is not None
                    and updated_at >= cutoff
                )
                or (
                    published_at is None
                    and updated_at is None
                )
            )

            if not in_range:
                continue

            products = self._build_products(article.get("product", []))

            for cve_id, severity, cvss in self._extract_cve_entries(
                html
            ):
                occurrences.setdefault(cve_id, []).append(
                    {
                        "kb_id": kb_id,
                        "source_url": source_url,
                        "title": article.get("title") or kb_id,
                        "published_at": published_at,
                        "updated_at": updated_at,
                        "products": products,
                        "severity": severity,
                        "cvss": cvss,
                    }
                )

        return [
            self._merge_cve_occurrences(cve_id, entries)
            for cve_id, entries in occurrences.items()
        ]

    @staticmethod
    def _merge_cve_occurrences(
        cve_id: str, entries: list[dict]
    ) -> AdvisoryRecord:
        """Combine every KB article that covers this CVE into one
        record. The most-recently-published article is treated as
        primary for title/severity/cvss/source_url (the current
        assessment), while dates and products are unioned across all of
        them so an earlier article's info is never silently dropped."""
        primary = max(
            entries,
            key=lambda e: e["published_at"]
            or datetime.min.replace(tzinfo=timezone.utc),
        )

        published_dates = [
            e["published_at"] for e in entries if e["published_at"]
        ]
        updated_dates = [
            e["updated_at"] for e in entries if e["updated_at"]
        ]

        products = VeeamCollector._merge_products(
            e["products"] for e in entries
        )

        return AdvisoryRecord(
            vendor=VeeamCollector.vendor,
            advisory_id=cve_id,
            title=primary["title"],
            description=primary["title"],
            cves=[cve_id],
            cve_details=[
                CVEImpact(
                    cve_id=cve_id,
                    cvss=primary["cvss"],
                    severity=primary["severity"],
                )
            ],
            cvss=primary["cvss"],
            severity=primary["severity"],
            products=products,
            published_at=(
                min(published_dates) if published_dates else None
            ),
            updated_at=(
                max(updated_dates) if updated_dates else None
            ),
            source_url=primary["source_url"],
            source_data={
                "vendor_severity": primary["severity"],
                "kb_ids": sorted(
                    {e["kb_id"] for e in entries}
                ),
                "source_urls": sorted(
                    {str(e["source_url"]) for e in entries}
                ),
            },
            source_type="html",
            collected_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _merge_products(
        product_lists,
    ) -> list[ProductImpact]:
        """Union products by name across occurrences, merging each
        one's affected_versions rather than keeping only the last
        occurrence's list."""
        versions_by_name: dict[str, list[str]] = {}

        for products in product_lists:
            for product in products:
                versions = versions_by_name.setdefault(
                    product.name, []
                )
                for version in product.affected_versions:
                    if version not in versions:
                        versions.append(version)

        return [
            ProductImpact(name=name, affected_versions=versions)
            for name, versions in versions_by_name.items()
        ]

    @staticmethod
    def _build_products(raw_products: list[dict]) -> list[ProductImpact]:
        """The API lists one entry per affected version, all sharing the
        same product `title` (e.g. five "Veeam ONE" entries, one per
        major/minor line) -- group them into one ProductImpact per
        product with every version folded into affected_versions,
        instead of one duplicate-named ProductImpact per entry."""
        versions_by_name: dict[str, list[str]] = {}

        for product in raw_products:
            name = _clean_product_name(product.get("title", ""))

            if not name:
                continue

            version_name = product.get("versionName")
            versions = versions_by_name.setdefault(name, [])

            if version_name and version_name not in versions:
                versions.append(version_name)

        return [
            ProductImpact(name=name, affected_versions=versions)
            for name, versions in versions_by_name.items()
        ]

    def _discover_security_articles(self, client: httpx.Client) -> list[dict]:
        """List every "Security advisory"-type KB article -- discovery
        only, dates/CVEs/products are re-fetched from each article's own
        page since the listing doesn't carry the real dates or CVE IDs."""
        articles: list[dict] = []
        offset = 0
        limit = 50

        while True:
            response = self.http_get(
                client,
                KB_ARTICLES_API,
                params={
                    "product": "",
                    "version": "",
                    "type": "security",
                    "fromModificationDate": "",
                    "toModificationDate": "",
                    "search": "",
                    "offset": offset,
                    "limit": limit,
                },
            )
            payload = response.json()
            batch = payload.get("articles", [])

            if not batch:
                break

            articles.extend(batch)

            if len(batch) < limit:
                break

            offset += limit

        return articles

    @staticmethod
    def _extract_cve_entries(
        html: str,
    ) -> list[tuple[str, str | None, float | None]]:
        """Pair each "Severity:"/"CVSS ... Score:" block with the CVE ID
        immediately preceding it. Each CVE's write-up in the article body
        is laid out as: CVE ID, description, then its Severity/CVSS line
        -- but the same CVE ID can also appear elsewhere on the page
        (the <title>, meta tags, a related-articles widget further down),
        so anchoring on the Severity label rather than the CVE mention
        itself is what keeps those from being picked up as real entries.
        """
        cve_matches = list(CVE_PATTERN.finditer(html))
        severity_matches = list(SEVERITY_PATTERN.finditer(html))
        cvss_matches = list(CVSS_PATTERN.finditer(html))

        entries: list[tuple[str, str | None, float | None]] = []
        seen_cve_ids: set[str] = set()

        for severity_match in severity_matches:
            preceding_cves = [
                m
                for m in cve_matches
                if m.start() < severity_match.start()
            ]

            if not preceding_cves:
                continue

            cve_id = preceding_cves[-1].group(0)

            if cve_id in seen_cve_ids:
                continue
            seen_cve_ids.add(cve_id)

            severity = _normalize_severity(severity_match.group(1))

            cvss = None
            nearby_cvss = [
                m
                for m in cvss_matches
                if severity_match.start()
                < m.start()
                < severity_match.start() + 300
            ]
            if nearby_cvss:
                try:
                    cvss = float(nearby_cvss[0].group(1))
                except ValueError:
                    cvss = None

            entries.append((cve_id, severity, cvss))

        return entries
