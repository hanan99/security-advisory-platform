"""
Microsoft Security Update Guide collector

Source: the JSON API behind https://msrc.microsoft.com/update-guide/vulnerability
(api.msrc.microsoft.com/sug/v2.0), two endpoints:

1. /vulnerability -- one entry per CVE: title, description, release and
   revision dates, Microsoft's severity, CVSS score/vector, exploited /
   publicly-disclosed flags.
2. /affectedProduct -- one row per CVE x product build (e.g. "Windows 11
   Version 24H2 for ARM64-based Systems"), with its fixing KB article and
   fixed build/version.

Only Microsoft's own CVEs are collected -- the ones Microsoft issued as
CNA (Windows, Office, Exchange, SQL Server, ...). MSRC also lists Chromium
CVEs (because Edge ingests Chromium), Azure Linux / CBL-Mariner package
CVEs ("isMariner") and a few CVEs other CNAs issued; those are left out.

Products are kept precise enough to filter on: architecture/bitness
variants of one product are merged ("Windows 11 Version 24H2", "Microsoft
Office LTSC 2021"), Server Core installs go under their Windows Server
version, and an Azure Linux package a Microsoft CVE affects is its own
product ("Azure Linux 3.0 kernel") with the affected package version.

One AdvisoryRecord per CVE, keyed by the CVE ID. `since` sets the window:
a CVE is collected when released or revised on/after it.
"""

from datetime import datetime, timedelta, timezone
from typing import Any
import re
import time

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, default_window_start
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
    Severity,
)


API_BASE_URL = "https://api.msrc.microsoft.com/sug/v2.0/en-US"
UPDATE_GUIDE_URL = "https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}"

# Only CVEs Microsoft itself issued (not Chrome's, MITRE's, AMD's, ...).
ISSUING_CNA = "Microsoft"

# Products (tags or affected products) that aren't Microsoft's own, left
# off even when a Microsoft CVE names them -- e.g. "AMD Zen", the tag of
# Windows mitigations for AMD processor issues. Compared case-insensitively.
EXCLUDED_PRODUCTS = {
    "amd zen",
}

# Without `since`: the last 365 days (default_window_start). The
# scheduled runs pass a more recent `since` to fetch only recent items.

HTTP_TIMEOUT = 90.0
HEADERS = {
    "Accept": "application/json",
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
}

PAGE_SIZE = 500

# CVEs per /affectedProduct request ("cveNumber in (...)"); keeps the URL
# short while needing only a few hundred requests for a year of CVEs.
PRODUCT_BATCH_SIZE = 40

# Minimum gap between two API requests; on HTTP 429/5xx, a dropped
# connection or a timeout the request is retried after Retry-After (or an
# exponential backoff).
REQUEST_INTERVAL = 1.0
MAX_RETRIES = 4
BACKOFF_SECONDS = 10.0
RETRY_AFTER_CAP = 300.0

FUTURE_REVISION_TOLERANCE = timedelta(days=1)

TITLE_MAX_LENGTH = 500
PRODUCT_NAME_MAX_LENGTH = 200

# Microsoft's own severity scale.
SEVERITY_MAP = {
    "critical": "Critical",
    "important": "High",
    "high": "High",
    "moderate": "Medium",
    "medium": "Medium",
    "low": "Low",
}

# Azure Linux / CBL-Mariner product rows look like
# "azl3 kernel 6.6.152.1-1": distribution, package, package version.
MARINER_PRODUCT_PATTERN = re.compile(
    r"^(?P<distro>azl\d+|cbl\d+|cm\d+)\s+(?P<package>.+?)\s+(?P<version>\S*\d\S*)$",
    re.IGNORECASE,
)

MARINER_DISTROS = {
    "azl3": "Azure Linux 3.0",
    "cbl2": "CBL-Mariner 2.0",
    "cm2": "CBL-Mariner 2.0",
    "cbl1": "CBL-Mariner 1.0",
    "cm1": "CBL-Mariner 1.0",
}

PRODUCT_STATUS_MAP = {
    "fixed": "affected",
    "known_affected": "affected",
    "first_affected": "affected",
    "last_affected": "affected",
    "known_not_affected": "not_affected",
    "under_investigation": "under_investigation",
}


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc)
    # MSRC uses 0001-01-01 for "no date".
    if parsed.year < 1990:
        return None
    return parsed


def _html_to_text(value: str | None) -> str | None:
    if not value:
        return None
    text = BeautifulSoup(value, "html.parser").get_text(" ", strip=True)
    return " ".join(text.split()) or None


def _severity_from_cvss(cvss: float | None) -> Severity | None:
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


def microsoft_severity(
    cvss: float | None,
    msrc_severity: str | None,
) -> Severity | None:
    """Our severity for a Microsoft CVE: the standard rating for its CVSS
    base score. MSRC's own rating ("Important", ...) depends on the kind
    of vulnerability, not the score (a 5.5 DoS can be "Important"), so it
    is only used without a score, or with 0.0 (below the Low band; e.g.
    no C/I/A impact). MSRC's rating stays in source_data
    ("msrc_severity") and is shown next to ours."""
    band = _severity_from_cvss(cvss) if cvss else None
    return band or SEVERITY_MAP.get(
        (msrc_severity or "").strip().lower()
    )


def _parse_cvss(value: Any) -> float | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= 10 else None


def product_name_and_version(row: dict[str, Any]) -> tuple[str, str | None]:
    """The product an /affectedProduct row counts toward, and the affected
    version when the row names one (Azure Linux packages)."""
    product = " ".join((row.get("product") or "").split())
    base = " ".join((row.get("baseProductName") or product).split())

    match = MARINER_PRODUCT_PATTERN.match(product)
    if match:
        distro = MARINER_DISTROS.get(
            match.group("distro").lower(),
            match.group("distro"),
        )
        return (
            f"{distro} {match.group('package')}"[:PRODUCT_NAME_MAX_LENGTH],
            match.group("version"),
        )

    # baseProductName already drops the architecture/bitness suffix
    # ("... for x64-based Systems"); MSRC spells "Version" both ways, and
    # a Server Core install gets the same updates as its Windows Server
    # version.
    name = re.sub(r"\bversion\b", "Version", base)
    name = re.sub(
        r"\s*\(Server Core installation\)",
        "",
        name,
        flags=re.IGNORECASE,
    )
    return name.strip()[:PRODUCT_NAME_MAX_LENGTH], None


def tag_product_name(tag: str | None) -> str | None:
    """The product name for an Update Guide "Tag". Every Azure Linux CVE
    is tagged "Mariner", so that tag becomes "Azure Linux" -- one product
    covering all of them, next to the per-package ones."""
    name = " ".join((tag or "").split())
    if not name:
        return None
    if name.lower() in {"mariner", "cbl-mariner", "azure linux"}:
        return "Azure Linux"
    if name.lower() in EXCLUDED_PRODUCTS:
        return None
    return name[:PRODUCT_NAME_MAX_LENGTH]


def _remediation(kb_articles: list[dict[str, Any]]) -> list[str]:
    """Readable fixes from a row's kbArticles: "KB5124008 (build
    10.0.26200.9445)" for security updates, "Release Notes: 153.0.4234.46"
    for Edge/Azure Linux, "Click to Run: <url>" for Microsoft 365 Apps."""
    fixes: list[str] = []

    for article in kb_articles or []:
        name = (article.get("articleName") or "").strip()
        fixed = (article.get("fixedBuildNumber") or "").strip()

        if name.isdigit():
            fix = f"KB{name}" + (f" (build {fixed})" if fixed else "")
        elif name and fixed:
            fix = f"{name}: {fixed}"
        else:
            fix = name or fixed

        if fix and fix not in fixes:
            fixes.append(fix)

    return fixes


class MicrosoftCollector(BaseCollector):
    vendor = "Microsoft"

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
        self._last_request_at = 0.0

    def fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        collected_at = datetime.now(timezone.utc)
        since = self.since.strftime("%Y-%m-%dT%H:%M:%SZ")

        with httpx.Client(
            timeout=HTTP_TIMEOUT,
            headers=HEADERS,
        ) as client:
            try:
                vulnerabilities = self._get_all(
                    client,
                    f"{API_BASE_URL}/vulnerability",
                    f"(releaseDate ge {since} or latestRevisionDate ge {since})"
                    f" and issuingCna eq '{ISSUING_CNA}'"
                    " and isMariner eq false",
                )
            except Exception as exc:
                self.add_issue(
                    item_id=None,
                    message=f"Failed to list MSRC vulnerabilities: {exc}",
                )
                return []

            # One entry per CVE (the list could repeat one across pages if
            # MSRC revises it while it's being read).
            by_cve: dict[str, dict[str, Any]] = {}
            for entry in vulnerabilities:
                cve_id = (entry.get("cveNumber") or "").strip().upper()
                if cve_id:
                    by_cve[cve_id] = entry

            product_rows = self._fetch_product_rows(
                client,
                sorted(by_cve),
            )

        return [
            self._build_record(
                cve_id,
                entry,
                product_rows.get(cve_id, []),
                collected_at,
            )
            for cve_id, entry in by_cve.items()
        ]

    # --------------------------------------------------
    # HTTP
    # --------------------------------------------------

    def _get(
        self,
        client: httpx.Client,
        url: str,
        *,
        params: dict | None = None,
    ) -> httpx.Response:
        """GET with a minimum gap between requests and the shared retries
        (http_get: 429 / 5xx honouring Retry-After, dropped connections,
        timeouts), backing off 10, 20, 40, 80 s."""
        wait = self._last_request_at + REQUEST_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            return self.http_get(
                client,
                url,
                params=params,
                waits=tuple(BACKOFF_SECONDS * 2 ** n for n in range(MAX_RETRIES)),
                retry_after_cap=RETRY_AFTER_CAP,
            )
        finally:
            self._last_request_at = time.monotonic()

    def _get_all(
        self,
        client: httpx.Client,
        url: str,
        odata_filter: str,
    ) -> list[dict[str, Any]]:
        """Every row matching the OData filter, following @odata.nextLink."""
        rows: list[dict[str, Any]] = []
        next_url: str | None = url
        params: dict | None = {
            "$filter": odata_filter,
            "$top": str(PAGE_SIZE),
        }

        while next_url:
            payload = self._get(client, next_url, params=params).json()
            # nextLink already carries the filter and paging.
            params = None
            rows.extend(payload.get("value") or [])
            next_url = payload.get("@odata.nextLink")

        return rows

    def _fetch_product_rows(
        self,
        client: httpx.Client,
        cve_ids: list[str],
    ) -> dict[str, list[dict[str, Any]]]:
        rows_by_cve: dict[str, list[dict[str, Any]]] = {}

        for start in range(0, len(cve_ids), PRODUCT_BATCH_SIZE):
            batch = cve_ids[start:start + PRODUCT_BATCH_SIZE]
            quoted = ",".join(f"'{cve_id}'" for cve_id in batch)

            try:
                rows = self._get_all(
                    client,
                    f"{API_BASE_URL}/affectedProduct",
                    f"cveNumber in ({quoted})",
                )
            except Exception as exc:
                # The CVEs are still saved, just without products; the
                # run is marked partial so it can be re-run.
                self.add_issue(
                    item_id=f"{batch[0]}..{batch[-1]}",
                    message=f"Failed to fetch affected products: {exc}",
                )
                continue

            for row in rows:
                cve_id = (row.get("cveNumber") or "").strip().upper()
                if cve_id:
                    rows_by_cve.setdefault(cve_id, []).append(row)

        return rows_by_cve

    # --------------------------------------------------
    # Records
    # --------------------------------------------------

    @staticmethod
    def _build_products(
        rows: list[dict[str, Any]],
    ) -> list[ProductImpact]:
        merged: dict[str, dict[str, Any]] = {}

        for row in rows:
            name, version = product_name_and_version(row)
            if not name or name.lower() in EXCLUDED_PRODUCTS:
                continue

            product = merged.setdefault(
                name,
                {
                    "versions": [],
                    "fixes": [],
                    "statuses": set(),
                },
            )

            if version and version not in product["versions"]:
                product["versions"].append(version)

            for fix in _remediation(row.get("kbArticles") or []):
                if fix not in product["fixes"]:
                    product["fixes"].append(fix)

            product["statuses"].add(
                PRODUCT_STATUS_MAP.get(
                    (row.get("productStatus") or "").lower(),
                    "affected",
                )
            )

        products: list[ProductImpact] = []

        for name, product in merged.items():
            statuses = product["statuses"]
            status = next(
                (
                    candidate
                    for candidate in (
                        "affected",
                        "under_investigation",
                        "not_affected",
                    )
                    if candidate in statuses
                ),
                "unknown",
            )

            products.append(
                ProductImpact(
                    name=name,
                    affected_versions=product["versions"],
                    remediation="; ".join(product["fixes"]) or None,
                    status=status,
                )
            )

        return sorted(products, key=lambda p: p.name)

    def _updated_at(
        self,
        entry: dict[str, Any],
        published_at: datetime | None,
        collected_at: datetime,
    ) -> tuple[datetime | None, datetime | None]:
        """The latest revision dated no later than now, and the future
        revision date MSRC sometimes lists ahead of time (e.g. a revision
        dated next Patch Tuesday), which isn't an update yet."""
        revision_dates = [
            date
            for date in (
                _parse_iso_datetime(revision.get("revisionDate"))
                for revision in entry.get("revisions") or []
            )
            if date is not None
        ]
        latest = _parse_iso_datetime(entry.get("latestRevisionDate"))
        if latest is not None:
            revision_dates.append(latest)

        # Revisions made while a run is going can be timestamped up to an
        # hour or so after its start, so only dates more than a day ahead
        # count as "future".
        horizon = collected_at + FUTURE_REVISION_TOLERANCE
        past = [date for date in revision_dates if date <= horizon]
        future = [date for date in revision_dates if date > horizon]

        updated_at = max(past) if past else published_at

        if (
            published_at is not None
            and (updated_at is None or updated_at < published_at)
        ):
            updated_at = published_at

        return updated_at, (max(future) if future else None)

    def _build_record(
        self,
        cve_id: str,
        entry: dict[str, Any],
        product_rows: list[dict[str, Any]],
        collected_at: datetime,
    ) -> AdvisoryRecord:
        title = " ".join((entry.get("cveTitle") or cve_id).split())
        description = _html_to_text(entry.get("description")) or title

        cvss = _parse_cvss(entry.get("baseScore"))
        severity = microsoft_severity(cvss, entry.get("severity"))

        published_at = _parse_iso_datetime(entry.get("releaseDate"))
        updated_at, future_revision = self._updated_at(
            entry,
            published_at,
            collected_at,
        )

        revisions = sorted(
            entry.get("revisions") or [],
            key=lambda revision: revision.get("revisionDate") or "",
        )
        latest_revision = revisions[-1] if revisions else {}

        products = self._build_products(product_rows)

        # The Update Guide's "Tag" is the component the CVE is in ("Windows
        # Kernel", "Microsoft Office Excel", "SQL Server", ...), which the
        # affected-product rows (exact product versions) don't name. It's
        # added as a product too, so CVEs can be monitored/filtered by
        # component as well as by product version.
        tag = tag_product_name(entry.get("tag"))
        if tag and tag not in {product.name for product in products}:
            products = sorted(
                products + [ProductImpact(name=tag)],
                key=lambda p: p.name,
            )

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=title[:TITLE_MAX_LENGTH],
            description=description,
            source_data={
                "source": "msrc",
                "tag": entry.get("tag"),
                "impact": entry.get("impact"),
                "msrc_severity": entry.get("severity"),
                "exploited": entry.get("exploited"),
                "publicly_disclosed": entry.get("publiclyDisclosed"),
                "exploitability": entry.get("latestSoftwareRelease"),
                "issuing_cna": entry.get("issuingCna"),
                "is_mariner": entry.get("isMariner"),
                "release_number": entry.get("releaseNumber"),
                "cvss_vector": entry.get("vectorString"),
                "customer_action_required": entry.get("customerActionRequired"),
                "cwe": entry.get("cweList"),
                "latest_revision": {
                    "version": latest_revision.get("version"),
                    "date": latest_revision.get("revisionDate"),
                    "description": latest_revision.get("unformattedDescription"),
                },
                "future_revision_date": (
                    future_revision.isoformat()
                    if future_revision
                    else None
                ),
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
            source_url=UPDATE_GUIDE_URL.format(cve_id=cve_id),
            source_type="api",
            collected_at=collected_at,
        )
