import json
import os, re
import tarfile
import tempfile
import time
from collections.abc import Iterator
from bs4 import BeautifulSoup
import httpx

from urllib.parse import parse_qs, unquote, urlparse
from datetime import (
    datetime,
    timedelta,
    timezone,
)

import feedparser

from app.collectors.base import BaseCollector
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

def _parse_source_package_purl(
    purl: str,
) -> tuple[str, str, str] | None:
    if not purl.startswith(
        "pkg:deb/ubuntu/"
    ):
        return None

    parsed = urlparse(purl)

    query = parse_qs(parsed.query)

    if query.get("arch") != ["source"]:
        return None

    distro = (
        query.get("distro", [""])[0]
    )

    path = parsed.path

    if "@" not in path:
        return None

    package_part, version = (
        path.rsplit("@", 1)
    )

    package_name = (
        package_part
        .split("/")[-1]
    )

    return (
        unquote(package_name),
        unquote(version),
        distro,
    )


def _parse_datetime(
    value: str | None,
) -> datetime | None:
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(
            value.replace(
                "Z",
                "+00:00",
            )
        )
    except ValueError:
        return None

    # Canonical's times without a zone are UTC: the notices API's
    # "published" equals the notices RSS pubDate (+0000) to the second.
    if parsed.tzinfo is None:
        parsed = parsed.replace(
            tzinfo=timezone.utc
        )

    return parsed.astimezone(
        timezone.utc
    )

def _parse_ubuntu_page_date(
    value: str,
) -> datetime | None:
    value = value.strip()

    if not value:
        return None

    try:
        return datetime.strptime(
            value,
            "%d %B %Y",
        ).replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None

def _fetch_cve_metadata(
    cve_id: str,
) -> dict:
    url = (
        "https://ubuntu.com/security/"
        f"{cve_id}"
    )

    response = httpx.get(
        url,
        follow_redirects=True,
        timeout=30.0,
    )
    response.raise_for_status()

    soup = BeautifulSoup(
        response.text,
        "html.parser",
    )

    h1 = soup.find("h1")

    if h1 is None:
        raise ValueError(
            f"Ubuntu CVE page has no h1: {cve_id}"
        )

    container = h1.parent

    published_at = None
    updated_at = None

    for paragraph in container.find_all(
        "p",
        class_="u-cve-gap",
    ):
        text = paragraph.get_text(
            " ",
            strip=True,
        )

        span = paragraph.find("span")

        if span is None:
            continue

        date_text = span.get_text(
            " ",
            strip=True,
        )

        if text.startswith(
            "Publication date"
        ):
            published_at = (
                _parse_ubuntu_page_date(
                    date_text
                )
            )

        elif text.startswith(
            "Last updated"
        ):
            updated_at = (
                _parse_ubuntu_page_date(
                    date_text
                )
            )

    priority = None
    cvss = None
    cvss_severity = None

    score_section = container.find(
        "div",
        class_="cve-hero-scores",
    )

    if score_section is not None:
        blocks = score_section.find_all(
            "div",
            recursive=False,
        )

        for block in blocks:
            block_text = block.get_text(
                " ",
                strip=True,
            )

            strong = block.find("strong")

            if strong is None:
                continue

            value = strong.get_text(
                " ",
                strip=True,
            )

            if "Ubuntu priority" in block_text:
                priority = value.lower()

            elif "Cvss 3 Severity Score" in block_text:
                parts = [
                    part.strip()
                    for part in value.split("·")
                ]

                try:
                    cvss = float(parts[0])
                except (
                    ValueError,
                    IndexError,
                ):
                    cvss = None

                if len(parts) > 1:
                    cvss_severity = parts[1]

    return {
        "published_at": published_at,
        "updated_at": updated_at,
        "ubuntu_priority": priority,
        "cvss": cvss,
        "cvss_severity": cvss_severity,
    }

    
def _extract_ubuntu_priority(
    document: dict,
) -> str | None:
    priorities: list[str] = []

    for statement in document.get(
        "statements",
        [],
    ):
        notes = str(
            statement.get("status_notes")
            or ""
        )

        match = re.search(
            (
                r"\b("
                r"critical|high|medium|low|negligible"
                r")\s+priority\b"
            ),
            notes,
            re.IGNORECASE,
        )

        if match:
            priorities.append(
                match.group(1).lower()
            )

    priority_order = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "negligible": 1,
    }

    if not priorities:
        return None

    return max(
        priorities,
        key=lambda value: (
            priority_order.get(
                value,
                0,
            )
        ),
    )


def _cve_document_to_record(
    document: dict,
    *,
    metadata: dict | None = None,
) -> AdvisoryRecord:
    statements = document.get(
        "statements",
        [],
    )

    if not statements:
        raise ValueError(
            "CVE VEX document contains no statements"
        )

    cve_ids: set[str] = set()
    descriptions: list[str] = []

    for statement in statements:
        vulnerability = statement.get(
            "vulnerability",
            {},
        )

        name = str(
            vulnerability.get("name")
            or ""
        ).strip()

        if name.startswith("CVE-"):
            cve_ids.add(name)

        description = str(
            vulnerability.get(
                "description"
            )
            or ""
        ).strip()

        if (
            description
            and description
            not in descriptions
        ):
            descriptions.append(
                description
            )

    if len(cve_ids) != 1:
        raise ValueError(
            "CVE VEX document does not contain "
            "exactly one CVE ID"
        )

    cve_id = next(iter(cve_ids))

    metadata = metadata or {}

    products, exact_statuses = (
        _build_cve_product_impacts(
            document
        )
    )

    ubuntu_priority = (
        metadata.get("ubuntu_priority")
        or _extract_ubuntu_priority(
            document
        )
    )

    cvss = metadata.get("cvss")

    cvss_severity = (
        metadata.get("cvss_severity")
    )

    severity_map = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "negligible": "Low",
    }

    ubuntu_severity = severity_map.get(
        str(
            ubuntu_priority
            or ""
        ).lower()
    )

    severity = (
        cvss_severity
        or ubuntu_severity
    )

    published_at = (
        metadata.get("published_at")
        or _extract_cve_published_at(
            document
        )
    )

    # Mirror published_at when the page has no "Last updated" row of
    # its own, same as the other collectors do without a real update
    # date to offer.
    updated_at = (
        metadata.get("updated_at")
        or published_at
    )

    return AdvisoryRecord(
        vendor="Ubuntu",
        advisory_id=cve_id,
        title=(
            f"{cve_id}: "
            "Ubuntu security vulnerability"
        ),
        description=(
            "\n\n".join(descriptions)
            or None
        ),
        cves=[
            cve_id
        ],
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
        source_url=(
            "https://ubuntu.com/security/"
            f"{cve_id}"
        ),
        source_type="vex",
        source_data={
            "vex_document_id": (
                document.get("@id")
            ),
            "vex_document_version": (
                document.get("version")
            ),
            "vex_document_timestamp": (
                document.get("timestamp")
            ),
            "ubuntu_priority": ubuntu_priority,
            "cvss_severity": cvss_severity,
            "statement_count": len(
                statements
            ),
            "package_release_statuses": (
                exact_statuses
            ),
        },
        collected_at=datetime.now(
            timezone.utc
        ),
    )


def _vex_statement_to_record(
    statement: dict,
    *,
    document: dict,
) -> AdvisoryRecord:
    vulnerability = statement.get(
        "vulnerability",
        {},
    )

    advisory_id = str(
        vulnerability.get("name")
        or ""
    ).strip()

    if not advisory_id:
        raise ValueError(
            "VEX statement has no advisory name"
        )

    source_url = str(
        vulnerability.get("@id")
        or (
            "https://ubuntu.com/security/notices/"
            f"{advisory_id}"
        )
    )

    cves = [
        str(cve)
        for cve in vulnerability.get(
            "aliases",
            [],
        )
        if str(cve).startswith("CVE-")
    ]

    description = str(
        vulnerability.get("description")
        or ""
    ).strip()

    products = _build_product_impacts(
        statement
    )

    published_at = _parse_datetime(
        statement.get("timestamp")
    )

    updated_at = _parse_datetime(
        document.get("timestamp")
    )

    return AdvisoryRecord(
        vendor="Ubuntu",
        advisory_id=advisory_id,
        title=(
            f"{advisory_id}: "
            "Ubuntu security notice"
        ),
        description=(
            description
            or None
        ),
        cves=cves,
        cve_details=[],
        products=products,
        cvss=None,
        severity=None,
        published_at=published_at,
        updated_at=updated_at,
        source_url=source_url,
        source_type="vex",
        source_data={
            "vex_document_id": (
                document.get("@id")
            ),
            "vex_document_version": (
                document.get("version")
            ),
            "vex_status": (
                statement.get("status")
            ),
            "vex_status_notes": (
                statement.get("status_notes")
            ),
        },
        collected_at=datetime.now(
            timezone.utc
        ),
    )

def _vex_document_to_record(
    document: dict,
) -> AdvisoryRecord:
    statements = document.get(
        "statements",
        [],
    )

    if not statements:
        raise ValueError(
            "VEX document contains no statements"
        )

    advisory_ids: set[str] = set()
    cves: set[str] = set()
    descriptions: list[str] = []
    published_dates: list[datetime] = []

    product_data: dict[
        str,
        dict,
    ] = {}

    vex_statuses: set[str] = set()

    for statement in statements:
        vulnerability = statement.get(
            "vulnerability",
            {},
        )

        advisory_id = str(
            vulnerability.get("name")
            or ""
        ).strip()

        if advisory_id:
            advisory_ids.add(
                advisory_id
            )

        for cve in vulnerability.get(
            "aliases",
            [],
        ):
            cve_text = str(cve)

            if cve_text.startswith("CVE-"):
                cves.add(cve_text)

        description = str(
            vulnerability.get(
                "description"
            )
            or ""
        ).strip()

        if (
            description
            and description
            not in descriptions
        ):
            descriptions.append(
                description
            )

        statement_date = _parse_datetime(
            statement.get("timestamp")
        )

        if statement_date is not None:
            published_dates.append(
                statement_date
            )

        vex_status = str(
            statement.get("status")
            or ""
        ).lower()

        if vex_status:
            vex_statuses.add(
                vex_status
            )

        for impact in _build_product_impacts(
            statement
        ):
            existing = product_data.setdefault(
                impact.name,
                {
                    "affected_versions": set(),
                    "not_affected_versions": set(),
                    "remediations": set(),
                    "statuses": set(),
                },
            )

            existing[
                "affected_versions"
            ].update(
                impact.affected_versions
            )

            existing[
                "not_affected_versions"
            ].update(
                impact.not_affected_versions
            )

            if impact.remediation:
                existing[
                    "remediations"
                ].add(
                    impact.remediation
                )

            existing[
                "statuses"
            ].add(
                impact.status
            )

    if len(advisory_ids) != 1:
        raise ValueError(
            "VEX document does not contain "
            "exactly one USN advisory ID"
        )

    advisory_id = next(
        iter(advisory_ids)
    )

    products: list[ProductImpact] = []

    status_priority = {
        "affected": 4,
        "under_investigation": 3,
        "unknown": 2,
        "not_affected": 1,
    }

    for package_name, values in sorted(
        product_data.items()
    ):
        statuses = values["statuses"]

        product_status = max(
            statuses,
            key=lambda value: (
                status_priority.get(
                    value,
                    0,
                )
            ),
            default="unknown",
        )

        remediation = (
            "; ".join(
                sorted(
                    values["remediations"]
                )
            )
            or None
        )

        products.append(
            ProductImpact(
                name=package_name,
                affected_versions=sorted(
                    values[
                        "affected_versions"
                    ]
                ),
                not_affected_versions=sorted(
                    values[
                        "not_affected_versions"
                    ]
                ),
                remediation=remediation,
                status=product_status,
            )
        )

    published_at = (
        min(published_dates)
        if published_dates
        else None
    )

    updated_at = _parse_datetime(
        document.get("timestamp")
    )

    return AdvisoryRecord(
        vendor="Ubuntu",
        advisory_id=advisory_id,
        title=(
            f"{advisory_id}: "
            "Ubuntu security notice"
        ),
        description=(
            "\n\n".join(descriptions)
            or None
        ),
        cves=sorted(cves),
        cve_details=[],
        products=products,
        cvss=None,
        severity=None,
        published_at=published_at,
        updated_at=updated_at,
        source_url=(
            "https://ubuntu.com/"
            f"security/notices/{advisory_id}"
        ),
        source_type="vex",
        source_data={
            "vex_document_id": (
                document.get("@id")
            ),
            "vex_document_version": (
                document.get("version")
            ),
            "statement_count": len(
                statements
            ),
            "vex_statuses": sorted(
                vex_statuses
            ),
        },
        collected_at=datetime.now(
            timezone.utc
        ),
    )

def _build_product_impacts(
    statement: dict,
) -> list[ProductImpact]:
    packages: dict[
        str,
        dict[str, str],
    ] = {}

    for product in statement.get(
        "products",
        [],
    ):
        parsed = _parse_source_package_purl(
            product.get("@id", "")
        )

        if parsed is None:
            continue

        package_name, version, distro = parsed

        packages.setdefault(
            package_name,
            {},
        )[distro] = version

    vex_status = str(
        statement.get("status")
        or ""
    ).lower()

    status_map = {
        "affected": "affected",
        "fixed": "affected",
        "not_affected": "not_affected",
        "under_investigation": (
            "under_investigation"
        ),
    }

    product_status = status_map.get(
        vex_status,
        "unknown",
    )

    impacts: list[ProductImpact] = []

    for package_name, releases in sorted(
        packages.items()
    ):
        affected_versions = sorted(
            distro
            for distro in releases
            if distro
        )

        fixed_versions = [
            f"{distro}: {version}"
            for distro, version
            in sorted(releases.items())
        ]

        remediation = None

        if fixed_versions:
            remediation = (
                "Fixed package versions: "
                + "; ".join(fixed_versions)
            )

        impacts.append(
            ProductImpact(
                name=package_name,
                affected_versions=(
                    affected_versions
                ),
                not_affected_versions=[],
                remediation=remediation,
                status=product_status,
            )
        )

    return impacts

def _build_cve_product_impacts(
    document: dict,
) -> tuple[
    list[ProductImpact],
    dict[str, list[dict]],
]:
    package_data: dict[
        str,
        dict[str, dict],
    ] = {}

    for statement in document.get(
        "statements",
        [],
    ):
        vex_status = str(
            statement.get("status")
            or ""
        ).lower()

        status_map = {
            "affected": "affected",
            "not_affected": "not_affected",
            "under_investigation": (
                "under_investigation"
            ),
            "fixed": "affected",
        }

        normalized_status = (
            status_map.get(
                vex_status,
                "unknown",
            )
        )

        for product in statement.get(
            "products",
            [],
        ):
            parsed = _parse_source_package_purl(
                product.get("@id", "")
            )

            if parsed is None:
                continue

            package_name, version, distro = parsed

            package_data.setdefault(
                package_name,
                {},
            )[distro] = {
                "status": normalized_status,
                "vex_status": vex_status,
                "version": version,
            }

    impacts: list[ProductImpact] = []

    exact_statuses: dict[
        str,
        list[dict],
    ] = {}

    status_priority = {
        "affected": 4,
        "under_investigation": 3,
        "unknown": 2,
        "not_affected": 1,
    }

    for package_name, releases in sorted(
        package_data.items()
    ):
        affected_versions: list[str] = []
        not_affected_versions: list[str] = []
        statuses: set[str] = set()

        exact_statuses[package_name] = []

        for distro, release_data in sorted(
            releases.items()
        ):
            status = release_data["status"]

            statuses.add(status)

            if status == "affected":
                affected_versions.append(
                    distro
                )

            elif status == "not_affected":
                not_affected_versions.append(
                    distro
                )

            exact_statuses[
                package_name
            ].append(
                {
                    "release": distro,
                    "version": (
                        release_data["version"]
                    ),
                    "status": status,
                    "vex_status": (
                        release_data[
                            "vex_status"
                        ]
                    ),
                }
            )

        overall_status = max(
            statuses,
            key=lambda value: (
                status_priority.get(
                    value,
                    0,
                )
            ),
            default="unknown",
        )

        impacts.append(
            ProductImpact(
                name=package_name,
                affected_versions=(
                    affected_versions
                ),
                not_affected_versions=(
                    not_affected_versions
                ),
                remediation=None,
                status=overall_status,
            )
        )

    return impacts, exact_statuses

def _extract_cve_published_at(
    document: dict,
) -> datetime | None:
    dates: list[datetime] = []

    for statement in document.get(
        "statements",
        [],
    ):
        timestamp = _parse_datetime(
            statement.get("timestamp")
        )

        if timestamp is not None:
            dates.append(timestamp)

    if not dates:
        return None

    return min(dates)


def _extract_cve_id(
    document: dict,
) -> str | None:
    cve_ids: set[str] = set()

    for statement in document.get(
        "statements",
        [],
    ):
        vulnerability = statement.get(
            "vulnerability",
            {},
        )

        name = str(
            vulnerability.get("name")
            or ""
        ).strip()

        if name.startswith("CVE-"):
            cve_ids.add(name)

    if len(cve_ids) != 1:
        return None

    return next(iter(cve_ids))


def _parse_ubuntu_api_datetime(
    value: str | None,
) -> datetime | None:
    parsed = _parse_datetime(value)

    if (
        parsed is not None
        and parsed.tzinfo is None
    ):
        parsed = parsed.replace(
            tzinfo=timezone.utc
        )

    return parsed


def _severity_from_cvss(
    cvss: float | None,
) -> str | None:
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


def _build_api_product_impacts(
    cve: dict,
) -> tuple[
    list[ProductImpact],
    dict[str, list[dict]],
]:
    impacts: list[ProductImpact] = []

    exact_statuses: dict[
        str,
        list[dict],
    ] = {}

    status_priority = {
        "affected": 4,
        "under_investigation": 3,
        "unknown": 2,
        "not_affected": 1,
    }

    for package in cve.get(
        "packages",
        [],
    ):
        name = str(
            package.get("name")
            or ""
        ).strip()

        if not name:
            continue

        statuses: set[str] = set()

        affected_releases: list[str] = []
        not_affected_releases: list[str] = []

        exact_statuses[name] = []

        for entry in package.get(
            "statuses",
            [],
        ):
            release = str(
                entry.get("release_codename")
                or ""
            ).strip()

            raw_status = str(
                entry.get("status")
                or ""
            ).strip()

            normalized = raw_status.lower()

            if normalized in {
                "dne",
                "not-affected",
            }:
                status = "not_affected"

            elif normalized == "needs-triage":
                status = "under_investigation"

            elif normalized in {
                "needed",
                "pending",
                "deferred",
                "released",
                "ignored",
                "vulnerable",
            }:
                status = "affected"

            else:
                status = "unknown"

            statuses.add(status)

            if (
                status == "affected"
                and release
            ):
                affected_releases.append(
                    release
                )

            elif (
                status == "not_affected"
                and release
            ):
                not_affected_releases.append(
                    release
                )

            exact_statuses[name].append(
                {
                    "release": release,
                    "status": raw_status,
                    "description": (
                        entry.get("description")
                    ),
                    "component": (
                        entry.get("component")
                    ),
                    "pocket": (
                        entry.get("pocket")
                    ),
                }
            )

        overall_status = max(
            statuses,
            key=lambda value: (
                status_priority.get(
                    value,
                    0,
                )
            ),
            default="unknown",
        )

        impacts.append(
            ProductImpact(
                name=name,
                affected_versions=sorted(
                    set(affected_releases)
                ),
                not_affected_versions=sorted(
                    set(
                        not_affected_releases
                    )
                ),
                remediation=None,
                status=overall_status,
            )
        )

    return impacts, exact_statuses

def _api_cve_to_record(
    cve: dict,
) -> AdvisoryRecord:
    cve_id = str(
        cve.get("id")
        or ""
    ).strip()

    if not cve_id.startswith("CVE-"):
        raise ValueError(
            "Ubuntu API record has no valid CVE ID"
        )

    cvss_value = cve.get("cvss3")
    cvss_version = "3.0"

    if cvss_value is None:
        impact = cve.get("impact") or {}
        cvss_v4 = (
            impact
            .get("baseMetricV4", {})
            .get("cvssV4", {})
        )
        cvss_value = cvss_v4.get("baseScore")
        cvss_version = "4.0"

    cvss = float(cvss_value) if cvss_value is not None else None

    priority = str(
        cve.get("priority")
        or ""
    ).lower()

    priority_severity = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "negligible": "Low",
    }.get(priority)

    severity = (
        _severity_from_cvss(cvss)
        or priority_severity
    )

    products, exact_statuses = (
        _build_api_product_impacts(cve)
    )

    description = str(
        cve.get("ubuntu_description")
        or cve.get("description")
        or ""
    ).strip()

    published_at = _parse_ubuntu_api_datetime(
        cve.get("published")
    )

    # Mirror published_at when the API has no updated_at of its own,
    # same as the other collectors do without a real update date to
    # offer.
    updated_at = (
        _parse_ubuntu_api_datetime(
            cve.get("updated_at")
        )
        or published_at
    )

    return AdvisoryRecord(
        vendor="Ubuntu",
        advisory_id=cve_id,
        title=(
            f"{cve_id}: "
            "Ubuntu security vulnerability"
        ),
        description=(
            description
            or None
        ),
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
        source_url=(
            "https://ubuntu.com/security/"
            f"{cve_id}"
        ),
        source_type="api",
        source_data={
            "ubuntu_priority": priority,
            "ubuntu_status": cve.get("status"),
            "cvss_version": cvss_version,
            "notices_ids": cve.get("notices_ids", []),
            "package_release_statuses": exact_statuses,
        },
        collected_at=datetime.now(
            timezone.utc
        ),
    )


# Ubuntu CVE API paging (see UbuntuCollector._fetch_cve_page): attempts
# per page, and the waits between them (the last one repeats). About 4
# minutes of waiting per page before giving up.
PAGE_ATTEMPTS = 8
PAGE_RETRY_WAITS = (5.0, 10.0, 20.0, 40.0, 60.0)


class UbuntuCollector(BaseCollector):
    vendor = "Ubuntu"

    FEED_URL = (
        "https://ubuntu.com/security/notices/rss.xml"
    )

    VEX_ARCHIVE_URL = (
        "https://security-metadata.canonical.com/"
        "vex/vex-all.tar.xz"
    )
    CVE_API_URL = (
        "https://ubuntu.com/security/cves.json"
    )

    def __init__(
        self,
        *,
        lookback_days: int = 2,
    ) -> None:
        super().__init__()

        if lookback_days < 1:
            raise ValueError(
                "lookback_days must be at least 1"
            )

        self.lookback_days = lookback_days


    def fetch(
        self,
    ) -> list[AdvisoryRecord]:
        self.issues.clear()
        self.incomplete = False

        records: list[AdvisoryRecord] = []
        seen_cve_ids: set[str] = set()

        today = datetime.now(
            timezone.utc
        ).date()

        cutoff_date = (
            today
            - timedelta(
                days=self.lookback_days
            )
        )

        offset = 0
        limit = 20

        try:
            while True:
                payload = self._fetch_cve_page(offset, limit)

                cves = payload.get(
                    "cves",
                    [],
                )

                if not cves:
                    break

                all_before_cutoff = True
                for cve in cves:
                    cve_id = str(
                        cve.get("id")
                        or ""
                    ).strip()

                    published_at = (
                        _parse_ubuntu_api_datetime(
                            cve.get("published")
                        )
                    )

                    if published_at is None:
                        self.add_issue(
                            item_id=(
                                cve_id
                                or None
                            ),
                            message=(
                                "Ubuntu CVE has no "
                                "valid publication date."
                            ),
                        )
                        continue

                    if (
                        published_at.date()
                        < cutoff_date
                    ):
                        continue

                    all_before_cutoff = False

                    if not cve_id.startswith(
                        "CVE-"
                    ):
                        self.add_issue(
                            item_id=None,
                            message=(
                                "Ubuntu API returned "
                                "an invalid CVE ID."
                            ),
                        )
                        continue

                    if cve_id in seen_cve_ids:
                        continue

                    seen_cve_ids.add(
                        cve_id
                    )

                    try:
                        record = _api_cve_to_record(
                            cve
                        )

                    except Exception as exc:
                        self.add_issue(
                            item_id=cve_id,
                            message=(
                                "Could not normalize "
                                "Ubuntu CVE: "
                                f"{exc}"
                            ),
                        )
                        continue

                    records.append(
                        record
                    )

                if all_before_cutoff:
                    break

                if len(cves) < limit:
                    break

                offset += limit

        except (
            httpx.HTTPError,
            ValueError,
        ) as exc:
            # The window wasn't read to its end: every CVE past this
            # offset (older ones) is missing. Keep what was gathered --
            # losing hundreds of fetched records to one bad page is worse
            # -- but say the run is incomplete, so it isn't mistaken for
            # an ordinary partial run (the scheduler fails it).
            self.incomplete = True
            self.add_issue(
                item_id=None,
                message=(
                    "Ubuntu CVE API discovery "
                    f"stopped at offset {offset} after "
                    f"{PAGE_ATTEMPTS} attempts, keeping "
                    f"{len(records)} CVEs already "
                    "fetched; older CVEs in the window "
                    f"were NOT collected: {exc}"
                ),
            )
            return records

        return records

    @staticmethod
    def _fetch_cve_page(offset: int, limit: int) -> dict:
        """Fetch one page of Ubuntu's CVE API, retrying transient
        failures -- this endpoint returns 504s (and other 5xx) at
        random, at any offset (seen live: 200, 200, 504, 200 for
        offsets 980..1500), and a page can take up to ~50s. A failed
        page is retried at the same offset with growing waits, so the
        walk continues where it was instead of stopping early."""
        last_exc: Exception | None = None

        for attempt in range(PAGE_ATTEMPTS):
            if attempt > 0:
                wait = PAGE_RETRY_WAITS[
                    min(attempt, len(PAGE_RETRY_WAITS)) - 1
                ]
                print(
                    f"  Ubuntu API offset {offset}: attempt "
                    f"{attempt}/{PAGE_ATTEMPTS} failed "
                    f"({last_exc}), retrying in {wait:.0f}s",
                    flush=True,
                )
                time.sleep(wait)

            try:
                response = httpx.get(
                    UbuntuCollector.CVE_API_URL,
                    params={
                        "limit": limit,
                        "offset": offset,
                        "order": "newest",
                    },
                    follow_redirects=True,
                    timeout=60.0,
                )
                response.raise_for_status()
                return response.json()
            except (httpx.HTTPError, ValueError) as exc:
                last_exc = exc

        raise last_exc

    def _iter_vex_documents(
        self,
    ) -> Iterator[dict]:
        fd, path = tempfile.mkstemp(
            suffix=".tar.xz"
        )
        os.close(fd)

        try:
            with httpx.stream(
                "GET",
                self.VEX_ARCHIVE_URL,
                follow_redirects=True,
                timeout=120.0,
            ) as response:
                response.raise_for_status()

                with open(path, "wb") as file:
                    for chunk in response.iter_bytes():
                        file.write(chunk)

            with tarfile.open(
                path,
                mode="r:xz",
            ) as archive:
                for member in archive:
                    if not (
                        member.isfile()
                        and member.name.startswith(
                            "vex/usn/"
                        )
                        and member.name.endswith(
                            ".json"
                        )
                    ):
                        continue

                    try:
                        extracted = archive.extractfile(
                            member
                        )

                        if extracted is None:
                            raise ValueError(
                                "Could not extract file"
                            )

                        yield json.load(extracted)

                    except (
                        json.JSONDecodeError,
                        UnicodeDecodeError,
                        ValueError,
                    ) as exc:
                        self.add_issue(
                            item_id=member.name,
                            message=(
                                "Could not parse VEX "
                                f"document: {exc}"
                            ),
                        )

        finally:
            if os.path.exists(path):
                os.remove(path)


    def _iter_cve_documents(
        self,
        *,
        year: int | None = None,
    ) -> Iterator[dict]:
        fd, path = tempfile.mkstemp(
            suffix=".tar.xz"
        )
        os.close(fd)

        if year is None:
            cve_prefix = "vex/cve/"
        else:
            cve_prefix = (
                f"vex/cve/{year}/"
            )

        try:
            with httpx.stream(
                "GET",
                self.VEX_ARCHIVE_URL,
                follow_redirects=True,
                timeout=120.0,
            ) as response:
                response.raise_for_status()

                with open(path, "wb") as file:
                    for chunk in response.iter_bytes():
                        file.write(chunk)

            with tarfile.open(
                path,
                mode="r:xz",
            ) as archive:
                for member in archive:
                    if not (
                        member.isfile()
                        and member.name.startswith(
                            cve_prefix
                        )
                        and member.name.endswith(
                            ".json"
                        )
                    ):
                        continue

                    try:
                        extracted = archive.extractfile(
                            member
                        )

                        if extracted is None:
                            raise ValueError(
                                "Could not extract file"
                            )

                        yield json.load(extracted)

                    except (
                        json.JSONDecodeError,
                        UnicodeDecodeError,
                        ValueError,
                    ) as exc:
                        self.add_issue(
                            item_id=member.name,
                            message=(
                                "Could not parse Ubuntu "
                                f"CVE VEX document: {exc}"
                            ),
                        )

        finally:
            if os.path.exists(path):
                os.remove(path)
