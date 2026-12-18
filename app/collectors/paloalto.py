"""
Palo Alto Networks security advisories collector

Source: the paginated advisory table at
https://security.paloaltonetworks.com/?page=N

That table (not the RSS feed) is the only source used here: the RSS feed
only ever carries the ~25 most recent items (~2.5 months), so no
`lookback_days` value could make it cover a full year. The table goes back
to 2017 and, unlike the feed, already has real Published/Updated columns,
a CVSS/severity badge, and per-product affected/unaffected version lists.
Each advisory's description and CVSS come from its own CVE JSON record
(/json/<ID>), since the table has no description column and leaves the
informational bulletins unscored.

One row is usually one CVE (`/CVE-XXXX-XXXXX`). Palo Alto also publishes
bundle bulletins (`/PAN-SA-XXXX-XXXX`, e.g. monthly Chromium updates) that
have no CVE in the table itself; for those, the individual CVE list is
pulled from the bulletin's own detail page.
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Callable

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, default_window_start
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

BASE_URL = "https://security.paloaltonetworks.com"
HTTP_TIMEOUT = 30.0
MAX_PAGES = 60  # safety cap; the full archive is ~24 pages today

CVE_PATTERN = re.compile(r'CVE-\d{4}-\d{4,}')
SEVERITY_MAP = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
}

# Normalize Palo Alto product names to our inventory
PRODUCT_NORMALIZATION = {
    "pan-os": "OS",
    "globalprotect": "GlobalProtect",
    "globalprotect app": "GlobalProtect",
}


def _normalize_product_name(name: str) -> str:
    """Map Palo Alto product mentions to our inventory."""
    name_lower = name.lower().strip()
    for key, normalized in PRODUCT_NORMALIZATION.items():
        if key in name_lower:
            return normalized
    # If not in our inventory, still capture it for discovery
    return name.strip()


def _parse_table_date(value: str) -> datetime | None:
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None


def _parse_cvss_cell(cell) -> tuple[float | None, str | None]:
    badge = cell.find("b")
    if badge is None:
        return None, None

    score = None
    try:
        score = float(badge.get_text(strip=True))
    except ValueError:
        pass

    severity = None
    for cls in badge.get("class", []):
        if cls.upper() in SEVERITY_MAP:
            severity = SEVERITY_MAP[cls.upper()]
            break

    return score, severity


def _split_versions(text: str) -> list[str]:
    text = text.replace("\xa0", " ").strip()
    if not text or text.lower().startswith("none"):
        return []
    return [part.strip() for part in text.split(",") if part.strip()]


def _parse_products(cells) -> list[ProductImpact]:
    """Zip the Versions/Affected/Unaffected columns (aligned by row)."""
    product_cell, affected_cell, unaffected_cell = cells

    def _column(cell) -> list[str]:
        wrapper = cell.find("div", class_="vflx")
        divs = wrapper.find_all("div", recursive=False) if wrapper else []
        return [d.get_text(strip=True) for d in divs]

    names = _column(product_cell)
    affected = _column(affected_cell)
    unaffected = _column(unaffected_cell)

    # Several table rows (e.g. one per PAN-OS release line: 12.2, 12.1,
    # 11.2, ...) normalize to the same product name (e.g. "OS"). They must
    # be merged here -- one AdvisoryRecord can only carry one ProductImpact
    # per name, since the DB's advisory_products table is keyed by
    # (advisory_id, product_id) and would otherwise get two rows for the
    # same pair.
    merged: dict[str, ProductImpact] = {}
    for i, raw_name in enumerate(names):
        if not raw_name:
            continue

        name = _normalize_product_name(raw_name)
        row_affected = _split_versions(affected[i]) if i < len(affected) else []
        row_unaffected = (
            _split_versions(unaffected[i]) if i < len(unaffected) else []
        )

        existing = merged.get(name)
        if existing is None:
            merged[name] = ProductImpact(
                name=name,
                affected_versions=row_affected,
                not_affected_versions=row_unaffected,
                remediation=None,
                status="affected",
            )
        else:
            merged[name] = ProductImpact(
                name=name,
                affected_versions=sorted(
                    set(existing.affected_versions) | set(row_affected)
                ),
                not_affected_versions=sorted(
                    set(existing.not_affected_versions) | set(row_unaffected)
                ),
                remediation=existing.remediation,
                status=existing.status,
            )

    # Some release lines are listed in the table purely for context, with
    # no affected version for this particular CVE (e.g. "Cloud NGFW" shows
    # up with a blank Affected column). Keeping those as impacted products
    # would make "filter by product" return advisories that don't actually
    # affect that product, so only genuinely affected products are kept.
    return [
        product
        for name in sorted(merged)
        if (product := merged[name]).affected_versions
    ]


def _parse_row(tr) -> dict | None:
    tds = tr.find_all("td")
    if len(tds) < 7:
        return None

    link = tds[1].find("a", href=True)
    if link is None:
        return None

    href = link["href"]
    match = re.match(r"^/((?:CVE|PAN-SA)-[A-Za-z0-9-]+)$", href)
    if not match:
        return None

    advisory_id = match.group(1)

    # The link text is "<ID>\n<title>" on separate lines.
    full_text = link.get_text("\n", strip=True)
    title = full_text.split("\n", 1)[1].strip() if "\n" in full_text else full_text

    cvss, severity = _parse_cvss_cell(tds[0])
    products = _parse_products(tds[2:5])
    published_at = _parse_table_date(tds[5].get_text(strip=True))
    updated_at = _parse_table_date(tds[6].get_text(strip=True))

    return {
        "advisory_id": advisory_id,
        "title": title,
        "href": href,
        "cvss": cvss,
        "severity": severity,
        "products": products,
        "published_at": published_at,
        "updated_at": updated_at,
    }


def _severity_from_cvss(score: float | None) -> str | None:
    """Standard CVSS v3/v4 qualitative rating for a base score."""
    if score is None:
        return None
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "None"


def _rating(raw, score: float | None) -> str | None:
    raw = str(raw or "").strip().upper()
    return SEVERITY_MAP.get(raw) or ("None" if raw == "NONE" else None) or _severity_from_cvss(score)


def score_from_metrics(metrics: list) -> dict:
    """The score and severity Palo Alto's advisory page shows ("Severity
    X · LEVEL"): the CVSS v4.0 threat score (CVSS-BT, base + Exploit
    Maturity) when present, else the v4.0 base score, else v3.1 / v3.0.
    The base score is kept beside it (cvss_base / severity_base).

        {"cvss", "severity", "cvss_base", "severity_base"} (None if unscored)
    """
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
        for metric in metrics or []:
            data = (metric or {}).get(key)
            if not data or data.get("baseScore") is None:
                continue
            base = float(data["baseScore"])
            base_severity = _rating(data.get("baseSeverity"), base)
            threat = data.get("threatScore") if key == "cvssV4_0" else None
            if threat is None:
                return {"cvss": base, "severity": base_severity,
                        "cvss_base": base, "severity_base": base_severity}
            threat = float(threat)
            return {"cvss": threat, "severity": _rating(data.get("threatSeverity"), threat),
                    "cvss_base": base, "severity_base": base_severity}
    return {"cvss": None, "severity": None, "cvss_base": None, "severity_base": None}


def _fetch_advisory_details(
    get: Callable[[str], httpx.Response], advisory_id: str
) -> dict:
    """Description and CVSS from the advisory's own CVE JSON record
    (/json/<ID>), which the listing table doesn't carry. The score is the
    one the advisory page shows (score_from_metrics: v4.0 threat score,
    else base). Its "Informational Bulletin" PAN-SAs are scored 0.0 / NONE
    there (the listed OSS CVEs aren't exploitable in its products).
    A record that can't be fetched or read: {"error": why}."""
    try:
        resp = get(f"{BASE_URL}/json/{advisory_id}")
        cna = (resp.json().get("containers") or {}).get("cna") or {}
    except Exception as exc:
        return {"error": str(exc) or type(exc).__name__}

    descriptions = cna.get("descriptions") or []
    description = next(
        (
            d.get("value")
            for d in descriptions
            if str(d.get("lang", "")).startswith("en") and d.get("value")
        ),
        None,
    ) or next((d.get("value") for d in descriptions if d.get("value")), None)

    return {
        "description": description.strip() if description else None,
        **score_from_metrics(cna.get("metrics") or []),
    }


def _fetch_bundle_cves(get: Callable[[str], httpx.Response], href: str) -> list[str]:
    """PAN-SA bulletins list no CVE in the table; pull them from its page.
    Raises when the page can't be fetched."""
    resp = get(f"{BASE_URL}{href}")
    return sorted(set(CVE_PATTERN.findall(resp.text)))


class PaloAltoCollector(BaseCollector):
    vendor = "Palo Alto Networks"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days

    def fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        self.incomplete = False
        records: list[AdvisoryRecord] = []

        now = datetime.now(timezone.utc)
        # Default: everything published in the last 365
        # days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )
        collected_at = now

        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
        }

        with httpx.Client(timeout=HTTP_TIMEOUT, headers=headers) as client:
            def get(url: str, **kwargs) -> httpx.Response:
                return self.http_get(client, url, **kwargs)

            for page in range(1, MAX_PAGES + 1):
                try:
                    resp = get(f"{BASE_URL}/", params={"page": page})
                except Exception as exc:
                    # Every later page is unread: an old advisory updated
                    # in the window can be on any of them.
                    self.incomplete = True
                    self.add_issue(
                        item_id=f"page_{page}",
                        message=f"Palo Alto listing page {page} failed, later pages not read: {exc}",
                    )
                    break

                soup = BeautifulSoup(resp.text, "html.parser")
                rows = [
                    row
                    for tr in soup.find_all("tr")
                    if (row := _parse_row(tr)) is not None
                ]

                if not rows:
                    # Page 1 empty: the table broke or changed (the
                    # archive goes back to 2017), never "nothing new".
                    if page == 1:
                        self.require_items(0, "Palo Alto advisory table")
                    break

                for row in rows:
                    # In scope if published OR updated within the
                    # window (not just published) -- an older advisory
                    # actively revised this year is still current, not
                    # stale. The table is sorted by Published date, so
                    # an old-but-recently-updated row can appear on any
                    # page; there is no early pagination stop here, only
                    # the natural end of the (relatively small) archive.
                    in_range = (
                        (
                            row["published_at"] is not None
                            and row["published_at"] >= cutoff
                        )
                        or (
                            row["updated_at"] is not None
                            and row["updated_at"] >= cutoff
                        )
                        or (
                            row["published_at"] is None
                            and row["updated_at"] is None
                        )
                    )

                    if not in_range:
                        continue

                    advisory_id = row["advisory_id"]

                    if advisory_id.startswith("CVE-"):
                        cves = [advisory_id]
                    else:
                        try:
                            cves = _fetch_bundle_cves(get, row["href"])
                            problem = "no CVE on the page"
                        except Exception as exc:
                            cves, problem = [], f"page not read: {exc}"
                        if not cves:
                            self.add_issue(
                                item_id=advisory_id,
                                message=(
                                    "Could not extract bundled CVEs from "
                                    f"{row['href']} ({problem})"
                                ),
                            )

                    details = _fetch_advisory_details(get, advisory_id)
                    if details.get("error"):
                        # Saved with the table's score (the same CVSS-BT)
                        # and no description; the next run fills them in.
                        self.add_issue(
                            item_id=advisory_id,
                            message=(
                                f"JSON record not read ({details['error']}): "
                                "table score used, no description or base score"
                            ),
                        )
                    elif not details.get("description"):
                        self.add_issue(
                            item_id=advisory_id,
                            message="No description in the advisory's JSON record",
                        )

                    # The JSON record's score (the one the page shows: the
                    # v4.0 threat score, else base) wins; the table badge
                    # (the same CVSS-BT score) is the fallback; a score
                    # without a rating gets the standard rating for that
                    # score. A bundle's CVEs share its score.
                    cvss = (
                        details["cvss"]
                        if details.get("cvss") is not None
                        else row["cvss"]
                    )
                    severity = (
                        details.get("severity")
                        or row["severity"]
                        or _severity_from_cvss(cvss)
                    )

                    cve_details = [
                        CVEImpact(
                            cve_id=cve_id,
                            cvss=cvss,
                            severity=severity,
                        )
                        for cve_id in cves
                    ]

                    records.append(
                        AdvisoryRecord(
                            vendor=self.vendor,
                            advisory_id=advisory_id,
                            title=row["title"],
                            description=details.get("description"),
                            cves=cves,
                            cve_details=cve_details,
                            products=row["products"],
                            cvss=cvss,
                            severity=severity,
                            published_at=row["published_at"],
                            # Mirror published_at when the table's "Updated"
                            # column is blank, same as the other collectors
                            # do without a real update date to offer.
                            updated_at=row["updated_at"] or row["published_at"],
                            source_url=f"{BASE_URL}{row['href']}",  # type: ignore[arg-type]
                            source_type="html",
                            # cvss is what Palo Alto's page shows (CVSS-BT,
                            # base + threat); the CVSS-B base score is kept
                            # here and shown beside it ("Base 8.2"). The
                            # table badge (cvss_bt) is the same CVSS-BT.
                            source_data={
                                "title": row["title"],
                                "cvss_bt": row["cvss"],
                                "severity_bt": row["severity"],
                                "cvss_base": details.get("cvss_base"),
                                "severity_base": details.get("severity_base"),
                            },
                            collected_at=collected_at,
                        )
                    )
            else:
                # MAX_PAGES read and the table still went on.
                self.incomplete = True
                self.add_issue(
                    item_id=None,
                    message=f"Palo Alto table has more than {MAX_PAGES} pages: later pages not read",
                )

        return records
