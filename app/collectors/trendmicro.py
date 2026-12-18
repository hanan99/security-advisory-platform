from datetime import datetime, timedelta, timezone
from typing import Any
import json
import re
import time
import httpx
from bs4 import BeautifulSoup

from app.collectors.opencve import parse_list_page
from app.collectors.base import BaseCollector
from app.collectors.cvss import best_nvd_cvss
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
    Severity,
)

OPENCVE_BASE_URL = "https://app.opencve.io/cve/"
HTTP_TIMEOUT = 30.0
DEFAULT_LOOKBACK_DAYS = 365
CVE_IN_TEXT = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
MAX_OPENCVE_PAGES = 40  # safety cap; ~29 pages covers the full vendor listing today
DETAIL_REQUEST_INTERVAL = 0.3
# OpenCVE detail pages: retries after a dropped connection ("Server
# disconnected without sending a response", 19.10), a timeout, rate
# limiting (429, honouring Retry-After up to the cap) or a 5xx -- the
# waits between attempts, about 2 minutes in all.
DETAIL_RETRY_WAITS = (5.0, 15.0, 30.0, 60.0)
DETAIL_RETRY_STATUSES = {429, 500, 502, 503, 504}
DETAIL_RETRY_AFTER_CAP = 120.0


def _parse_iso_datetime(date_str: str | None) -> datetime | None:
    if not date_str:
        return None
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _parse_date_str(date_str: str | None) -> datetime | None:
    if not date_str:
        return None
    try:
        clean = date_str.strip()
        dt = datetime.strptime(clean, "%Y-%m-%d")
        return dt.replace(tzinfo=timezone.utc)
    except Exception:
        return _parse_iso_datetime(date_str)


def _normalize_severity(val: str | None) -> Severity | None:
    if not val:
        return None
    val_upper = val.upper()
    if "CRIT" in val_upper:
        return "Critical"
    if "HIGH" in val_upper:
        return "High"
    if "MED" in val_upper:
        return "Medium"
    if "LOW" in val_upper:
        return "Low"
    return "None"


# Trend Micro's product lines (current "Trend Vision One" portfolio plus
# the standalone products its bulletins still cover). NVD's CPE product
# codes ("apexone_op", "apexone_saas") and Trend Micro's own names
# ("TrendAI Apex One as a Service") map to the first line whose pattern
# they match, so more specific lines come first (Apex One as a Service
# before Apex One, Vision One Endpoint Security before Vision One).
PRODUCT_LINES: list[tuple[str, str]] = [
    ("Vision One Endpoint Security", r"Vision One.{0,25}Endpoint Security|^Endpoint Security$"),
    ("Vision One", r"Vision One"),
    ("Apex One as a Service", r"Apex ?One(?: as a Service| SaaS)|Apexone Saas"),
    ("Apex One", r"Apex ?One|Apexone|OfficeScan"),
    ("Apex Central", r"Apex Central|Control Manager"),
    ("Deep Security", r"Deep Security"),
    ("Cloud One", r"Cloud One|Workload Security|Conformity|File Storage Security|Container Security"),
    ("Deep Discovery", r"Deep Discovery"),
    ("TippingPoint", r"TippingPoint"),
    ("Worry-Free Business Security", r"Worry-Free|\bWFBS\b"),
    ("ServerProtect", r"ServerProtect"),
    ("InterScan Messaging Security", r"InterScan Messaging|\bIMSVA\b|\bIMSS\b"),
    ("InterScan Web Security", r"InterScan Web|\bIWSVA\b|\bIWSS\b"),
    ("ScanMail for Exchange", r"ScanMail"),
    ("Email Security", r"Email Security|Cloud App Security"),
    ("Mobile Security", r"Mobile Security"),
    ("Portable Security", r"Portable Security"),
    ("Endpoint Encryption", r"Endpoint Encryption"),
    ("Safe Lock", r"Safe ?Lock"),
    ("Policy Manager", r"Policy Manager"),
    ("Password Manager", r"Password Manager"),
    ("HouseCall", r"HouseCall"),
    ("Trend Micro Security (Home)", r"Maximum Security|Internet Security|Antivirus\+|Trend Micro Security"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]


def product_line(name: str) -> str | None:
    """The product line a CPE product code or product name belongs to,
    or None if it isn't one of Trend Micro's products."""
    cleaned = " ".join(name.replace("_", " ").split())
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        if pattern.search(cleaned):
            return line
    return None


def _product_lines(names: list[str] | set[str], description: str = "") -> list[str]:
    """Product lines for a CVE: from its product names (CPE codes or list
    labels), keeping any unrecognised name as-is; when there are none
    (NVD hasn't analysed the CVE yet), from the products its description
    names."""
    lines: list[str] = []
    for name in names:
        line = product_line(name) or " ".join(name.replace("_", " ").split()).title()
        if line not in lines:
            lines.append(line)
    if not lines:
        for line, pattern in _PRODUCT_LINE_PATTERNS:
            if pattern.search(description or "") and line not in lines:
                lines.append(line)
    return lines


def _clean_opencve_products(raw_text: str) -> list[str]:
    # Formats like '3Apex One,Apexone Op,Apexone Saas' or 'Apex One'
    cleaned = re.sub(r"^\d+", "", raw_text.strip())
    if not cleaned:
        return []
    items = [p.strip() for p in cleaned.split(",") if p.strip()]
    return items


_PRODUCT_STATUS_PRIORITY = {
    "affected": 0,
    "under_investigation": 1,
    "unknown": 2,
    "not_affected": 3,
}


def _merge_products(
    products: list[ProductImpact],
) -> list[ProductImpact]:
    merged_by_name: dict[str, ProductImpact] = {}

    for product in products:
        existing = merged_by_name.get(product.name)

        if existing is None:
            merged_by_name[product.name] = ProductImpact(
                name=product.name,
                affected_versions=list(product.affected_versions),
                not_affected_versions=list(product.not_affected_versions),
                remediation=product.remediation,
                status=product.status,
            )
            continue

        merged_by_name[product.name] = ProductImpact(
            name=product.name,
            affected_versions=sorted(
                set(existing.affected_versions) | set(product.affected_versions)
            ),
            not_affected_versions=sorted(
                set(existing.not_affected_versions)
                | set(product.not_affected_versions)
            ),
            remediation=existing.remediation or product.remediation,
            status=min(
                (existing.status, product.status),
                key=lambda s: _PRODUCT_STATUS_PRIORITY[s],
            ),
        )

    return [merged_by_name[name] for name in sorted(merged_by_name)]


def _merge_grouped_records(
    advisory_id: str,
    group: list[AdvisoryRecord],
    dated: list[AdvisoryRecord] | None = None,
) -> AdvisoryRecord:
    """One record for a bulletin's CVEs. Its dates come from `dated` (the
    CVEs published in the window; default: all), so a bulletin's older
    CVEs, listed too, don't move its date back."""
    if len(group) == 1:
        return group[0]
    dated_ids = {id(rec) for rec in (dated or group)}

    all_cve_details: dict[str, CVEImpact] = {}
    all_products: list[ProductImpact] = []
    descriptions: list[str] = []
    published_candidates: list[datetime] = []
    best_cvss: float | None = None
    best_severity: Severity | None = None
    source_url = group[0].source_url
    collected_at = group[0].collected_at
    source_data: dict[str, Any] = {}

    for rec in group:
        for detail in rec.cve_details:
            all_cve_details[detail.cve_id] = detail

        all_products.extend(rec.products)

        if rec.description and rec.description not in descriptions:
            descriptions.append(rec.description)

        if rec.published_at and id(rec) in dated_ids:
            published_candidates.append(rec.published_at)

        if rec.cvss is not None and (best_cvss is None or rec.cvss > best_cvss):
            best_cvss = rec.cvss
            best_severity = rec.severity

        if "trendmicro.com" in str(rec.source_url):
            source_url = rec.source_url

        if isinstance(rec.source_data, dict) and rec.cves:
            source_data[rec.cves[0]] = rec.source_data

        collected_at = rec.collected_at

    sorted_cves = sorted(
        {cve_id for rec in group for cve_id in rec.cves} | set(all_cve_details)
    )
    cve_details = [
        all_cve_details[cve_id]
        for cve_id in sorted_cves
        if cve_id in all_cve_details
    ]

    products = _merge_products(all_products)

    named_products = [p.name for p in products if p.name != "Trend Micro Solution"]
    if named_products:
        title = f"Trend Micro Advisory {advisory_id}: {', '.join(named_products[:3])}"
    else:
        title = f"Trend Micro Advisory: {advisory_id}"

    return AdvisoryRecord(
        vendor=group[0].vendor,
        advisory_id=advisory_id,
        title=title,
        description=" | ".join(descriptions) if descriptions else None,
        source_data=source_data or None,
        cves=sorted_cves,
        cve_details=cve_details,
        products=products,
        cvss=best_cvss,
        severity=best_severity,
        published_at=(
            min(published_candidates) if published_candidates else None
        ),
        # Mirrors published_at, same as every individual member record
        # -- see _record_from_nvd_json for why NVD's lastModified isn't
        # used here.
        updated_at=(
            min(published_candidates) if published_candidates else None
        ),
        source_url=source_url,
        source_type="html",
        collected_at=collected_at,
    )


class TrendMicroCollector(BaseCollector):
    """Collects Trend Micro advisories entirely from opencve.io.

    Two passes over opencve.io, no other data source:
      1. The vendor list page (`/cve/?vendor=trendmicro`) is scraped for
         discovery only -- it enumerates every CVE ID opencve.io has for
         this vendor (paginated).
      2. Each CVE's own detail page (`/cve/<CVE-ID>`) embeds a read-only
         "JSON object" panel mirroring the CVE's NVD record verbatim
         (published date, last-modified date, CVSS, CPE-based affected
         products, references) -- this is parsed directly for every field,
         including the true published_at/updated_at dates.

    `lookback_days` filters the final records by each CVE's real
    published date (falling back to OpenCVE's own last-modified date only
    for the rare CVE with no detail-page NVD mirror yet). The list page's
    own date column is last-modified/last-seen on OpenCVE, not a publish
    date, so discovery does not stop pagination on it -- doing so would
    risk skipping CVEs published within the window but not recently
    re-touched by OpenCVE.
    """

    vendor: str = "Trend Micro"

    def __init__(
        self,
        lookback_days: int = DEFAULT_LOOKBACK_DAYS,
        max_opencve_pages: int = MAX_OPENCVE_PAGES,
    ) -> None:
        super().__init__()
        self.lookback_days = lookback_days
        self.max_opencve_pages = max_opencve_pages
        self.detail_retry_waits = DETAIL_RETRY_WAITS

    def fetch(self) -> list[AdvisoryRecord]:
        now = datetime.now(timezone.utc)
        cutoff_date = now - timedelta(days=self.lookback_days)
        collected_at = now

        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
        }

        records_by_cve: dict[str, AdvisoryRecord] = {}

        with httpx.Client(timeout=HTTP_TIMEOUT, headers=headers) as client:
            # Discovery scans the full vendor listing (not cutoff-limited):
            # OpenCVE's list-page date column is its own last-modified
            # timestamp, not a publish date, so stopping pagination on it
            # would risk skipping CVEs that were genuinely published within
            # the lookback window but haven't been re-touched by OpenCVE
            # recently. The listing is small enough (a few hundred rows for
            # this vendor) that a full scan plus one detail-page fetch per
            # CVE is still fast; the real lookback filter happens below
            # using each CVE's true published date from its detail page.
            candidates = self._discover_candidates(client)

            for i, candidate in enumerate(candidates):
                cve_id = candidate["cve_id"]

                if i > 0:
                    time.sleep(DETAIL_REQUEST_INTERVAL)

                record = self._build_record(client, candidate, collected_at)

                if record is None:
                    continue

                records_by_cve[cve_id] = record

            # Several CVEs can resolve to the same Trend Micro bulletin
            # (advisory_id). Since advisories are persisted keyed by
            # (vendor, advisory_id), every CVE sharing a bulletin must be
            # merged into a single record here -- otherwise saving them as
            # separate per-CVE records causes each save to overwrite the
            # previous one's CVEs.
            grouped: dict[str, list[AdvisoryRecord]] = {}
            for rec in records_by_cve.values():
                grouped.setdefault(rec.advisory_id, []).append(rec)

            # The window is on published dates only (not published-OR-
            # updated like the other collectors): Trend Micro's updated_at
            # would be NVD's lastModified, which bumps on NVD's own
            # maintenance / reanalysis, not on Trend Micro revising
            # anything (e.g. CVE-2006-1380 last modified in 2026). A
            # bulletin is in the window when any of its CVEs is; it then
            # keeps EVERY CVE it lists, also older ones: those NVD maps to
            # it, and those its own page lists (KA-0022458: 13, of which 5
            # from 2025 whose NVD references name their first bulletin).
            # A CVE without a published date counts as in the window.
            def in_window(rec: AdvisoryRecord) -> bool:
                return rec.published_at is None or rec.published_at >= cutoff_date

            merged = []
            for advisory_id, group in grouped.items():
                dated = [rec for rec in group if in_window(rec)]
                if not dated:
                    continue
                group = group + self._page_only_cves(
                    client, advisory_id, group, records_by_cve, collected_at
                )
                merged.append(_merge_grouped_records(advisory_id, group, dated))
        return merged

    def _page_only_cves(
        self,
        client: httpx.Client,
        advisory_id: str,
        group: list[AdvisoryRecord],
        records_by_cve: dict[str, AdvisoryRecord],
        collected_at: datetime,
    ) -> list[AdvisoryRecord]:
        """Records for the CVEs a KA bulletin's own page lists that NVD
        doesn't map to it (its older CVEs): the CVE's record already built
        (it may belong to another bulletin too), else one from its OpenCVE
        page. Re-pointed at this bulletin. A page that can't be read is an
        issue; the bulletin is still saved with the CVEs NVD maps to it."""
        if not advisory_id.upper().startswith("KA-"):
            return []
        url = next(
            (str(rec.source_url) for rec in group if "trendmicro.com" in str(rec.source_url)),
            None,
        )
        if url is None:
            return []
        try:
            time.sleep(DETAIL_REQUEST_INTERVAL)
            page = self.http_get(client, url, follow_redirects=True).text
        except Exception as exc:
            self.add_issue(
                item_id=advisory_id,
                message=f"Bulletin page not read ({exc}): only the CVEs NVD maps to it",
            )
            return []

        have = {cve for rec in group for cve in rec.cves}
        extra: list[AdvisoryRecord] = []
        for cve_id in sorted({m.upper() for m in CVE_IN_TEXT.findall(page)} - have):
            record = records_by_cve.get(cve_id)
            if record is None:
                time.sleep(DETAIL_REQUEST_INTERVAL)
                record = self._build_record(
                    client,
                    {"cve_id": cve_id, "raw_products": "", "raw_cvss": "", "desc_text": "", "list_date": None},
                    collected_at,
                )
            if record is not None:
                extra.append(record.model_copy(update={"advisory_id": advisory_id, "source_url": url}))
        return extra

    def _discover_candidates(
        self,
        client: httpx.Client,
    ) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []

        for page in range(1, self.max_opencve_pages + 1):
            url = f"{OPENCVE_BASE_URL}?vendor=trendmicro&page={page}"
            try:
                resp = client.get(url)
                if resp.status_code != 200:
                    # 404 past the last page ends the listing; any other
                    # answer (or a 404 on page 1) is a failed read.
                    if resp.status_code != 404 or page == 1:
                        self.add_issue(
                            item_id=f"opencve_page_{page}",
                            message=f"OpenCVE list page {page} returned HTTP {resp.status_code}",
                        )
                    break

                # OpenCVE's list page, either layout (app/collectors/opencve.py).
                page_entries = 0
                for row in parse_list_page(resp.text):
                    candidates.append(
                        {
                            "cve_id": row.cve_id,
                            "raw_products": row.products_text("trendmicro"),
                            "raw_cvss": row.cvss_text,
                            "desc_text": row.description,
                            # OpenCVE's own last-modified date, not a
                            # publish date -- only a fallback for the rare
                            # CVE with no detail-page NVD mirror yet.
                            "list_date": row.updated,
                        }
                    )
                    page_entries += 1

                if page_entries == 0:
                    # OpenCVE lists every Trend Micro CVE ever: an empty
                    # first page means it broke or changed.
                    if page == 1:
                        self.require_items(0, "OpenCVE (vendor trendmicro)")
                    break

                time.sleep(0.5)

            except Exception as e:
                self.add_issue(
                    item_id=f"opencve_page_{page}",
                    message=f"Error scraping OpenCVE list page {page}: {e}",
                )
                break

        return candidates

    def _build_record(
        self,
        client: httpx.Client,
        candidate: dict[str, Any],
        collected_at: datetime,
    ) -> AdvisoryRecord | None:
        cve_id = candidate["cve_id"]

        try:
            nvd_json = self._fetch_embedded_nvd_json(client, cve_id)
        except Exception as e:
            nvd_json = None
            self.add_issue(
                item_id=cve_id,
                message=f"Error fetching OpenCVE detail page: {e}",
            )

        if nvd_json:
            return self._record_from_nvd_json(cve_id, nvd_json, collected_at)

        return self._record_from_list_row(candidate, collected_at)

    def _get_detail_page(
        self, client: httpx.Client, url: str
    ) -> httpx.Response:
        """GET an OpenCVE detail page, retrying transient failures (see
        DETAIL_RETRY_WAITS). Raises the last error when every attempt
        failed."""
        last_error: Exception | None = None
        retry_after: float | None = None

        for attempt in range(len(self.detail_retry_waits) + 1):
            if attempt > 0:
                wait = self.detail_retry_waits[attempt - 1]
                if retry_after is not None:
                    wait = max(wait, min(retry_after, DETAIL_RETRY_AFTER_CAP))
                time.sleep(wait)

            retry_after = None
            try:
                resp = client.get(url)
            except httpx.TransportError as e:
                last_error = e
                continue

            if resp.status_code in DETAIL_RETRY_STATUSES:
                last_error = httpx.HTTPStatusError(
                    f"HTTP {resp.status_code}", request=resp.request, response=resp
                )
                try:
                    retry_after = float(resp.headers.get("Retry-After", ""))
                except ValueError:
                    retry_after = None
                continue

            return resp

        raise last_error  # type: ignore[misc]

    def _fetch_embedded_nvd_json(
        self, client: httpx.Client, cve_id: str
    ) -> dict[str, Any] | None:
        resp = self._get_detail_page(client, f"{OPENCVE_BASE_URL}{cve_id}")
        if resp.status_code != 200:
            return None

        soup = BeautifulSoup(resp.text, "html.parser")
        modal = soup.find("div", id="modal-nvd-json")
        if modal is None:
            return None

        body = modal.find("div", class_="codejson")
        if body is None:
            return None

        text = body.get_text(strip=True)
        if not text:
            return None

        try:
            data = json.loads(text)
        except ValueError:
            return None

        return data if isinstance(data, dict) else None

    def _record_from_nvd_json(
        self, cve_id: str, cve: dict[str, Any], collected_at: datetime
    ) -> AdvisoryRecord:
        descriptions = cve.get("descriptions", [])
        desc_text = ""
        for d in descriptions:
            if d.get("lang") == "en":
                desc_text = d.get("value", "")
                break
        if not desc_text and descriptions:
            desc_text = descriptions[0].get("value", "")

        published_at = _parse_iso_datetime(cve.get("published"))
        # Deliberately not using NVD's lastModified for updated_at: it
        # bumps on NVD's own database maintenance/reanalysis, not on
        # Trend Micro revising the advisory, so it isn't a trustworthy
        # "this changed" signal the way it is for the other collectors
        # (whose updated_at comes from the vendor's own page). Mirror
        # published_at instead so the field is never misleadingly blank
        # or misleadingly implying a real revision.
        updated_at = published_at

        metrics = cve.get("metrics", {})
        cvss_score: float | None = None
        severity: Severity | None = None

        # The newest CVSS version across all NVD's score entries.
        cvss_score, severity, _version = best_nvd_cvss(metrics)

        source_url: str = f"https://app.opencve.io/cve/{cve_id}"
        advisory_id = cve_id

        for ref in cve.get("references", []):
            url = ref.get("url", "")
            if "trendmicro.com" in url:
                source_url = url
                match = re.search(r"/(?:solution|article)/([A-Za-z0-9_-]+)", url)
                if match:
                    advisory_id = match.group(1)
                break

        cpe_products: set[str] = set()
        for conf in cve.get("configurations", []):
            for node in conf.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    crit = match.get("criteria", "")
                    if "trendmicro" in crit.lower() or "trend_micro" in crit.lower():
                        parts = crit.split(":")
                        if len(parts) > 4:
                            # The SaaS edition is the same product code
                            # with sw_edition "saas" (e.g. apex_one:...:
                            # saas:windows), so it's kept apart from the
                            # on-premises product here.
                            edition = parts[9].lower() if len(parts) > 9 else ""
                            cpe_products.add(
                                f"{parts[4]} saas" if edition == "saas" else parts[4]
                            )

        product_names = _product_lines(sorted(cpe_products), desc_text)
        products = [ProductImpact(name=name) for name in sorted(product_names)]
        cve_impact = CVEImpact(cve_id=cve_id, cvss=cvss_score, severity=severity)

        title = f"Trend Micro Advisory: {cve_id}"
        if product_names:
            title = f"{', '.join(sorted(product_names)[:2])}: {cve_id}"

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=advisory_id,
            title=title,
            description=desc_text or None,
            source_data=cve,
            cves=[cve_id],
            cve_details=[cve_impact],
            products=products,
            cvss=cvss_score,
            severity=severity,
            published_at=published_at,
            updated_at=updated_at,
            source_url=source_url,  # type: ignore[arg-type]
            source_type="html",
            collected_at=collected_at,
        )

    def _record_from_list_row(
        self, candidate: dict[str, Any], collected_at: datetime
    ) -> AdvisoryRecord:
        # Fallback when a CVE's detail page has no embedded NVD mirror yet
        # (very recently reserved/disputed CVEs). Uses only what the list
        # row itself offered; published_at is intentionally left unknown
        # rather than guessed from OpenCVE's last-modified column.
        cve_id = candidate["cve_id"]
        raw_cvss = candidate["raw_cvss"]

        cvss_score: float | None = None
        severity: Severity | None = None
        if raw_cvss:
            score_match = re.search(r"(\d+\.\d+)", raw_cvss)
            if score_match:
                try:
                    cvss_score = float(score_match.group(1))
                except ValueError:
                    pass
            severity = _normalize_severity(raw_cvss)

        product_names = _product_lines(
            _clean_opencve_products(candidate["raw_products"]),
            candidate["desc_text"] or "",
        )

        products = [ProductImpact(name=name) for name in sorted(set(product_names))]
        cve_impact = CVEImpact(cve_id=cve_id, cvss=cvss_score, severity=severity)

        title = f"Trend Micro Advisory: {cve_id}"
        if product_names:
            title = f"{product_names[0]}: {cve_id}"

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=title,
            description=candidate["desc_text"] or None,
            # JSON-safe copy: list_date is a datetime (a JSON column
            # can't store it; on 12.10 one such row failed the whole
            # Trend Micro batch).
            source_data={
                "source": "opencve_list_fallback",
                "raw": {
                    key: (value.isoformat() if isinstance(value, datetime) else value)
                    for key, value in candidate.items()
                },
            },
            cves=[cve_id],
            cve_details=[cve_impact],
            products=products,
            cvss=cvss_score,
            severity=severity,
            published_at=None,
            # Not candidate["list_date"] (OpenCVE's own last-touched
            # timestamp) for the same reason _record_from_nvd_json
            # doesn't use NVD's lastModified: it isn't a signal that
            # Trend Micro itself revised anything.
            updated_at=None,
            source_url=f"https://app.opencve.io/cve/{cve_id}",  # type: ignore[arg-type]
            source_type="html",
            collected_at=collected_at,
        )
