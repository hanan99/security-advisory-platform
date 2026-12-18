"""
Rubrik security vulnerabilities collector (OpenCVE-backed; each CVE's
publish date -- and a missing description -- from NVD, else cve.org)
"""

from datetime import datetime, timedelta, timezone
import time
import httpx
from bs4 import BeautifulSoup
import re

from app.collectors import nvd
from app.collectors.opencve import parse_list_page
from app.collectors.base import BaseCollector, default_window_start
from app.models.advisory import (
    AdvisoryRecord,
    ProductImpact,
    CVEImpact,
)

# NVD requests go through app.collectors.nvd: paced (6.5 s without an
# API key, 1 s with one -- without pacing NVD can answer with no data,
# silently making a real CVE look dateless) and retried.
# NVD doesn't answer some CVEs at all (CVE-2022-30984 and CVE-2024-36068,
# 11.2026, every run): one try with this timeout, then cve.org.
NVD_TIMEOUT = 30.0
CVEORG_API = "https://cveawg.mitre.org/api/cve/{cve_id}"
CVEORG_TIMEOUT = 20.0
CVEORG_RETRY_TIMEOUT = 45.0


class RubrikCollector(BaseCollector):
    vendor = "Rubrik"
    OPENCVE_BASE = "https://app.opencve.io"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days
        self._nvd_down: str | None = None

    def fetch(self) -> list[AdvisoryRecord]:
        """Fetch Rubrik CVEs from OpenCVE."""
        records = []
        self.cveorg_fallback_ids: list[str] = []
        self._nvd_down = None

        now = datetime.now(timezone.utc)
        # Default: everything published or updated in the
        # last 365 days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        try:
            page = 1
            while True:
                cve_rows = self._scrape_opencve_page(page)

                if not cve_rows:
                    # OpenCVE lists every Rubrik CVE ever: an empty first
                    # page means it broke or changed, not "nothing new".
                    if page == 1:
                        self.require_items(0, "OpenCVE (vendor rubrik)")
                    break

                print(f"  Page {page}: {len(cve_rows)} CVEs")

                for row in cve_rows:
                    try:
                        record = self._parse_opencve_row(row)
                        if record is None:
                            continue

                        # OpenCVE's listing isn't necessarily sorted by
                        # the CVE's real published date, so out-of-range
                        # records are just skipped here rather than used
                        # to stop pagination early (same as Ivanti).
                        in_range = (
                            (
                                record.published_at is not None
                                and record.published_at >= cutoff
                            )
                            or (
                                record.updated_at is not None
                                and record.updated_at >= cutoff
                            )
                            or (
                                record.published_at is None
                                and record.updated_at is None
                            )
                        )

                        if in_range:
                            records.append(record)
                    except Exception as exc:
                        self.add_issue(
                            item_id=row.get("cve_id"),
                            message=f"Failed to parse: {str(exc)}",
                        )

                page += 1
                if page > 10:
                    break
        
        except Exception as exc:
            self.add_issue(item_id=None, message=f"Failed to scrape OpenCVE: {str(exc)}")

        if self.cveorg_fallback_ids:
            self.info_message = (
                "Dates from cve.org (NVD didn't answer): "
                + ", ".join(self.cveorg_fallback_ids)
            )

        return records
    
    def _scrape_opencve_page(self, page: int) -> list[dict]:
        """Scrape one page of OpenCVE Rubrik CVE listing."""
        response = httpx.get(
            f"{self.OPENCVE_BASE}/cve/",
            params={"vendor": "rubrik", "page": page},
            timeout=15.0,
            follow_redirects=True,
        )

        # OpenCVE 404s once `page` is past the last page of results --
        # that's pagination ending normally, not a real fetch failure, so
        # it isn't raised through to the caller as one (which would abort
        # the whole run and get logged as a spurious issue).
        if response.status_code == 404:
            return []

        response.raise_for_status()

        # OpenCVE's list page, either layout (app/collectors/opencve.py).
        # Only Rubrik's own products (the card names every vendor's).
        return [
            {
                "cve_id": row.cve_id,
                "url": row.url,
                "product_raw": row.products_text("rubrik"),
                "cvss": row.cvss,
                "severity": row.severity,
            }
            for row in parse_list_page(response.text)
        ]

    def _parse_opencve_row(self, row: dict) -> AdvisoryRecord | None:
        """Parse OpenCVE row and fetch details."""
        cve_id = row.get("cve_id")
        if not cve_id:
            return None
        
        detail = {}
        source_url = None
        
        # Try OpenCVE first
        if row.get("url"):
            try:
                detail = self._fetch_opencve_detail(row.get("url"))
                if detail.get("description"):
                    source_url = row.get("url")
            except Exception as exc:
                self.add_issue(
                    item_id=cve_id,
                    message=f"Failed to fetch OpenCVE detail: {str(exc)}",
                )
        
        # Always consult NVD too, regardless of whether OpenCVE already
        # gave a description: it's the only source here for the CVE's
        # real publish date (OpenCVE's own list/detail pages don't carry
        # one), and it's still used as a description fallback when
        # OpenCVE has none.
        published_at = None
        cve_detail = None
        try:
            cve_detail = self._fetch_nvd_detail(cve_id)
        except Exception as nvd_exc:
            try:
                cve_detail = self._fetch_cveorg_detail(cve_id)
                self.cveorg_fallback_ids.append(cve_id)
            except Exception as exc:
                self.add_issue(
                    item_id=cve_id,
                    message=(
                        f"Failed to fetch CVE details from NVD ({nvd_exc}) "
                        f"and cve.org ({exc})"
                    ),
                )
        if cve_detail:
            if not detail.get("description") and cve_detail.get("description"):
                detail["description"] = cve_detail["description"]
                source_url = f"https://www.cve.org/CVERecord?id={cve_id}"
            published_at = cve_detail.get("published_at")

        # Default to cve.org if still no source
        if not source_url:
            source_url = f"https://www.cve.org/CVERecord?id={cve_id}"

        # Mirror published_at into updated_at: NVD's lastModified bumps on
        # NVD's own database maintenance/reanalysis, not on Rubrik
        # revising the advisory, and there's no Rubrik-owned advisory
        # page here to source a real update date from, same reasoning as
        # the Trend Micro collector's NVD-backed records.
        updated_at = published_at

        product_names = self._parse_products(row.get("product_raw", ""))
        
        products = [
            ProductImpact(
                name=p,
                affected_versions=detail.get("versions", []),
                not_affected_versions=[],
                remediation=detail.get("remediation"),
                status="affected",
            )
            for p in product_names
        ]
        
        record = AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=detail.get("title", cve_id),
            description=detail.get("description"),
            cves=[cve_id],
            cve_details=[
                CVEImpact(
                    cve_id=cve_id,
                    cvss=row.get("cvss"),
                    severity=row.get("severity"),
                )
            ],
            cvss=row.get("cvss"),
            severity=row.get("severity"),
            products=products,
            published_at=published_at,
            updated_at=updated_at,
            source_url=source_url,
            source_data={
                "opencve_url": row.get("url"),
                "cveorg_url": f"https://www.cve.org/CVERecord?id={cve_id}",
                "source": "opencve" if source_url.startswith("https://app.opencve.io") else "cveorg",
            },
            source_type="api",
            collected_at=datetime.now(timezone.utc),
        )
        
        return record
    
    def _fetch_opencve_detail(self, url: str) -> dict:
        """Fetch CVE detail page from OpenCVE."""
        response = httpx.get(url, timeout=10.0)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, "html.parser")
        detail = {}
        
        # Extract description from cve-description-text div (not p tag)
        desc_div = soup.find("div", id="cve-description-text")
        if desc_div:
            description = desc_div.get_text(strip=True)
            if description and not description.startswith("No analysis"):
                detail["description"] = description[:500]
        
        # If no description found, return empty dict
        if not detail.get("description"):
            return detail
        
        # Try to extract title from h1 if available
        h1 = soup.find("h1")
        if h1:
            title_text = h1.get_text(strip=True)
            if ": " in title_text:
                detail["title"] = title_text.split(": ", 1)[1][:100]
            else:
                detail["title"] = title_text
        
        # Extract versions from affected systems table
        versions = []
        affected_h3 = None
        for h3 in soup.find_all("h3"):
            if "Affected" in h3.get_text():
                affected_h3 = h3
                break
        
        if affected_h3:
            next_elem = affected_h3.find_next()
            while next_elem:
                if next_elem.name == "table":
                    rows = next_elem.find_all("tr")[1:]
                    for row in rows[:20]:
                        cells = row.find_all("td")
                        if cells:
                            version = cells[0].get_text(strip=True)
                            if version and version != "N/A":
                                versions.append(version)
                    break
                next_elem = next_elem.find_next()
        
        if versions:
            detail["versions"] = versions
        
        return detail
    
    def _fetch_nvd_detail(self, cve_id: str) -> dict:
        """A CVE's description and published date from NVD (shared
        nvd_get: 429 / 5xx / dropped connections retried after 10, 30,
        60 s or Retry-After). A timeout isn't retried: NVD doesn't answer
        some CVEs at all (CVE-2022-30984, CVE-2024-36068), so the caller
        goes to cve.org at once. After an outage (retries used up) later
        CVEs don't wait for NVD again this run. Raises when NVD gave no
        answer."""
        detail = {}
        if self._nvd_down is not None:
            raise RuntimeError(f"NVD unavailable this run ({self._nvd_down})")
        time.sleep(nvd.request_gap())
        try:
            data = nvd.nvd_get(
                {"cveId": cve_id}, timeout=NVD_TIMEOUT, retry_timeouts=False
            ).json()
        except Exception as exc:
            if nvd.is_outage(exc) and not isinstance(exc, httpx.TimeoutException):
                self._nvd_down = str(exc)
            raise

        vulns = data.get("vulnerabilities", [])

        if vulns:
            cve_data = vulns[0].get("cve", {})
            descriptions = cve_data.get("descriptions", [])

            if descriptions:
                for desc in descriptions:
                    if desc.get("lang") == "en":
                        detail["description"] = desc.get("value", "")[:500]
                        break

                if not detail.get("description"):
                    detail["description"] = descriptions[0].get("value", "")[:500]

            detail["published_at"] = self._parse_nvd_datetime(
                cve_data.get("published")
            )

        return detail

    @staticmethod
    def _fetch_cveorg_detail(cve_id: str) -> dict:
        """A CVE's description and published date from its cve.org record
        (fallback when NVD doesn't answer). One retry after a timeout,
        dropped connection or 5xx."""
        url = CVEORG_API.format(cve_id=cve_id)
        response = None
        for timeout in (CVEORG_TIMEOUT, CVEORG_RETRY_TIMEOUT):
            try:
                response = httpx.get(url, timeout=timeout)
            except httpx.TransportError:
                if timeout == CVEORG_RETRY_TIMEOUT:
                    raise
                continue
            if response.status_code < 500 or timeout == CVEORG_RETRY_TIMEOUT:
                break
        response.raise_for_status()
        data = response.json()

        detail: dict = {}
        cna = (data.get("containers") or {}).get("cna") or {}
        descriptions = cna.get("descriptions") or []
        for desc in descriptions:
            if str(desc.get("lang", "")).startswith("en"):
                detail["description"] = (desc.get("value") or "")[:500]
                break
        if not detail.get("description") and descriptions:
            detail["description"] = (descriptions[0].get("value") or "")[:500]

        published = (data.get("cveMetadata") or {}).get("datePublished")
        detail["published_at"] = RubrikCollector._parse_nvd_datetime(
            published.replace("Z", "+00:00") if published else None
        )
        if detail["published_at"] is None:
            raise ValueError(f"cve.org record of {cve_id} has no published date")
        return detail

    @staticmethod
    def _parse_nvd_datetime(value: str | None) -> datetime | None:
        """Parse NVD's published timestamp, e.g. "2024-01-15T10:15:00.000"
        (no UTC offset -- NVD's API always reports in UTC)."""
        if not value:
            return None

        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None

        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)
    
    @staticmethod
    def _parse_products(product_raw: str) -> list[str]:
        """Parse comma-separated products."""
        if not product_raw:
            return []
        
        product_raw = re.sub(r"and\s+\d+\s+more", "", product_raw).strip()
        products = [p.strip() for p in product_raw.split(",")]
        
        cleaned = []
        for p in products:
            if p:
                p = re.sub(r"^[^\w]*", "", p).strip()
                p = re.sub(r"^(\d+)([A-Za-z])", r"\2", p)
                p = p.replace(r"\&", "&").replace(r"\@", "@")
                if p:
                    cleaned.append(p)
        
        return cleaned if cleaned else ["Unknown"]
