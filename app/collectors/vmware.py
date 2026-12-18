from typing import Any, Callable, NamedTuple
from bs4 import BeautifulSoup
import httpx
import json
import re
import time
from app.collectors import nvd
from app.collectors.base import BaseCollector, default_window_start
from app.collectors.cvss import vendor_word
from app.collectors.vmware_cert import SEVERITY_ORDER, fetch_cert_alerts
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)
from datetime import (
    datetime,
    timedelta,
    timezone,
)

BROADCOM_LIST_URL = "https://support.broadcom.com/web/ecx/security-advisory/-/securityadvisory/getSecurityAdvisoryList"
VMWARE_SEGMENT = "VC"
HTTP_TIMEOUT = 30.0
PAGE_SIZE = 100

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
VMSA_PATTERN = re.compile(r"^(VMSA-\d{4}-\d{4})(?:\.\d+)?$", re.IGNORECASE)

def _parse_broadcom_published(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.strptime(value.strip(), "%d %B %Y")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)

def _parse_broadcom_updated(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip()
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)

def _summary_activity_date(summary: dict[str, Any]) -> datetime | None:
    dates = [date for date in (_parse_broadcom_published(summary.get("published")), _parse_broadcom_updated(summary.get("updated"))) if date is not None]
    if not dates:
        return None
    return max(dates)

def _extract_cves(value: str) -> list[str]:
    return sorted({match.upper() for match in CVE_PATTERN.findall(value or "")})

def _parse_iso_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.strptime(value.strip(), "%Y-%m-%d")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)

def _parse_cvss(value: str | None) -> float | None:
    if not value:
        return None
    try:
        score = float(value.strip())
    except ValueError:
        return None
    if 0 <= score <= 10:
        return score
    return None

def _normalize_severity(severity: str | None, cvss: float | None) -> str | None:
    if cvss is not None:
        if cvss >= 9:
            return "Critical"
        if cvss >= 7:
            return "High"
        if cvss >= 4:
            return "Medium"
        if cvss > 0:
            return "Low"
        return "None"
    if not severity:
        return None
    normalized = severity.strip().lower()
    mapping = {"critical": "Critical", "important": "High", "high": "High", "moderate": "Medium", "medium": "Medium", "low": "Low", "informational": "None", "info": "None", "none": "None"}
    return mapping.get(normalized)

def _stable_vmware_advisory_id(advisory_id: str) -> str:
    advisory_id = advisory_id.strip()
    match = VMSA_PATTERN.fullmatch(advisory_id)
    if not match:
        raise ValueError(f"Invalid VMware advisory ID: {advisory_id}")
    return match.group(1).upper()

def _split_vmware_products(value: str) -> list[str]:
    return [product.strip() for product in value.split(",") if product.strip()]

def _max_cvss_from_range(value: str | None) -> float | None:
    if not value:
        return None
    scores = re.findall(r"\d+(?:\.\d+)?", value)
    parsed_scores = [float(score) for score in scores if 0 <= float(score) <= 10]
    if not parsed_scores:
        return None
    return max(parsed_scores)

def _clean_text(value: str) -> str:
    return " ".join(value.replace("\xa0", " ").split())

# VMware's (Broadcom's) product lines. The existing names are kept, except
# "VMware ESX", which is now "VMware ESXi" (Broadcom calls it ESX again
# since VCF 9, so both match). Cells often name several products at once
# ("VMware Cloud Foundation, VMware vSphere Foundation", "Cloud Foundation
# (vCenter Server)"), so every line found in a cell counts -- except where
# a more specific line already claimed that text (VCF Operations before
# VMware Cloud Foundation, Avi before NSX, vSphere Foundation before vSphere).
PRODUCT_LINES: list[tuple[str, str]] = [
    ("VMware ESXi", r"\bESXi?\b"),
    ("VMware vCenter", r"vCenter"),
    ("VMware Tools", r"VMware Tools"),
    ("VMware Aria Operations for Logs", r"Operations for Logs|Log Insight"),
    ("VMware Aria Operations for Networks", r"Operations for Networks|Network Insight"),
    ("VMware Aria Operations (VCF Operations)", r"Aria Operations|Cloud Foundation Operations|VCF Operations|vRealize Operations"),
    ("VMware Aria Automation (VCF Automation)", r"Aria Automation|Cloud Foundation Automation|VCF Automation|vRealize Automation"),
    ("VMware Cloud Foundation", r"Cloud Foundation|\bVCF\b"),
    ("VMware vSphere Foundation", r"vSphere Foundation|\bVVF\b"),
    ("VMware vSphere", r"\bvSphere\b"),
    ("VMware vSAN", r"\bvSAN\b"),
    ("VMware Avi Load Balancer", r"\bAvi\b|Advanced Load Balancer"),
    ("VMware NSX", r"\bNSX\b"),
    ("VMware HCX", r"\bHCX\b"),
    ("VMware Live Recovery (Site Recovery Manager)", r"Live Recovery|Site Recovery|\bSRM\b|vSphere Replication"),
    ("VMware Cloud Director", r"Cloud Director"),
    ("VMware Tanzu", r"Tanzu|\bSpring\b"),
    ("VMware SD-WAN (VeloCloud)", r"SD-WAN|VeloCloud"),
    ("VMware Workstation", r"Workstation"),
    ("VMware Fusion", r"\bFusion\b"),
    ("VMware Telco Cloud Platform", r"Telco Cloud Platform"),
    ("VMware Telco Cloud Infrastructure", r"Telco Cloud Infrastructure"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]


def product_lines_in(text: str) -> list[str]:
    """Every product line named in text, in PRODUCT_LINES order, skipping
    a match that overlaps text a more specific line already claimed."""
    claimed: list[tuple[int, int]] = []
    found: list[str] = []
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        for match in pattern.finditer(text or ""):
            span = match.span()
            if any(span[0] < end and start < span[1] for start, end in claimed):
                continue
            claimed.append(span)
            if line not in found:
                found.append(line)
    return found


def _row_cvss_by_cve(row: dict[str, str]) -> dict[str, float | None]:
    """A matrix row's CVSS per CVE. The CVSSv3 cell lists one score per
    CVE in the CVE cell's order ("8.1 , 8.0 , 6.2"); a single score
    applies to every CVE in the row."""
    cves = _extract_cves(row.get("CVE", ""))
    scores = [
        float(score)
        for score in re.findall(r"\d+(?:\.\d+)?", row.get("CVSSv3", ""))
        if 0 <= float(score) <= 10
    ]
    if len(scores) == len(cves):
        return dict(zip(cves, scores))
    if len(scores) == 1:
        return {cve: scores[0] for cve in cves}
    return {cve: (max(scores) if scores else None) for cve in cves}


class VMwareDiscoveryError(RuntimeError):
    """Raised when Broadcom advisory discovery fails."""

class VMwareBlockedError(VMwareDiscoveryError):
    """Broadcom's bot protection (Cloudflare "Just a moment...") refused
    the request."""

def _build_list_payload(page_number: int, page_size: int = PAGE_SIZE) -> dict[str, Any]:
    return {"pageNumber": page_number, "pageSize": page_size, "searchVal": "", "segment": VMWARE_SEGMENT, "sortInfo": {"column": "", "order": ""}}

def fetch_vmware_summary_page(*, page_number: int, page_size: int = PAGE_SIZE) -> dict[str, Any]:
    payload = _build_list_payload(page_number=page_number, page_size=page_size)
    try:
        response = httpx.post(BROADCOM_LIST_URL, headers={"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "Security-Advisory-Monitor/0.1"}, json=payload, timeout=HTTP_TIMEOUT, follow_redirects=True)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise VMwareDiscoveryError(f"Broadcom VMware API request failed: {exc}") from exc
    try:
        data = response.json()
    except ValueError as exc:
        raise VMwareDiscoveryError("Broadcom VMware API returned invalid JSON.") from exc
    return _parse_list_response(data)

def _parse_list_response(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise VMwareDiscoveryError("Unexpected Broadcom response type.")
    if data.get("success") is not True:
        raise VMwareDiscoveryError("Broadcom VMware API reported failure.")
    response_data = data.get("data")
    if not isinstance(response_data, dict):
        raise VMwareDiscoveryError("Broadcom response is missing data.")
    return response_data

def fetch_all_vmware_summaries(
    fetch_page: Callable[..., dict[str, Any]] = fetch_vmware_summary_page,
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    page_number = 0
    while True:
        data = fetch_page(page_number=page_number)
        page_items = data.get("list", [])
        if not isinstance(page_items, list):
            raise VMwareDiscoveryError("Broadcom advisory list has unexpected format.")
        summaries.extend(page_items)
        page_info = data.get("pageInfo", {})
        if not isinstance(page_info, dict):
            raise VMwareDiscoveryError("Broadcom pageInfo has unexpected format.")
        last_page = page_info.get("lastPage")
        if not isinstance(last_page, int):
            raise VMwareDiscoveryError("Broadcom response is missing lastPage.")
        if page_number >= last_page:
            break
        page_number += 1
    # Broadcom lists VMware advisories back to 2015: an empty list is a
    # broken answer, never "nothing to collect".
    if not summaries:
        raise VMwareDiscoveryError("Broadcom returned no VMware advisories.")
    return summaries

def fetch_vmware_detail_html(notification_url: str) -> str:
    try:
        response = httpx.get(notification_url, headers={"User-Agent": "Security-Advisory-Monitor/0.1"}, timeout=HTTP_TIMEOUT, follow_redirects=True)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise VMwareDiscoveryError(f"Broadcom VMware advisory detail request failed: {exc}") from exc
    return response.text

def _cell_text(cell) -> str:
    """Cell text with paragraph / line breaks kept as newlines, so a cell
    naming several products ("VMware Cloud Foundation" <p> "VMware
    vSphere Foundation") can be told apart."""
    for br in cell.find_all("br"):
        br.replace_with("\n")
    text = cell.get_text("\n")
    return "\n".join(_clean_text(line) for line in text.splitlines() if _clean_text(line))


# Response-matrix column names vary between advisories ("VMware Product"
# vs "Product", "Workarounds" vs "Workaround"); map them to one name.
_MATRIX_COLUMNS = {
    "vmware product": "VMware Product",
    "product": "VMware Product",
    "workaround": "Workarounds",
    "workarounds": "Workarounds",
}


def parse_vmware_detail(html: str) -> dict[str, Any]:
    soup = BeautifulSoup(html, "html.parser")
    tables = soup.find_all("table")
    if not tables:
        raise VMwareDiscoveryError("VMware advisory page contains no tables.")
    metadata: dict[str, str] = {}
    for row in tables[0].find_all("tr"):
        cells = row.find_all(["th", "td"])
        values = [_clean_text(cell.get_text(" ", strip=True)) for cell in cells]
        if len(values) < 2:
            continue
        key = values[0].rstrip(":").strip()
        value = values[1].strip()
        if key:
            metadata[key] = value
    response_matrix: list[dict[str, str]] = []
    for table in tables[1:]:
        rows = table.find_all("tr")
        if not rows:
            continue
        header_cells = rows[0].find_all(["th", "td"])
        headers = [_clean_text(cell.get_text(" ", strip=True)) for cell in header_cells]
        headers = [_MATRIX_COLUMNS.get(h.lower(), h) for h in headers]
        if "VMware Product" not in headers or "CVE" not in headers:
            continue
        for row in rows[1:]:
            cells = row.find_all(["th", "td"])
            values = [_cell_text(cell) for cell in cells]
            if not values or len(values) != len(headers):
                continue
            response_matrix.append(dict(zip(headers, values)))
    return {"metadata": metadata, "response_matrix": response_matrix}

def fetch_vmware_detail(notification_url: str) -> dict[str, Any]:
    html = fetch_vmware_detail_html(notification_url)
    return parse_vmware_detail(html)

def normalize_vmware_advisory(summary: dict[str, Any], detail: dict[str, Any]) -> AdvisoryRecord:
    metadata = detail["metadata"]
    matrix = detail["response_matrix"]
    revision_id = metadata.get("Advisory ID")
    if not revision_id:
        raise ValueError("VMware advisory is missing Advisory ID.")
    advisory_id = _stable_vmware_advisory_id(revision_id)
    all_cves: set[str] = set()
    all_cves.update(_extract_cves(metadata.get("CVE(s)", "")))
    all_cves.update(_extract_cves(summary.get("affectedCve", "")))
    cve_scores: dict[str, tuple[float | None, str | None]] = {}
    for row in matrix:
        row_cves = _extract_cves(row.get("CVE", ""))
        all_cves.update(row_cves)
        row_scores = _row_cvss_by_cve(row)
        vendor_severity = (row.get("Severity") or "").split("\n")[0] or None
        for cve_id in row_cves:
            score = row_scores.get(cve_id)
            existing = cve_scores.get(cve_id)
            if existing is None or (score is not None and (existing[0] is None or score > existing[0])):
                cve_scores[cve_id] = (score, vendor_severity)
    cve_details = []
    for cve_id in sorted(all_cves):
        score, vendor_severity = cve_scores.get(cve_id, (None, None))
        cve_details.append(CVEImpact(cve_id=cve_id, cvss=score, severity=vendor_severity))
    scored_values = [detail.cvss for detail in cve_details if detail.cvss is not None]
    if scored_values:
        advisory_cvss = max(scored_values)
    else:
        advisory_cvss = _max_cvss_from_range(metadata.get("CVSSv3 Range"))
    advisory_severity = _normalize_severity(metadata.get("Advisory Severity"), advisory_cvss)
    product_versions: dict[str, set[str]] = {}
    product_remediations: dict[str, set[str]] = {}
    for row in matrix:
        # The row's product(s) plus its Component -- what's actually
        # affected inside a platform (e.g. Aria Operations within
        # VMware Cloud Foundation) -- each mapped to a product line.
        component = " ".join(row.get("Component", "").split())
        product_names = product_lines_in(row.get("VMware Product", ""))
        if component.lower() not in ("", "n/a"):
            product_names += [
                line for line in product_lines_in(component)
                if line not in product_names
            ]
        if not product_names:
            product_names = _split_vmware_products(
                " ".join(row.get("VMware Product", "").split())
            )
        if not product_names:
            continue
        version = " ".join(row.get("Version", "").split())
        fixed_version = " ".join(row.get("Fixed Version", "").split())
        workaround = " ".join(row.get("Workarounds", "").split())
        if component and component.lower() != "n/a" and version:
            affected_version = f"{component}: {version}"
        else:
            affected_version = version
        remediation_parts = []
        if fixed_version:
            remediation_parts.append(f"Fixed version: {fixed_version}")
        if workaround and workaround.lower() not in {"none", "n/a"}:
            remediation_parts.append(f"Workaround: {workaround}")
        remediation = " | ".join(remediation_parts) if remediation_parts else None
        for product_name in product_names:
            product_versions.setdefault(product_name, set())
            product_remediations.setdefault(product_name, set())
            if affected_version:
                product_versions[product_name].add(affected_version)
            if remediation:
                product_remediations[product_name].add(remediation)
    products = []
    for product_name in sorted(product_versions):
        remediations = sorted(product_remediations.get(product_name, set()))
        products.append(ProductImpact(name=product_name, affected_versions=sorted(product_versions[product_name]), not_affected_versions=[], remediation="\n".join(remediations) if remediations else None, status="affected"))
    notification_url = summary.get("notificationUrl")
    if not notification_url:
        raise ValueError("VMware summary is missing notificationUrl.")
    title = metadata.get("Synopsis") or summary.get("title") or advisory_id
    published_at = _parse_iso_date(metadata.get("Issue date"))
    # Mirror published_at when the advisory page has no "Updated on" row
    # of its own, same as the other collectors do without a real update
    # date to offer.
    updated_at = _parse_iso_date(metadata.get("Updated on")) or published_at
    return AdvisoryRecord(vendor="VMware", advisory_id=advisory_id, title=title, description=metadata.get("Synopsis"), cves=sorted(all_cves), cve_details=cve_details, products=products, cvss=advisory_cvss, severity=advisory_severity, published_at=published_at, updated_at=updated_at, source_url=notification_url, source_type="html", source_data={"notification_id": summary.get("notificationId"), "document_id": summary.get("documentId"), "revision_id": revision_id, "list_summary": summary, "metadata": metadata, "response_matrix": matrix, "vendor_severity": vendor_word(metadata.get("Advisory Severity"))}, collected_at=datetime.now(timezone.utc))

# Since 17.10.2026 support.broadcom.com answers every non-browser request
# (the list API and the advisory pages, with or without browser-like
# headers) with a Cloudflare "Just a moment..." challenge, 403. Plain
# HTTP is still tried first; then a headless browser, which reads the
# list through the page's own API from inside the page (same origin, the
# challenge's cookies) and loads each advisory page. On 19.10 the
# challenge didn't clear for headless Chromium either, so the NVD
# fallback below is what runs while the block lasts.
#
# No asset cache as for Citrix: support.broadcom.com is a Liferay site
# whose JavaScript/CSS URLs carry query strings (?t=..., combo URLs), not
# content hashes, so there is nothing a cache could key on safely.
BROADCOM_ADVISORY_PAGE_URL = "https://support.broadcom.com/web/ecx/security-advisory?segment=VC"
BROWSER_PAGE_TIMEOUT_MS = 90 * 1000
# A challenge a real browser passes clears itself within a few seconds.
BROWSER_CHALLENGE_WAIT_MS = 30 * 1000
# Between the browser's requests to Broadcom.
BROWSER_REQUEST_PAUSE_MS = 2000

_CHALLENGE_TITLE_JS = "() => !/just a moment|attention required/i.test(document.title)"

_LIST_FETCH_JS = """async ([url, payload]) => {
  const response = await fetch(url, {
    method: 'POST',
    credentials: 'include',
    headers: {'Accept': 'application/json', 'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  return {status: response.status, body: await response.text()};
}"""


class BroadcomBrowser:
    """A headless Chromium on the Broadcom advisory list page. Raises
    VMwareBlockedError when the bot protection doesn't let it through."""

    def __init__(
        self,
        *,
        page_url: str = BROADCOM_ADVISORY_PAGE_URL,
        list_url: str = BROADCOM_LIST_URL,
        challenge_wait_ms: int = BROWSER_CHALLENGE_WAIT_MS,
        pause_ms: int = BROWSER_REQUEST_PAUSE_MS,
    ) -> None:
        self.page_url = page_url
        self.list_url = list_url
        self.challenge_wait_ms = challenge_wait_ms
        self.pause_ms = pause_ms
        self._playwright = None
        self._browser = None
        self.page = None

    def __enter__(self) -> "BroadcomBrowser":
        from playwright.sync_api import sync_playwright

        try:
            self._playwright = sync_playwright().start()
            self._browser = self._playwright.chromium.launch(headless=True)
            self.page = self._browser.new_page()
        except Exception as exc:
            self.__exit__(None, None, None)
            raise VMwareDiscoveryError(f"headless browser didn't start: {exc}") from exc
        try:
            self._open(self.page_url)
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *exc_info) -> None:
        if self._browser is not None:
            self._browser.close()
            self._browser = None
        if self._playwright is not None:
            self._playwright.stop()
            self._playwright = None

    def _open(self, url: str) -> None:
        try:
            response = self.page.goto(url, wait_until="domcontentloaded", timeout=BROWSER_PAGE_TIMEOUT_MS)
        except Exception as exc:
            raise VMwareDiscoveryError(f"Broadcom page didn't load in the browser: {exc}") from exc
        status = response.status if response is not None else None
        try:
            self.page.wait_for_function(_CHALLENGE_TITLE_JS, timeout=self.challenge_wait_ms)
        except Exception as exc:
            raise VMwareBlockedError(
                f"Broadcom bot protection blocked the browser too (HTTP {status}, "
                f"{self.page.title()!r} after {self.challenge_wait_ms // 1000} s)"
            ) from exc
        # A challenge that cleared reloads the page; its first answer was
        # the 403. Any other error status is a real error.
        if status is not None and status >= 400 and status != 403:
            raise VMwareDiscoveryError(f"Broadcom page answered HTTP {status} in the browser.")

    def fetch_summary_page(self, *, page_number: int, page_size: int = PAGE_SIZE) -> dict[str, Any]:
        if page_number > 0:
            self.page.wait_for_timeout(self.pause_ms)
        payload = _build_list_payload(page_number=page_number, page_size=page_size)
        try:
            answer = self.page.evaluate(_LIST_FETCH_JS, [self.list_url, payload])
        except Exception as exc:
            raise VMwareDiscoveryError(f"Broadcom VMware API request failed in the browser: {exc}") from exc
        if answer["status"] == 403:
            raise VMwareBlockedError("Broadcom VMware API answered 403 in the browser.")
        if answer["status"] != 200:
            raise VMwareDiscoveryError(f"Broadcom VMware API answered HTTP {answer['status']} in the browser.")
        try:
            data = json.loads(answer["body"])
        except ValueError as exc:
            raise VMwareDiscoveryError("Broadcom VMware API returned invalid JSON.") from exc
        return _parse_list_response(data)

    def fetch_html(self, url: str) -> str:
        self.page.wait_for_timeout(self.pause_ms)
        self._open(url)
        return self.page.content()


# Fallback while Broadcom blocks automated access: the CVEs VMware's CNA
# (security@vmware.com) published, from NVD's API -- a few requests per
# run. Their references name the Broadcom advisory ("support-content-
# notification/-/external/content/security-advisories/0/<id>", the same
# notificationId the list API gives), so the CVEs are grouped back into
# one record per advisory. The VMSA ID itself isn't on NVD, so such a
# record is BROADCOM-<notificationId>, and an advisory already saved
# under its VMSA ID is skipped (the fallback has no response matrix, and
# saving it would replace the VMSA record's products and remediation).
VMWARE_CNA = "security@vmware.com"
# NVD refuses a published-date range over 120 days.
NVD_MAX_RANGE_DAYS = 119
NVD_RESULTS_PER_PAGE = 2000
# NVD requests: app.collectors.nvd (pacing, retries, optional API key).

BROADCOM_NOTIFICATION_REF = re.compile(
    r"support\.broadcom\.com/web/ecx/support-content-notification/-/external/content/security-?advisories/0/(\d+)",
    re.IGNORECASE,
)
BROADCOM_NOTIFICATION_URL = "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/{}"


def _nvd_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _nvd_get(client: httpx.Client, params: dict[str, Any], retry_waits: tuple[float, ...]) -> dict[str, Any]:
    """One NVD API page through the shared nvd_get (retried on dropped
    connections, timeouts, rate limiting 403/429 and 5xx, Retry-After;
    the API key when set)."""
    try:
        response = nvd.nvd_get(params, client=client, waits=retry_waits)
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in nvd.NVD_RETRY_STATUSES:
            raise VMwareDiscoveryError(
                f"NVD request failed after {len(retry_waits) + 1} attempts: NVD answered HTTP {status}"
            ) from exc
        raise VMwareDiscoveryError(f"NVD answered HTTP {status}") from exc
    except httpx.TransportError as exc:
        raise VMwareDiscoveryError(f"NVD request failed after {len(retry_waits) + 1} attempts: {exc}") from exc
    try:
        data = response.json()
    except ValueError as exc:
        raise VMwareDiscoveryError("NVD returned invalid JSON.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list) or not isinstance(data.get("totalResults"), int):
        raise VMwareDiscoveryError("NVD response has an unexpected format.")
    return data


def fetch_nvd_vmware_cves(
    start: datetime,
    end: datetime,
    *,
    client: httpx.Client | None = None,
    interval: float | None = None,
    retry_waits: tuple[float, ...] = nvd.NVD_RETRY_WAITS,
) -> list[dict[str, Any]]:
    """Every CVE VMware's CNA published between start and end (NVD's
    "cve" objects), in 119-day ranges, paged. interval: the pause between
    requests (default: nvd.request_gap(), shorter with an API key)."""
    if interval is None:
        interval = nvd.request_gap()
    own_client = client is None
    client = client or nvd.new_client()
    cves: list[dict[str, Any]] = []
    requests_made = 0
    try:
        range_start = start
        while range_start < end:
            range_end = min(end, range_start + timedelta(days=NVD_MAX_RANGE_DAYS))
            start_index = 0
            while True:
                if requests_made:
                    time.sleep(interval)
                data = _nvd_get(client, {
                    "sourceIdentifier": VMWARE_CNA,
                    "pubStartDate": _nvd_time(range_start),
                    "pubEndDate": _nvd_time(range_end),
                    "resultsPerPage": NVD_RESULTS_PER_PAGE,
                    "startIndex": start_index,
                }, retry_waits)
                requests_made += 1
                page = [item["cve"] for item in data["vulnerabilities"] if isinstance(item, dict) and isinstance(item.get("cve"), dict)]
                cves.extend(page)
                start_index += len(data["vulnerabilities"])
                if not data["vulnerabilities"] or start_index >= data["totalResults"]:
                    break
            range_start = range_end
    finally:
        if own_client:
            client.close()
    return cves


def _nvd_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions") or []
    for description in descriptions:
        if description.get("lang") == "en":
            return _clean_text(description.get("value") or "")
    return _clean_text(descriptions[0].get("value") or "") if descriptions else ""


def _nvd_cvss(cve: dict[str, Any]) -> tuple[float | None, str | None]:
    """VMware's own score (CVSS 3.1, else 4.0 / 3.0), else NVD's."""
    metrics = cve.get("metrics") or {}
    for prefer_cna in (True, False):
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
            for metric in metrics.get(key) or []:
                if prefer_cna and metric.get("source") != VMWARE_CNA:
                    continue
                data = metric.get("cvssData") or {}
                score = data.get("baseScore")
                if isinstance(score, (int, float)) and 0 <= score <= 10:
                    severity = data.get("baseSeverity")
                    return float(score), severity.title() if isinstance(severity, str) else None
    return None, None


def vmware_records_from_nvd(cves: list[dict[str, Any]], *, collected_at: datetime) -> list[AdvisoryRecord]:
    """One record per Broadcom advisory named in the CVEs' references.
    CVEs without such a reference, or naming no VMware product line
    (Spring, Cloud Foundry, Bitnami... share VMware's CNA), are left out."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for cve in cves:
        notification_ids = {
            match.group(1)
            for reference in cve.get("references") or []
            for match in [BROADCOM_NOTIFICATION_REF.search(reference.get("url") or "")]
            if match
        }
        for notification_id in notification_ids:
            groups.setdefault(notification_id, []).append(cve)

    records = []
    for notification_id, group in sorted(groups.items()):
        group = sorted({cve["id"]: cve for cve in group if CVE_PATTERN.fullmatch(cve.get("id") or "")}.values(), key=lambda cve: cve["id"])
        descriptions = [_nvd_description(cve) for cve in group]
        product_names = []
        for description in descriptions:
            product_names += [line for line in product_lines_in(description) if line not in product_names]
        if not group or not product_names:
            continue
        cve_details = []
        for cve in group:
            score, severity = _nvd_cvss(cve)
            cve_details.append(CVEImpact(cve_id=cve["id"].upper(), cvss=score, severity=severity))
        scores = [detail.cvss for detail in cve_details if detail.cvss is not None]
        advisory_cvss = max(scores) if scores else None
        published = [date for date in (_parse_broadcom_updated(cve.get("published")) for cve in group) if date is not None]
        published_at = min(published) if published else None
        cve_ids = [detail.cve_id for detail in cve_details]
        records.append(AdvisoryRecord(
            vendor="VMware",
            advisory_id=f"BROADCOM-{notification_id}",
            title=f"Broadcom VMware advisory {notification_id} ({', '.join(cve_ids)})",
            description="\n\n".join(f"{cve_id}: {text}" for cve_id, text in zip(cve_ids, descriptions) if text) or None,
            cves=cve_ids,
            cve_details=cve_details,
            products=[ProductImpact(name=name, affected_versions=[], not_affected_versions=[], remediation=None, status="affected") for name in product_names],
            cvss=advisory_cvss,
            severity=_normalize_severity(None, advisory_cvss),
            published_at=published_at,
            updated_at=published_at,
            source_url=BROADCOM_NOTIFICATION_URL.format(notification_id),
            source_type="api",
            source_data={"source": "nvd_fallback", "notification_id": notification_id, "nvd_urls": [f"https://nvd.nist.gov/vuln/detail/{cve_id}" for cve_id in cve_ids]},
            collected_at=collected_at,
        ))
    return records


# ----------------------------------------------------------------------
# Early source: national CERT alerts (app/collectors/vmware_cert.py)
# ----------------------------------------------------------------------
#
# While Broadcom is blocked, each window reads the CERT alerts before
# NVD. Everything known about one Broadcom advisory -- keyed by its
# notificationId -- becomes one record:
#   - the CERT alerts (CCCS: VMSA ID, English title, CVEs, products and
#     versions; CSIRT Italia: CVEs, products and versions, severity, but
#     no VMSA ID) and the NVD data (CVSS per CVE, descriptions), each
#     kept in the advisory's source_data ("cert_alerts", "nvd"), so a
#     later run that gets only one of them still builds the whole record;
#   - named by its VMSA ID once an alert (or a saved record) gives it,
#     else BROADCOM-<notificationId>; a BROADCOM-... advisory is renamed
#     in place when the VMSA ID turns up (AdvisoryRecord.replaces_advisory_id),
#     here or when Broadcom's own record arrives;
#   - marked source_data["source"] = "cert_alert" while it holds any CERT
#     alert ("nvd_fallback" for NVD only). The advisory page says so.
# An advisory saved from Broadcom itself (no "source") is never touched
# by the CERT alerts or NVD: its response matrix is better than both.

EARLY_SOURCES = ("cert_alert", "nvd_fallback")


def load_vmware_index() -> dict[str, tuple[str, dict]]:
    """notificationId -> (advisory ID, source_data) of every saved
    VMware advisory that has one."""
    from sqlalchemy import select

    from app.db.models import Advisory, Vendor
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        rows = db.execute(
            select(Advisory.advisory_id, Advisory.source_data)
            .join(Vendor, Vendor.id == Advisory.vendor_id)
            .where(Vendor.name == "VMware")
        ).all()
    index: dict[str, tuple[str, dict]] = {}
    for advisory_id, data in rows:
        if isinstance(data, dict) and data.get("notification_id"):
            index[str(data["notification_id"])] = (advisory_id, data)
    return index


def _nvd_part(record: AdvisoryRecord) -> dict[str, Any]:
    """What a merged record needs from an NVD fallback record."""
    return {
        "cve_details": [detail.model_dump() for detail in record.cve_details],
        "products": [product.name for product in record.products],
        "description": record.description,
        "published": record.published_at.isoformat() if record.published_at else None,
        "nvd_urls": (record.source_data or {}).get("nvd_urls", []),
    }


def _alert_date(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def merged_vmware_record(
    notification_id: str,
    alerts: list[dict[str, Any]],
    nvd: dict[str, Any] | None,
    *,
    saved_id: str | None,
    collected_at: datetime,
) -> AdvisoryRecord:
    """One record from a Broadcom advisory's CERT alerts and NVD data."""
    alerts = sorted(alerts, key=lambda alert: (alert["cert"], alert["url"]))
    cccs = [alert for alert in alerts if alert.get("vmsa_id")]
    vmsa_id = cccs[0]["vmsa_id"] if cccs else None
    if vmsa_id is None and saved_id and saved_id.startswith("VMSA-"):
        vmsa_id = saved_id
    advisory_id = vmsa_id or f"BROADCOM-{notification_id}"

    nvd_details = {detail["cve_id"]: detail for detail in (nvd or {}).get("cve_details", [])}
    cve_ids = sorted({cve for alert in alerts for cve in alert.get("cves", [])} | set(nvd_details))
    cve_details = [
        CVEImpact(**nvd_details[cve_id]) if cve_id in nvd_details else CVEImpact(cve_id=cve_id)
        for cve_id in cve_ids
    ]
    scores = [detail.cvss for detail in cve_details if detail.cvss is not None]
    cvss = max(scores) if scores else None
    alert_severities = [alert["severity"] for alert in alerts if alert.get("severity")]
    severity = _normalize_severity(
        max(alert_severities, key=SEVERITY_ORDER.index) if alert_severities else None, cvss
    )

    # Versions from one alert per product line (CCCS's English ones
    # first), so a line doesn't list the same versions in two languages.
    products: dict[str, list[str]] = {}
    for alert in sorted(alerts, key=lambda alert: alert["cert"] != "CCCS"):
        for name, versions in (alert.get("products") or {}).items():
            if name not in products:
                products[name] = list(versions)
    for name in (nvd or {}).get("products", []):
        products.setdefault(name, [])

    english_title = next((alert["title"] for alert in cccs if alert.get("title")), None)
    other_title = next((alert["title"] for alert in alerts if alert.get("title")), None)
    title = english_title or other_title or f"Broadcom VMware advisory {notification_id} ({', '.join(cve_ids)})"
    description = (nvd or {}).get("description") or next(
        (alert["summary"] for alert in alerts if alert.get("summary")), None
    )

    published = [date for date in [_alert_date(alert.get("published")) for alert in alerts]
                 + [_alert_date((nvd or {}).get("published"))] if date is not None]
    updated = [date for date in [_alert_date(alert.get("updated")) for alert in alerts] if date is not None]
    published_at = min(published) if published else None
    updated_at = max(updated + published) if published else None

    return AdvisoryRecord(
        vendor="VMware",
        advisory_id=advisory_id,
        replaces_advisory_id=saved_id if saved_id and saved_id != advisory_id else None,
        title=title,
        description=description,
        cves=cve_ids,
        cve_details=cve_details,
        products=[ProductImpact(name=name, affected_versions=versions, status="affected") for name, versions in products.items()],
        cvss=cvss,
        severity=severity,
        published_at=published_at,
        updated_at=updated_at,
        source_url=BROADCOM_NOTIFICATION_URL.format(notification_id),
        source_type="rss" if alerts else "api",
        source_data={
            "source": "cert_alert" if alerts else "nvd_fallback",
            "notification_id": notification_id,
            "vmsa_id": vmsa_id,
            "cert_alerts": alerts,
            "nvd": nvd,
            "nvd_urls": (nvd or {}).get("nvd_urls", []),
        },
        collected_at=collected_at,
    )


class FallbackResult(NamedTuple):
    records: list[AdvisoryRecord]
    alerts: int  # CERT alerts new or changed
    broadcom_saved: int  # advisories saved from Broadcom, left alone
    nvd_only: int  # new or changed advisories without a CERT alert
    cert_complete: bool  # both CERT feeds read without problems
    nvd_error: str | None  # why the NVD fallback failed, if it did


class VMwareCollector(BaseCollector):
    vendor = "VMware"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1.")
        self.lookback_days = lookback_days

    def _cutoff(self, now: datetime) -> datetime:
        # Default: everything published or updated in the
        # last 365 days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead.
        return (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

    def fetch(self) -> list[AdvisoryRecord]:
        try:
            summaries = fetch_all_vmware_summaries()
        except VMwareDiscoveryError as exc:
            api_error = exc
        else:
            return self._collect(summaries, fetch_vmware_detail_html)

        print(f"  Broadcom API: {api_error}; trying a headless browser", flush=True)
        try:
            with BroadcomBrowser() as browser:
                summaries = fetch_all_vmware_summaries(browser.fetch_summary_page)
                return self._collect(summaries, browser.fetch_html)
        except VMwareDiscoveryError as exc:
            browser_error = exc

        # CERT alerts count as a proper source: both feeds read without
        # problems -> "success" (with via_fallback, so the catch-up still
        # starts from the last full Broadcom run). An advisory only NVD
        # knows about, or a feed problem, makes it "partial".
        print(f"  Broadcom browser: {browser_error}; using CERT alerts and the NVD fallback", flush=True)
        result = self._fetch_fallback()
        self.via_fallback = True
        self.info_message = (
            "via CERT alerts (Broadcom blocked)" if result.cert_complete
            else "via NVD fallback (Broadcom blocked)"
        )
        print(
            f"  CERT alerts (CCCS, CSIRT Italia): {result.alerts} new or changed; "
            f"{len(result.records)} advisories, {result.nvd_only} only from NVD, "
            f"{result.broadcom_saved} already saved from Broadcom left unchanged",
            flush=True,
        )
        if result.nvd_error is not None:
            # With both CERT feeds read, NVD (details only) failing is a
            # note, not a problem; without them it had to cover the window.
            if result.cert_complete:
                self.info_message += f"; NVD fallback failed: {result.nvd_error}"
            else:
                self.add_issue(item_id=None, message=f"NVD fallback failed: {result.nvd_error}")
        if result.nvd_only:
            self.add_issue(
                item_id=None,
                message=f"NVD fallback used for {result.nvd_only} advisories (no CERT alert for them).",
            )
        return result.records

    def _fetch_fallback(self) -> "FallbackResult":
        """CERT alerts, then NVD, merged per Broadcom advisory. Each
        source's problems are recorded as issues."""
        now = datetime.now(timezone.utc)
        since = self._cutoff(now)
        index = load_vmware_index()
        saved_ids = {advisory_id: data for advisory_id, data in index.values()}
        entries: dict[str, dict[str, Any]] = {}
        broadcom_saved: set[str] = set()

        def entry(notification_id: str) -> dict[str, Any] | None:
            if notification_id in entries:
                return entries[notification_id]
            saved_id, data = index.get(notification_id, (None, {}))
            if saved_id is not None and data.get("source") not in EARLY_SOURCES:
                broadcom_saved.add(notification_id)
                return None
            entries[notification_id] = {
                "saved_id": saved_id,
                "alerts": {(alert["cert"], alert["url"]): alert for alert in data.get("cert_alerts") or []},
                "nvd": data.get("nvd"),
                "saved_nvd": data.get("nvd"),
                "touched": False,
            }
            return entries[notification_id]

        known_pages = {
            alert["url"]: alert.get("feed_updated")
            for _, data in index.values()
            for alert in data.get("cert_alerts") or []
        }
        alerts, problems = fetch_cert_alerts(since=since, known=known_pages, product_lines_in=product_lines_in)
        for problem in problems:
            self.add_issue(item_id=None, message=f"CERT alerts: {problem}")
        for alert in alerts:
            current = entry(alert["notification_id"])
            if current is not None:
                current["alerts"][(alert["cert"], alert["url"])] = alert
                current["touched"] = True

        nvd_complete = False
        nvd_error = None
        try:
            cves = fetch_nvd_vmware_cves(since, now)
        except VMwareDiscoveryError as exc:
            nvd_error = str(exc)
        else:
            nvd_complete = True
            for record in vmware_records_from_nvd(cves, collected_at=now):
                current = entry(record.source_data["notification_id"])
                if current is not None:
                    current["nvd"] = _nvd_part(record)
                    current["touched"] = True

        records = []
        nvd_only = 0
        for notification_id, current in sorted(entries.items()):
            if not current["touched"]:
                continue
            record = merged_vmware_record(
                notification_id, list(current["alerts"].values()), current["nvd"],
                saved_id=current["saved_id"], collected_at=now,
            )
            # A CCCS alert naming a VMSA already saved from Broadcom
            # under another notificationId: Broadcom's record stays.
            existing = saved_ids.get(record.advisory_id)
            if existing is not None and existing.get("source") not in EARLY_SOURCES:
                broadcom_saved.add(notification_id)
                continue
            records.append(record)
            # Only NVD knows about it, and it's new or changed this run
            # (an unchanged one NVD lists again doesn't count twice).
            if not current["alerts"] and current["nvd"] != current["saved_nvd"]:
                nvd_only += 1
        # Some source answered for the whole window: no new advisories
        # is a result, not a failure.
        self.fallback_complete = nvd_complete or not problems
        return FallbackResult(
            records=records,
            alerts=len(alerts),
            broadcom_saved=len(broadcom_saved),
            nvd_only=nvd_only,
            cert_complete=not problems,
            nvd_error=nvd_error,
        )

    def _collect(self, summaries: list[dict[str, Any]], fetch_html: Callable[[str], str]) -> list[AdvisoryRecord]:
        records: list[AdvisoryRecord] = []
        cutoff = self._cutoff(datetime.now(timezone.utc))
        candidates = []
        for summary in summaries:
            activity_date = _summary_activity_date(summary)
            if activity_date is None:
                self.add_issue(item_id=str(summary.get("notificationId")), message="Could not determine advisory activity date.")
                continue
            if activity_date >= cutoff:
                candidates.append(summary)
        index = load_vmware_index() if candidates else {}
        for summary in candidates:
            notification_id = summary.get("notificationId")
            notification_url = summary.get("notificationUrl")
            if not notification_url:
                self.add_issue(item_id=str(notification_id), message="VMware advisory is missing notificationUrl.")
                continue
            try:
                detail = parse_vmware_detail(fetch_html(notification_url))
                record = normalize_vmware_advisory(summary, detail)
                # Saved earlier from CERT alerts / NVD as BROADCOM-<id>:
                # renamed to its VMSA ID, same advisory.
                saved_id, _ = index.get(str(notification_id), (None, None))
                if saved_id and saved_id != record.advisory_id:
                    record = record.model_copy(update={"replaces_advisory_id": saved_id})
                records.append(record)
            except Exception as exc:
                self.add_issue(item_id=str(notification_id), message=str(exc))
        return records
