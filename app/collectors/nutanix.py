"""
Nutanix security advisories collector
Scrapes the portal listing, then each advisory's own PDF for its real
published date, CVSS, and affected products -- no outside enrichment.
"""

from datetime import datetime, timedelta, timezone
import io
import re
import httpx
import pdfplumber
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, default_window_start
from app.models.advisory import (
    AdvisoryRecord,
    ProductImpact,
    CVEImpact,
)


# Nutanix's products. AHV, AOS, Prism Central and the other existing names
# are kept as-is. An advisory names products loosely and several at once
# ("Network Gateway (NGW) / Flow", "Nutanix Cloud Clusters (NC2/GC2)",
# "Nutanix AOS / Controller VM"), so a name is matched against every line
# and each line found counts -- except where a more specific line already
# claimed that text (CN-AOS before AOS, Government Cloud Clusters before
# Cloud Clusters, Foundation Central before Foundation).
PRODUCT_LINES: list[tuple[str, str]] = [
    ("Cloud Native AOS (CN-AOS)", r"Cloud Native AOS|CN-AOS"),
    ("AOS", r"\bAOS\b"),
    ("CVM", r"Controller VM|\bCVM\b"),
    ("AHV", r"\bAHV\b"),
    ("Prism Element", r"Prism Element"),
    ("Prism Central", r"Prism Central|\bPC\b"),
    ("Nutanix Government Cloud (GC2)", r"Government Cloud|\bGC2\b"),
    ("Nutanix Cloud Clusters (NC2)", r"Cloud Clusters|\bNC2\b"),
    ("Nutanix Kubernetes Platform (NKP)", r"Kubernetes Platform|\bNKP\b|Karbon"),
    ("Nutanix Database Service (NDB)", r"Database Service|\bNDB\b|\bEra\b"),
    ("Nutanix Microservices Platform (MSP)", r"Microservices? Platform|Service Microservices|\bS?MSP\b"),
    ("Network Gateway (NGW)", r"Network Gateway|Nutanix Gateway|\bNGW\b"),
    ("Nutanix Flow", r"\bFlow\b"),
    ("Nutanix Files", r"\bFiles\b|\bAFS\b"),
    ("Nutanix Objects", r"\bObjects\b"),
    ("Nutanix Volumes", r"\bVolumes\b"),
    ("Nutanix Unified Storage", r"Unified Storage"),
    ("Nutanix Data Lens", r"Data Lens"),
    ("Foundation Central", r"Foundation Central|\bFCVM\b"),
    ("Foundation", r"\bFoundation\b"),
    ("Phoenix", r"Phoenix"),
    ("Lifecycle Manager (LCM)", r"Life ?cycle Manager|\bLCM\b"),
    ("Nutanix Move", r"\bMove\b"),
    ("Security Central", r"Security Central|\bSCVM\b"),
    ("Witness Service", r"Witness"),
    ("Self-Service (Calm)", r"Self[- ]Service|\bCalm\b|Policy Engine"),
    ("Nutanix Guest Tools (NGT)", r"Guest Tools|\bNGT\b"),
    ("Nutanix Disaster Recovery", r"Disaster Recovery|\bLeap\b"),
    ("Nutanix Cloud Manager (NCM)", r"Cloud Manager|\bNCM\b"),
    ("Nutanix Central", r"Nutanix Central"),
    ("Nutanix Enterprise AI", r"Enterprise AI|\bNAI\b"),
    ("Frame", r"\bFrame\b"),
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


def _impact_status(value: str | None) -> str | None:
    """Map a PDF table's Impact cell to a ProductImpact status, or None
    for products Nutanix found not impacted. ("Yes", "Impacted1",
    "Varies2", "Impacted (low)" are impacted; "No1", "Not Impacted" are
    not; a table without an Impact column lists impacted products only.)"""
    text = (value or "").strip().lower()
    if not text:
        return "affected"
    if text.startswith("no") or "not impacted" in text:
        return None
    if "investigation" in text:
        return "under_investigation"
    return "affected"


PDF_TIMEOUT = 30.0

# _row_to_record's answer for an advisory row that is no record (outside
# the window, no CVE): still counts as a portal row.
_COUNTED_ONLY = object()


def _empty_pdf_data() -> dict:
    return {"published_at": None, "updated_at": None, "cvss": None, "products": [], "summary": None}


class NutanixCollector(BaseCollector):
    vendor = "Nutanix"
    PORTAL_URL = "https://portal.nutanix.com/page/security/security-advisories/list"
    
    SEVERITY_MAP = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    }
    

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days

    def fetch(self) -> list[AdvisoryRecord]:
        """Fetch recent Nutanix advisories from the portal, enriched only
        from each advisory's own PDF (published date, CVSS)."""
        self.issues.clear()
        records = []

        now = datetime.now(timezone.utc)
        # Default: everything published or updated in the
        # last 365 days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        # Every failure is recorded (never a green run with 0 advisories):
        # the portal not loading, a portal listing no advisory at all (it
        # lists every advisory since 2017), a PDF that can't be read, a
        # row that can't be parsed.
        try:
            content = self._portal_html()
        except Exception as exc:
            self.add_issue(item_id=None, message=f"Nutanix portal failed to load: {exc}")
            return records

        soup = BeautifulSoup(content, "html.parser")
        rows = soup.find_all("tr")
        print(f"  Parsing {len(rows)} rows from portal...")
        advisory_rows = 0

        with httpx.Client(timeout=PDF_TIMEOUT, follow_redirects=True) as client:
            for row in rows:
                try:
                    record = self._row_to_record(row, client, cutoff)
                except Exception as exc:
                    self.add_issue(item_id=None, message=f"Could not read a Nutanix portal row: {exc}")
                    continue
                if record is None:
                    continue
                if record is not _COUNTED_ONLY:
                    records.append(record)
                advisory_rows += 1

        self.require_items(advisory_rows, "Nutanix portal")
        return records

    def _portal_html(self) -> str:
        """The rendered portal listing (a JavaScript page: needs a browser)."""
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(self.PORTAL_URL, timeout=30000)
                page.wait_for_load_state("networkidle")
                return page.content()
            finally:
                browser.close()

    def _row_to_record(self, row, client: httpx.Client, cutoff: datetime):
        """One portal row: None if it isn't an advisory row, _COUNTED_ONLY
        for an advisory outside the window or without CVEs, else the
        record."""
        cells = row.find_all("td")
        if len(cells) < 5:
            return None

        # Extract advisory ID
        advisory_link = cells[0].find("a")
        if not advisory_link:
            return None

        text = advisory_link.get_text(strip=True)
        match = re.search(r'#(\d+)', text)
        if not match:
            return None

        advisory_num = f"{int(match.group(1)):04d}"
        advisory_id = f"Nutanix-{advisory_num}"

        # Each row links directly to that advisory's own PDF
        # (e.g. Security_Advisory_0052.pdf) -- fall back to the
        # portal listing only if that href is ever missing.
        detail_href = advisory_link.get("href")
        source_url = detail_href or self.PORTAL_URL

        # Extract severity (from portal)
        severity_text = cells[1].get_text(strip=True).lower()
        severity_key = self._normalize_severity(severity_text)
        severity = self.SEVERITY_MAP.get(severity_key)

        # The portal table's date column is "Last Updated", not
        # a release date, and never carries a CVSS at all --
        # both the real published date and Nutanix's own CVSS
        # only show up inside the advisory's own PDF (seen
        # live: table said Sep 9, PDF said "Published: July 17,
        # 2026").
        date_text = cells[2].get_text(strip=True)
        updated_at = self._parse_date(date_text)

        # Skip out-of-range rows before paying for a PDF fetch:
        # the PDF's published date is never later than this
        # listing's "Last Updated" date, so an already-stale
        # updated_at can't be pulled back into range by it.
        if updated_at is not None and updated_at < cutoff:
            return _COUNTED_ONLY

        if source_url != self.PORTAL_URL:
            pdf_data = self._fetch_pdf_metadata(client, source_url)
        else:
            pdf_data = _empty_pdf_data()
            self.add_issue(item_id=advisory_id, message="No PDF link on the portal row: published date, CVSS and products from the portal only")
        if pdf_data.get("error"):
            # The portal row is still saved (CVEs, severity, Last Updated);
            # the PDF's fields come on a later run.
            self.add_issue(item_id=advisory_id, message=f"PDF not read ({pdf_data['error']}): published date, CVSS and products from the portal only")

        # Mirror whichever of the two dates we do have when the
        # other one is missing, same as the other collectors do
        # without both real dates to offer.
        published_at = pdf_data["published_at"] or updated_at
        updated_at = pdf_data.get("updated_at") or updated_at or published_at
        if published_at and updated_at and updated_at < published_at:
            updated_at = published_at
        overall_cvss = pdf_data["cvss"]

        # Final check now that the PDF's published_at is known
        # too -- covers rows whose listing "Last Updated" date
        # didn't parse and so couldn't be checked above.
        in_range = (
            (published_at is not None and published_at >= cutoff)
            or (updated_at is not None and updated_at >= cutoff)
            or (published_at is None and updated_at is None)
        )

        if not in_range:
            return _COUNTED_ONLY

        # The PDF's "Affected Products" table is the complete,
        # per-product list (the portal's "Affected versions"
        # cell can just say "All Versions of Software"); the
        # portal text is the fallback when there's no table.
        affected_text = cells[3].get_text(strip=True)
        products = pdf_data["products"] or self._extract_products(affected_text)

        # Extract description
        description = cells[4].get_text(strip=True)

        # Extract CVEs from description
        cve_ids = re.findall(r'CVE-\d{4}-\d{4,}', description)
        cve_ids = list(set(cve_ids))

        if not cve_ids:
            return _COUNTED_ONLY

        # The PDF gives one overall CVSS for the whole advisory
        # (even when it bundles multiple CVEs, e.g. "(All three
        # CVE's)"), not a per-CVE breakdown, so it's applied the
        # same way to each -- same as severity above. If the
        # PDF has no numeric score (seen live: one advisory's
        # PDF only says "CSS: High", no number), this is None
        # rather than filled in from anywhere else.
        cve_details = [
            CVEImpact(cve_id=cve_id, cvss=overall_cvss, severity=severity)
            for cve_id in cve_ids
        ]

        record = AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=advisory_id,
            title=description[:100],
            # The portal cell is only the advisory's headline;
            # the PDF's Summary is the real description.
            description=pdf_data.get("summary") or description,
            cves=cve_ids,
            cve_details=cve_details,
            cvss=overall_cvss,
            severity=severity,
            products=products,
            published_at=published_at,
            updated_at=updated_at,
            source_url=source_url,
            source_data={"advisory_id": advisory_num, "affected_text": affected_text,
                         "vendor_severity": severity},
            source_type="html",
            collected_at=datetime.now(timezone.utc),
        )

        return record

    @staticmethod
    def _extract_products(affected_text: str) -> list[ProductImpact]:
        """Fallback when the PDF has no product table: every product line
        the portal's "Affected versions" text names, each with the part of
        the text that names it ("AHV 11.0.x", "All versions of AOS")."""
        by_line: dict[str, ProductImpact] = {}
        for part in re.split(r",|\band\b", affected_text or ""):
            part = part.strip()
            for line in product_lines_in(part):
                impact = by_line.setdefault(
                    line, ProductImpact(name=line, status="affected")
                )
                if part and part not in impact.affected_versions:
                    impact.affected_versions.append(part)
        return list(by_line.values())

    @staticmethod
    def _products_from_tables(tables: list[list[list[str | None]]]) -> list[ProductImpact]:
        """Products from the PDF's "Affected Products" table(s): one row per
        product with its Impact, Workaround and Fix Version. Products
        Nutanix found not impacted are left out; "Under Investigation"
        ones are kept with that status. The table can continue over a
        page break, repeating its header."""
        by_line: dict[str, ProductImpact] = {}

        for table in tables:
            columns: dict[str, int] | None = None
            for row in table:
                cells = [" ".join((cell or "").split()) for cell in row]
                if cells and cells[0].lower() == "product":
                    columns = {
                        name: index
                        for index, cell in enumerate(cells)
                        for name in ("impact", "workaround", "fix")
                        if cell.lower().startswith(name)
                    }
                    continue
                if columns is None or not cells or not cells[0]:
                    continue

                def cell(name: str) -> str:
                    index = columns.get(name)
                    return cells[index] if index is not None and index < len(cells) else ""

                status = _impact_status(cell("impact"))
                if status is None:
                    continue
                fix = cell("fix")
                for line in product_lines_in(cells[0]):
                    impact = by_line.get(line)
                    if impact is None:
                        by_line[line] = ProductImpact(
                            name=line,
                            status=status,
                            remediation=(f"Fix version: {fix}" if fix and "applicable" not in fix.lower() else None),
                        )
                    elif status == "affected":
                        impact.status = "affected"

        return list(by_line.values())
    
    @staticmethod
    def _normalize_severity(severity_text: str) -> str | None:
        severity_text = severity_text.lower().strip()
        for key in NutanixCollector.SEVERITY_MAP.keys():
            if key in severity_text:
                return key
        return None
    
    @staticmethod
    def _parse_date(date_text: str) -> datetime | None:
        try:
            return datetime.strptime(date_text.strip(), "%b %d, %Y").replace(tzinfo=timezone.utc)
        except:
            return None

    @staticmethod
    def _summary_from_text(text: str) -> str | None:
        """The PDF's "Summary" section (up to its "Impact" heading), with
        the stock opening sentence some advisories start with removed so
        the description begins with the vulnerability itself."""
        match = re.search(
            # Ends at the "Impact" / "Affected Products..." heading line --
            # not at "see the Affected Products." inside a sentence.
            r'\nSummary\n(.*?)(?:\nImpact\n|\nAffected Products[^\n.]*\n|\nNutanix, Inc\.)',
            "\n" + text,
            re.DOTALL,
        )
        if not match:
            return None
        summary = " ".join(match.group(1).split())
        summary = re.sub(
            r"^(?:Protecting your data.*?(?:keeping your systems )?protected\.|"
            r"The security of our products.*?(?:the )?Affected Products\.)\s*",
            "",
            summary,
        )
        return summary or None

    def _fetch_pdf_metadata(self, client: httpx.Client, pdf_url: str) -> dict:
        """Extract the advisory's real "Published: <date>" and CVSS from
        the first page of its own PDF -- the portal table only ever
        carries "Last Updated" and no CVSS at all. Either comes back None
        if that PDF doesn't state it (e.g. one advisory's PDF has only
        "CSS: High", no number) rather than being filled in from
        anywhere else. A PDF that can't be fetched (after the shared
        retries) or read comes back with "error" set.
        """
        result = _empty_pdf_data()

        try:
            response = self.http_get(client, pdf_url)

            with pdfplumber.open(io.BytesIO(response.content)) as pdf:
                text = pdf.pages[0].extract_text() or ""
                full_text = "\n".join(
                    page.extract_text() or "" for page in pdf.pages
                )
                tables = [
                    table
                    for page in pdf.pages
                    for table in page.extract_tables()
                ]

            result["products"] = NutanixCollector._products_from_tables(tables)
            result["summary"] = NutanixCollector._summary_from_text(full_text)

            # The PDF's own "Last Updated" -- the portal's column for it
            # can be a day later (seen live on 0049, 0055, 0056).
            updated_match = re.search(
                r'Last Updated:\s*([A-Za-z]+ \d{1,2},\s*\d{4})',
                text,
            )
            if updated_match:
                try:
                    result["updated_at"] = datetime.strptime(
                        updated_match.group(1), "%B %d, %Y"
                    ).replace(tzinfo=timezone.utc)
                except ValueError:
                    pass

            date_match = re.search(
                r'Published:\s*([A-Za-z]+ \d{1,2},\s*\d{4})',
                text,
            )

            if date_match:
                try:
                    result["published_at"] = datetime.strptime(
                        date_match.group(1), "%B %d, %Y"
                    ).replace(tzinfo=timezone.utc)
                except ValueError:
                    pass

            # e.g. "CVSS: 7.8 (High)" or "CVSS (3.1): 7.8 (High)" -- and
            # "CSS: 7.8 (High)", a typo in advisory 0056's own PDF.
            cvss_match = re.search(
                r'(?:CVSS|CSS)[^:]*:\s*([\d.]+)\s*\([A-Za-z]+\)',
                text,
            )

            if cvss_match:
                result["cvss"] = float(cvss_match.group(1))

        except Exception as exc:
            result["error"] = str(exc) or type(exc).__name__

        return result
