"""
Ivanti security vulnerabilities collector

Discovers Ivanti CVE IDs from two lists -- OpenCVE's "ivanti" vendor
listing and NVD's list of CVEs Ivanti assigned itself as a CNA -- and
takes nothing else from either. Every field (title, description, dates,
CVSS, severity, affected products, the vendor's own advisory link) is
built from cve.org's own CVE Record API: the CNA-submitted source, not
NVD's independently derived view. Only CVEs published in the current
year are kept, products are grouped into Ivanti product lines, and other
vendors' CVEs that OpenCVE tags as Ivanti are dropped.
"""

from datetime import datetime, timedelta, timezone
import httpx
import re
import time
from bs4 import BeautifulSoup

from app.collectors import nvd
from app.collectors.opencve import parse_list_page
from app.collectors.base import BaseCollector, default_window_start
from app.collectors.cvss import best_cveorg_cvss
from app.models.advisory import (
    AdvisoryRecord,
    ProductImpact,
    CVEImpact,
)


CVEORG_API = "https://cveawg.mitre.org/api/cve/{cve_id}"

# Ivanti's own CNA identifier in NVD. Listing CVEs by it finds every
# CVE Ivanti assigned itself, including ones OpenCVE's vendor tag hasn't
# picked up yet (that tag comes from NVD's CPE analysis, which lags).
IVANTI_NVD_SOURCE_ID = "3c1d8aa1-5a33-4ea4-8992-aadd6440af75"
NVD_MAX_RANGE = timedelta(days=119)  # NVD allows at most 120 days per query

# A cve.org request that times out, drops or gets a 5xx/429 is retried
# once with a longer timeout; if cve.org still fails, the record is built
# from the CVE's NVD entry instead (fewer details: products from NVD's
# CPEs, saved without removing products already linked).
CVEORG_TIMEOUT = 15.0
CVEORG_RETRY_TIMEOUT = 45.0
CVEORG_RETRY_WAIT = 5.0
NVD_DETAIL_TIMEOUT = 45.0

# OpenCVE's "ivanti" vendor tag also covers other vendors' CVEs (e.g.
# Shenzhen Landray, Tungsten Automation), so an "affected" entry only
# counts when its own vendor field is Ivanti or a company Ivanti bought.
IVANTI_VENDORS = {"ivanti", "pulse secure", "mobileiron"}

# Ivanti names the same product differently from one CVE record to the
# next ("Ivanti Neurons for ITSM", "Neurons for ITSM (On-Premises)",
# "Pulse Connect Secure", ...), so products are tracked per product line:
# each name maps to the first line whose pattern it matches, so more
# specific lines come first (Endpoint Manager Mobile and Cloud Services
# Appliance before Endpoint Manager, Neurons for Secure Access and
# Policy Secure before Connect Secure, ...).
PRODUCT_LINES: list[tuple[str, str]] = [
    # Secure access
    ("Neurons for Zero-Trust Access (ZTA)", r"Zero[- ]Trust Access|\bZTA\b"),
    ("Neurons for Secure Access", r"Neurons for Secure(?: Access)?$"),
    ("Ivanti NAC", r"\bNAC\b|Network Access Control"),
    ("Policy Secure", r"Policy Secure|^IPS$"),
    ("Secure Access Client", r"Secure Access(?: Client| Linux)?$|Secure Access Client|Pulse Secure (?:Desktop )?Client|Pulse Secure Installer|^Client$"),
    ("Connect Secure", r"Connect Sec\w*re|^ICS$|^Pulse Secure"),
    ("Zero Sign-On", r"Zero Sign-On|^ZSO$"),
    ("Access ZSO", r"Access ZSO"),
    ("Secure Connectivity", r"Secure Connectivity"),
    # Mobile and productivity apps
    ("AppConnect and AppTunnel", r"AppConnect|AppTunnel"),
    ("Tunnel for iOS and macOS", r"\bTunnel\b"),
    ("AppStation", r"AppStation|Mobile Application Management"),
    ("Email Plus", r"Email ?(?:\+|Plus)"),
    ("Help@Work", r"Help@Work"),
    ("Web@Work for iOS", r"Web@Work"),
    ("Docs@Work", r"Docs@work"),
    ("Productivity Apps", r"Productivity Apps"),
    ("Endpoint Manager Mobile (EPMM)", r"Endpoint Manager Mobile|\bEPMM\b|MobileIron Core|^Mobileiron$"),
    ("Sentry", r"Sentry"),
    ("Neurons for MDM", r"Neurons for MDM|MobileIron Cloud"),
    ("Incapptic Connect", r"Incapptic"),
    # Endpoint management and patching
    ("Cloud Services Appliance (CSA)", r"Cloud Services Appl\w+|\bCSA\b"),
    ("Patch for Endpoint Manager", r"Patch for Endpoint Manager"),
    ("Endpoint Security", r"Endpoint Security"),
    ("Endpoint Manager (EPM)", r"Endpoint Man\w*er|\bEPM\b|LANDESK"),
    ("Desktop and Server Management (DSM)", r"Desktop ?(?:&|and) ?Server Management|\bDSM\b"),
    ("Ivanti Neurons Patch for Intune", r"Patch for Intune"),
    ("Autonomous Patch Management", r"Autonomous Patch"),
    ("Neurons for Patch Management", r"Neurons for Patch Management"),
    ("Ivanti Patch for Configuration Manager", r"Patch for Configuration Manager|Patch SDK"),
    ("Security Controls", r"Security Controls|Patch for Windows"),
    ("Device Control", r"Device Control"),
    ("Neurons Agent Platform", r"Neurons Agent Platform"),
    ("File Director", r"File ?Director"),
    ("Browser Solutions", r"Browser Solutions"),
    # Supply chain
    # Ivanti's own records misspell it ("Avlanche", "Avalance").
    ("Avalanche", r"\bAv\w*nc\w*|Wavelink"),
    ("Velocity Voice", r"Velocity Voice"),
    ("Velocity", r"Velocity"),
    ("Terminal Emulation", r"Terminal Emulation"),
    # Workspace (incl. former AppSense / RES Software products)
    ("User Workspace Manager", r"User Workspace Manager|\bUWM\b"),
    ("Workspace Control", r"Workspace Control|RES ONE Workspace"),
    ("Automation", r"^(?:Ivanti )?Automation$|RES (?:ONE )?Automation"),
    ("RES", r"\bRES\b|RES ONE|Identity Director"),
    ("Ivanti Neurons for App Control", r"Neurons for App Control|App Control and Privileged"),
    ("Application Control", r"Application Control|Application Manager"),
    ("Performance Manager", r"Performance Manager"),
    ("Environment Manager Policy", r"Environment Manager Policy"),
    ("Environment Manager", r"Environment Manager"),
    # Service management
    ("Neurons for ITSM", r"Neurons for ITSM|^ITSM$"),
    ("Service Manager (HEAT)", r"Service Manager|\bHEAT\b"),
    ("Ivanti Neurons for Service Mapping", r"Service Mapping"),
    ("Ivanti Neurons iPaaS", r"\biPaaS\b"),
    ("Xtraction", r"Xtraction"),
    # Exposure and vulnerability management
    ("Ivanti Neurons for Risk-Based Vulnerability Management", r"Risk-Based Vulnerability|\bRBVM\b"),
    ("Neurons for RBVM / ASOC", r"\bASOC\b"),
    ("Ivanti Neurons for Application Security Posture Management", r"Application Security Posture|\bASPM\b"),
    ("Ivanti Neurons for EASM", r"\bEASM\b|External Attack Surface"),
    ("Ivanti Neurons for Vulnerability Knowledge Base", r"Vulnerability Knowledge Base|\bVKB\b"),
    ("Ivanti Neurons for IIOT", r"\bIIoT\b"),
    # Application delivery
    ("Virtual Traffic Manager", r"Virtual Traffic Manager|\bvTM\b"),
    ("Virtual Application Delivery Controller", r"Virtual Application Delivery Controller|\bvADC\b"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]
_PRODUCT_LINE_NAMES = {line for line, _pattern in PRODUCT_LINES}


def product_line(name: str) -> str:
    """The product line an Ivanti product name belongs to. Names no line
    covers keep their own name (minus an "Ivanti" prefix), so a new
    product still shows up rather than being dropped."""
    cleaned = " ".join(name.split())
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        if pattern.search(cleaned):
            return line
    return re.sub(r"^Ivanti\s+", "", cleaned, flags=re.IGNORECASE)


def _cna_from_nvd(cve: dict) -> dict:
    """An NVD CVE entry in the shape of a cve.org CNA container: the
    descriptions, references, the CNA's own CVSS (else NVD's) and the
    vulnerable CPEs as "affected" entries."""
    metrics = cve.get("metrics") or {}
    cna_source = cve.get("sourceIdentifier")
    cna_metrics = []
    for nvd_key, cna_key in (
        ("cvssMetricV40", "cvssV4_0"),
        ("cvssMetricV31", "cvssV3_1"),
        ("cvssMetricV30", "cvssV3_0"),
        ("cvssMetricV2", "cvssV2_0"),
    ):
        entries = sorted(
            metrics.get(nvd_key) or [],
            key=lambda entry: entry.get("source") != cna_source,
        )
        for entry in entries:
            data = dict(entry.get("cvssData") or {})
            if data.get("baseScore") is None:
                continue
            data.setdefault("baseSeverity", entry.get("baseSeverity"))
            cna_metrics.append({cna_key: data})
            break

    affected: dict[tuple[str, str], dict] = {}

    def walk(nodes):
        for node in nodes or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                parts = (match.get("criteria") or "").split(":")
                if len(parts) < 6:
                    continue
                # CPE vendor names are squashed ("pulsesecure").
                vendor = {"pulsesecure": "pulse secure"}.get(
                    parts[3], parts[3].replace("_", " ")
                )
                product = parts[4].replace("_", " ")
                item = affected.setdefault(
                    (vendor, product),
                    {
                        "vendor": vendor,
                        "product": product,
                        "defaultStatus": "affected",
                        "versions": [],
                    },
                )
                version = parts[5] if parts[5] not in ("*", "-") else None
                if match.get("versionEndExcluding"):
                    version = f"< {match['versionEndExcluding']}"
                elif match.get("versionEndIncluding"):
                    version = f"<= {match['versionEndIncluding']}"
                if version and version not in (
                    v["version"] for v in item["versions"]
                ):
                    item["versions"].append(
                        {"version": version, "status": "affected"}
                    )
            walk(node.get("children"))

    for config in cve.get("configurations") or []:
        walk(config.get("nodes"))

    return {
        "descriptions": cve.get("descriptions") or [],
        "metrics": cna_metrics,
        "references": cve.get("references") or [],
        "affected": list(affected.values()),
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


class IvantiCollector(BaseCollector):
    vendor = "Ivanti"
    OPENCVE_BASE = "https://app.opencve.io"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days
        self._nvd_down: str | None = None

    def fetch(self) -> list[AdvisoryRecord]:
        """Fetch Ivanti CVE IDs from OpenCVE, then build every record
        entirely from cve.org's own CVE Record for that ID."""
        records = []

        now = datetime.now(timezone.utc)
        # Default: CVEs published, or whose CNA record Ivanti revised
        # (providerMetadata.dateUpdated: a score added, products changed),
        # in the last 365 days (rolling; default_window_start); one with no
        # published date is out of scope. Pass lookback_days explicitly
        # for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        # Discovery from two sources, since neither is complete alone:
        # OpenCVE's vendor tag (also covers Ivanti CVEs other CNAs such as
        # HackerOne or ZDI assigned) and NVD's list of CVEs Ivanti
        # assigned itself (covers ones OpenCVE hasn't tagged yet).
        cve_ids: dict[str, None] = {}

        try:
            page = 1
            while page <= 30:
                page_ids = self._discover_cve_ids(page)
                if not page_ids:
                    # OpenCVE lists every Ivanti CVE ever: an empty first
                    # page means it broke or changed, not "nothing new".
                    if page == 1:
                        self.require_items(0, "OpenCVE (vendor ivanti)")
                    break
                cve_ids.update(dict.fromkeys(page_ids))
                page += 1
        except Exception as exc:
            self.add_issue(item_id=None, message=f"Failed to scrape OpenCVE: {str(exc)}")

        try:
            cve_ids.update(dict.fromkeys(self._discover_nvd_cve_ids(cutoff, now)))
        except Exception as exc:
            self.add_issue(
                item_id=None,
                message=f"Failed to list Ivanti-assigned CVEs from NVD: {exc}",
            )

        nvd_fallback_ids: list[str] = []
        self._nvd_down = None
        for cve_id in cve_ids:
            try:
                record = self._fetch_cveorg_record(cve_id)
            except Exception as exc:
                try:
                    record = self._record_from_nvd(cve_id)
                except Exception as nvd_exc:
                    self.add_issue(
                        item_id=cve_id,
                        message=(
                            f"Failed to fetch cve.org record ({exc}) "
                            f"and NVD entry ({nvd_exc})"
                        ),
                    )
                    continue
                if record is not None:
                    nvd_fallback_ids.append(cve_id)

            if record is None:
                continue

            # OpenCVE's listing isn't sorted by cve.org's real dates, so
            # out-of-range records are skipped individually. A CVE is in
            # range when published in the window, or when the CNA revised
            # it in the window (updated_at is the CNA's own dateUpdated,
            # not the record's, which bumps on any ADP edit).
            if record.published_at is None or (
                record.published_at < cutoff
                and (record.updated_at is None or record.updated_at < cutoff)
            ):
                continue

            records.append(record)

        if nvd_fallback_ids:
            self.info_message = (
                "From NVD (cve.org didn't answer): "
                + ", ".join(nvd_fallback_ids)
            )

        return records

    @staticmethod
    def _discover_nvd_cve_ids(start: datetime, end: datetime) -> list[str]:
        """CVE IDs Ivanti assigned itself and published between start and
        end, from NVD (discovery only -- every field still comes from
        cve.org)."""
        cve_ids: list[str] = []
        window_start = start
        first_request = True

        while window_start < end:
            window_end = min(window_start + NVD_MAX_RANGE, end)
            first = 0
            while True:
                if not first_request:
                    time.sleep(nvd.request_gap())
                first_request = False
                response = nvd.nvd_get(
                    {
                        "sourceIdentifier": IVANTI_NVD_SOURCE_ID,
                        "pubStartDate": window_start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                        "pubEndDate": window_end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                        "startIndex": first,
                        "resultsPerPage": 2000,
                    },
                    timeout=90.0,
                )
                body = response.json()
                batch = body.get("vulnerabilities") or []
                cve_ids.extend(item["cve"]["id"] for item in batch)
                first += len(batch)
                if not batch or first >= body.get("totalResults", 0):
                    break
            window_start = window_end

        return cve_ids

    def _discover_cve_ids(self, page: int) -> list[str]:
        """List the CVE IDs OpenCVE has tagged for Ivanti on this page --
        discovery only, no other field is taken from OpenCVE."""
        response = httpx.get(
            f"{self.OPENCVE_BASE}/cve/",
            params={"vendor": "ivanti", "page": page},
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
        return [row.cve_id for row in parse_list_page(response.text)]

    def _fetch_cveorg_record(self, cve_id: str) -> AdvisoryRecord | None:
        """Build the full AdvisoryRecord entirely from cve.org's own CVE
        Record."""
        url = CVEORG_API.format(cve_id=cve_id)
        try:
            response = httpx.get(url, timeout=CVEORG_TIMEOUT)
            retry = response.status_code == 429 or response.status_code >= 500
        except httpx.TransportError:
            retry = True
        if retry:
            time.sleep(CVEORG_RETRY_WAIT)
            response = httpx.get(url, timeout=CVEORG_RETRY_TIMEOUT)

        if response.status_code == 404:
            return None

        response.raise_for_status()
        data = response.json()
        return self._record_from_cveorg_json(cve_id, data)

    def _record_from_nvd(self, cve_id: str) -> AdvisoryRecord | None:
        """Fallback when cve.org fails: the record from the CVE's NVD
        entry, turned into the shape of a cve.org CNA container so the
        same rules apply. NVD has no per-product version list, so
        products come from its CPEs and the record is saved with
        products_complete=False (no linked product is removed).

        NVD's own retries (10/30/60 s) run once per run at most: after NVD
        failed them all, later CVEs don't wait for it again."""
        if self._nvd_down is not None:
            raise RuntimeError(f"NVD unavailable this run ({self._nvd_down})")
        time.sleep(nvd.request_gap())
        try:
            response = nvd.nvd_get({"cveId": cve_id}, timeout=NVD_DETAIL_TIMEOUT)
        except Exception as exc:
            if nvd.is_outage(exc):
                self._nvd_down = str(exc)
            raise
        vulns = response.json().get("vulnerabilities") or []
        if not vulns:
            return None
        cve = vulns[0].get("cve") or {}
        if cve.get("vulnStatus") == "Rejected":
            return None

        record = self._record_from_cveorg_json(
            cve_id,
            {
                "cveMetadata": {
                    "state": "PUBLISHED",
                    "datePublished": cve.get("published"),
                },
                "containers": {"cna": _cna_from_nvd(cve)},
            },
        )
        if record is None:
            return None
        return record.model_copy(
            update={
                "products_complete": False,
                "source_data": {"source": "nvd_fallback"},
            }
        )

    def _record_from_cveorg_json(
        self, cve_id: str, data: dict
    ) -> AdvisoryRecord | None:
        metadata = data.get("cveMetadata", {})

        # Skip anything cve.org hasn't actually published yet (reserved,
        # rejected) -- OpenCVE can list a CVE ID before its record exists.
        if metadata.get("state") != "PUBLISHED":
            return None

        cna = data.get("containers", {}).get("cna", {})

        published_at = self._parse_cveorg_datetime(
            metadata.get("datePublished")
        )

        # The CNA's own providerMetadata.dateUpdated, not the top-level
        # cveMetadata.dateUpdated -- the latter bumps whenever ANY
        # container changes, including an ADP (e.g. CISA-ADP) touching
        # its own separate container hours or days later, which isn't
        # Ivanti revising anything. Confirmed against cve.org's own
        # website, which displays this CNA-level date as "Updated", not
        # the top-level one (seen live: top-level said a day+ later than
        # what the site itself shows).
        updated_at = (
            self._parse_cveorg_datetime(
                cna.get("providerMetadata", {}).get("dateUpdated")
            )
            or published_at
        )
        # The CNA's dateUpdated can predate datePublished (the record was
        # last edited while still reserved), so it can't be earlier than
        # the publish date.
        if published_at and (updated_at is None or updated_at < published_at):
            updated_at = published_at

        remediation = self._extract_remediation(cna)
        products = self._extract_products(cna, remediation)

        # OpenCVE also tags other vendors' CVEs as Ivanti. A record whose
        # affected entries name only other companies (Linux, Shenzhen
        # Landray, Tungsten Automation, ...) isn't an Ivanti advisory; one
        # with no usable vendor info at all ("n/a") is kept.
        if not products and self._names_other_vendor_only(cna):
            return None

        description = self._extract_description(cna)
        title = description[:100] if description else cve_id

        cvss, severity = self._extract_cvss(cna)
        # A score with no rating from the CNA gets the standard CVSS
        # rating for that score; with no score either, severity stays
        # empty rather than guessed.
        if not severity and cvss is not None:
            severity = _severity_from_cvss(cvss)

        source_url = self._extract_vendor_reference(cna) or (
            f"https://www.cve.org/CVERecord?id={cve_id}"
        )

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=title,
            description=description,
            cves=[cve_id],
            cve_details=[
                CVEImpact(cve_id=cve_id, cvss=cvss, severity=severity)
            ],
            cvss=cvss,
            severity=severity,
            products=products,
            published_at=published_at,
            updated_at=updated_at,
            source_url=source_url,
            source_data={"cveorg_state": metadata.get("state")},
            source_type="api",
            collected_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _parse_cveorg_datetime(value: str | None) -> datetime | None:
        if not value:
            return None

        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            return None

    @staticmethod
    def _extract_description(cna: dict) -> str | None:
        descriptions = cna.get("descriptions", [])

        for desc in descriptions:
            if str(desc.get("lang", "")).startswith("en"):
                return desc.get("value")

        if descriptions:
            return descriptions[0].get("value")

        return None

    @staticmethod
    def _extract_cvss(cna: dict) -> tuple[float | None, str | None]:
        """The newest CVSS version the CNA submitted, across all its
        metrics entries (app/collectors/cvss.py) -- all from the CNA
        itself, no NVD data involved."""
        score, severity, _version = best_cveorg_cvss(cna.get("metrics"))
        return score, severity

    @staticmethod
    def _extract_remediation(cna: dict) -> str | None:
        for key in ("solutions", "workarounds"):
            entries = cna.get(key) or []
            for entry in entries:
                value = entry.get("value")
                if value:
                    return value

        return None

    @staticmethod
    def _extract_products(
        cna: dict, remediation: str | None
    ) -> list[ProductImpact]:
        """Ivanti's affected products, grouped by product line (versions
        of products landing on the same line are merged). Entries from
        other vendors are left out."""
        by_line: dict[str, ProductImpact] = {}

        for item in cna.get("affected", []):
            name = (item.get("product") or "").strip()
            if not name or name.lower() == "n/a":
                continue

            # Older (MITRE-assigned) records leave vendor as "n/a"; those
            # count when the product itself is recognisably Ivanti's.
            vendor = (item.get("vendor") or "").strip().lower()
            if vendor not in IVANTI_VENDORS and not (
                vendor in ("", "n/a")
                and (
                    product_line(name) in _PRODUCT_LINE_NAMES
                    or re.search(r"ivanti|pulse|mobileiron", name, re.IGNORECASE)
                )
            ):
                continue

            default_status = item.get("defaultStatus", "unknown")
            versions = item.get("versions", [])

            affected_versions = [
                v["version"]
                for v in versions
                if v.get("status") == "affected" and v.get("version")
            ]

            not_affected_versions = [
                v["version"]
                for v in versions
                if v.get("status") == "unaffected" and v.get("version")
            ]

            # A product with defaultStatus "affected" and only
            # "unaffected" (fixed-in) version entries listed is still
            # impacted overall -- that's how CVE JSON 5.0 expresses
            # "affected except these fixed releases". Only skip a
            # product that's genuinely not impacted at all.
            if default_status != "affected" and not affected_versions:
                continue

            # One entry can name several products ("Pulse Connect Secure /
            # Pulse Policy Secure", "Ivanti Connect Secure (ICS), Ivanti
            # Policy Secure (IPS), and ...") -- each gets its own line.
            parts = [
                re.sub(r"^and\s+", "", part.strip(), flags=re.IGNORECASE)
                for part in re.split(r"[/,]", name)
            ]
            lines = dict.fromkeys(
                product_line(part) for part in parts if part
            )

            for line in lines:
                existing = by_line.get(line)
                if existing is None:
                    by_line[line] = ProductImpact(
                        name=line,
                        affected_versions=list(affected_versions),
                        not_affected_versions=list(not_affected_versions),
                        remediation=remediation,
                        status="affected",
                    )
                else:
                    existing.affected_versions.extend(
                        v for v in affected_versions
                        if v not in existing.affected_versions
                    )
                    existing.not_affected_versions.extend(
                        v for v in not_affected_versions
                        if v not in existing.not_affected_versions
                    )

        return list(by_line.values())

    @staticmethod
    def _names_other_vendor_only(cna: dict) -> bool:
        vendors = {
            (item.get("vendor") or "").strip().lower()
            for item in cna.get("affected", [])
        } - {"", "n/a"}
        return bool(vendors) and not (vendors & IVANTI_VENDORS)

    @staticmethod
    def _extract_vendor_reference(cna: dict) -> str | None:
        for ref in cna.get("references", []):
            url = ref.get("url", "")
            if "ivanti.com" in url:
                return url

        return None

