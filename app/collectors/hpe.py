"""
HPE security bulletins collector

Source: the HPE Security Bulletin Library
(https://support.hpe.com/connect/s/securitybulletinlibrary). The page is
a Salesforce/Coveo app: its results come from Coveo's search API,
authorized by an anonymous, read-only token. HPE offers no public API,
RSS or CSAF feed besides it (its "RSS" button only explains e-mail
subscriptions, which need an HPE account).

Since HPE's portal change of 22.10.2026 the page gets that token from
support.hpe.com/km/api/generateCoveoSearchToken, a plain GET, and queries
its organization's own endpoint ({org}.org.coveo.com) instead of
platform.cloud.coveo.com. The token is fetched once per run with that
GET; the search host comes from the token itself (its "organization").
Only if that fails is the token taken from the page's own search request
in a headless browser, whichever Coveo host it goes to.

A search that fails, stops paging early, or finds an implausibly small
library (a changed filter or field gives 0 results, not an error) is a
failed search, never "nothing new". "Too small": under half the library
size of the last successful run (collector_runs.source_total), or under
MIN_LIBRARY_BULLETINS when no run has recorded one yet.

The search results only carry discovery data (bulletin ID, CVE list,
last-updated date). Each bulletin's full text comes from
/hpesc/public/api/document/{docId}, which gives the real release date,
the per-CVE CVSS table, the affected products, the summary and the
resolution. One AdvisoryRecord is emitted per bulletin (keyed by its
HPESB... ID, stable across revisions); the advisory-level cvss is the
highest of its CVEs' scores.

Only English security bulletins are collected. The library also lists
older "customer notice" documents (sd000...), which need an HPE login to
read and carry no CVE IDs in the search results, and, since 21.10.2026,
the sub-pages of HPE's "Critical Product Security Vulnerabilities"
compendium (sd00001284: Heartbleed, Log4j, Shellshock, ...; doc type
cv66000032), all re-dated to 21.10.2026. Both are another doc type and
have no HPESB... ID, so they are skipped.

Old bulletins re-dated by HPE (their last-updated date moves into the
window, their release date doesn't) aren't new advisories: a bulletin
not saved yet whose release date is more than OLD_BULLETIN_DAYS before
the window start is skipped (counted in skipped_old). Bulletins already
saved are updated as before, whatever their release date.
"""

from datetime import datetime, timedelta, timezone
import re
import time

import base64
import json

import httpx
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright

from app.collectors.base import BaseCollector, default_window_start
from app.collectors.http_retry import get_with_retry
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

HPE_LIBRARY_URL = (
    "https://support.hpe.com/connect/s/securitybulletinlibrary"
    "?language=en_US"
)
HPE_TOKEN_URL = "https://support.hpe.com/km/api/generateCoveoSearchToken"
# The search hub the library page uses; its token is issued for it.
SEARCH_HUB = "HPE-SecurityBulletins-Page-Discovery"
COVEO_SEARCH_PATH = "/rest/search/v2"
COVEO_ORG_SEARCH_URL = (
    "https://{org}.org.coveo.com/rest/search/v2?organizationId={org}"
)
HPE_DOCUMENT_URL = (
    "https://support.hpe.com/hpesc/public/api/document/{doc_id}"
)
# The bulletin page's side panel "CVSS Severity from NVD" (counts per
# severity; its headline is the highest one present) -- what HPE's page
# shows as the bulletin's overall risk. Plain JSON, no login.
HPE_CVE_SUMMARY_URL = (
    "https://support.hpe.com/hpesc/public/api/document/{doc_id}/cve/summary"
)
HPE_DOCUMENT_PAGE_URL = (
    "https://support.hpe.com/hpesc/public/docDisplay?docId={doc_id}"
)
HTTP_TIMEOUT = 40.0
PAGE_SIZE = 100
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) security-advisory-monitor"

# English bulletins in the whole library (no date limit): ~2,700 on
# 23.10.2026. The search fails below half the last successful run's
# count, or below this when no run has recorded one (the first run).
MIN_LIBRARY_BULLETINS = 1000

# See the module docstring (re-dated old bulletins).
OLD_BULLETIN_DAYS = 30

# Security bulletins (cv66000018) in English (cv1871440), as on the
# library page, minus archived documents (cv60000001).
COVEO_BASE_QUERY = (
    "(@kmdoctypedetails==cv66000018) "
    "((NOT @kmdoctype=cv60000001)) "
    "@kmdoclanguagecode==cv1871440"
)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
BULLETIN_ID_PATTERN = re.compile(r"^(HPESB[A-Z]{2}\d+)", re.IGNORECASE)
# HPE's score lines, two layouts (both can be in one bulletin):
# - the BACKGROUND table, one cell per line: CVE / vector / score; HPE
#   sometimes wraps the vector in parentheses: "(CVSS:3.1/...)"
# - the References list (newer bulletins, CVSS v4.0 and/or v3.x):
#   "CVE-2025-0027 - 5.9 CVSS:4.0/AV:L/..."
CVSS_ROW_PATTERN = re.compile(
    r"(CVE-\d{4}-\d{4,})\s*\n\s*\(?(CVSS:[\d.]+/[^\s)]+)\)?\s*\n\s*(\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
CVSS_LINE_PATTERN = re.compile(
    r"(CVE-\d{4}-\d{4,})\s*[-\u2013:]\s*(\d{1,2}(?:\.\d+)?)\s*\(?\s*(CVSS:[\d.]+/[^\s)]+)",
    re.IGNORECASE,
)
SEVERITY_ORDER = ("None", "Low", "Medium", "High", "Critical")

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "none": "None",
}

# HPE lists every affected model or package on its own line ("HPE
# ProLiant DL380 Gen11 - Prior to BIOS v3.00_08-20-2026", "Aruba 207
# Series Access Points ..."). Products are tracked per product line
# instead: each line maps to the first product line whose pattern it
# matches, so more specific lines come before broader ones that overlap
# (Server Management Software / Moonshot before ProLiant, Instant On
# before the switch and access point lines, Private 5G before the telco
# 5G core, telco lines before Aruba gateways, ...). The model and
# version stay visible in each product's affected_versions.
PRODUCT_LINES: list[tuple[str, str]] = [
    # Compute
    ("Server Management Software (SPP, SIM, Insight)", r"Service Pack for ProLiant|\bSPP\b|Systems Insight Manager|Insight Remote Support|Insight Management|Smart Storage Administrator|Intelligent Provisioning|Smart Update"),
    ("OneView", r"OneView|Synergy Composer"),
    ("Compute Ops Management", r"Compute Ops Management"),
    ("iLO", r"Integrated Lights-Out|\biLO\b"),
    ("Moonshot", r"Moonshot|ProLiant m\d{3}"),
    ("Apollo", r"Apollo"),
    ("Edgeline", r"Edgeline|Compute Edge Server"),
    ("ProLiant", r"ProLiant|MicroServer"),
    ("Synergy", r"Synergy"),
    ("Superdome / Compute Scale-up", r"Superdome|Scale-up Server"),
    ("Cray", r"Cray"),
    ("Integrity", r"Integrity"),
    ("NonStop", r"NonStop"),
    ("HP-UX", r"HP-UX"),
    ("Server Network Adapters", r"Ethernet .*Adapter|\bE810\b|Network Adapter|InfiniBand|ConnectX"),
    # Storage
    ("Alletra", r"Alletra"),
    ("Primera", r"Primera"),
    ("3PAR", r"3PAR"),
    ("Nimble Storage", r"Nimble"),
    ("MSA", r"\bMSA\b"),
    ("StoreOnce", r"StoreOnce"),
    ("StoreEasy", r"StoreEasy"),
    ("StoreEver", r"StoreEver"),
    ("StoreVirtual", r"StoreVirtual"),
    ("XP Storage", r"\bXP ?\d|XP Storage"),
    ("SimpliVity", r"SimpliVity"),
    ("Storage File Controller", r"File Controller"),
    ("SAN Switches (Brocade / SANnav)", r"Brocade|SANnav|StoreFabric|B-series"),
    ("Zerto", r"Zerto"),
    # Telco (before networking: "Provisioning Gateway" is telco)
    ("Unified OSS Console (UOC)", r"Unified OSS Console|\bUOC\b"),
    ("Unified Correlation Analyzer (UCA)", r"Unified Correlation Analyzer|\bUCA\b"),
    ("Telco Service Orchestrator", r"Service Orchestrator"),
    ("Telco Service Activator", r"Service Activator"),
    ("Telco NFV Orchestrator", r"Network Function Virtualization Orchestrator|NFV Orchestrator"),
    ("Telco Assurance", r"Intelligent Assurance|Automated Assurance|Universal SLA"),
    ("Telco IP Mediation", r"IP Mediation"),
    ("Private 5G", r"Private 5G"),
    ("Telco 5G Core (Subscriber Data Management)", r"Subscriber Data|Unified Data Management|User Data Repository|Unstructured Data Storage|Authentication Server Function|Interworking Function|Provisioning Gateway|Equipment Identity|5G-EIR"),
    # Networking (HPE Aruba Networking)
    ("Instant On", r"Instant On"),
    ("EdgeConnect SD-WAN", r"EdgeConnect|Silver Peak"),
    ("ClearPass", r"ClearPass"),
    ("AirWave", r"AirWave"),
    ("Aruba Central", r"Aruba Central|Networking Central"),
    ("Fabric Composer", r"Fabric Composer"),
    ("Analytics and Location Engine", r"Analytics and Location Engine"),
    ("Virtual Intranet Access (VIA)", r"Virtual Intranet Access|\bVIA\b"),
    ("UXI", r"\bUXI\b"),
    ("AOS-CX", r"\bCX \d|AOS-CX|ArubaOS-CX|CX Switch"),
    ("Aruba Switches (AOS-S)", r"AOS-S|ArubaOS-Switch|ProCurve|Aruba \d{4}[A-Z]* Switch"),
    ("Comware / FlexNetwork", r"Comware|FlexNetwork|FlexFabric|OfficeConnect"),
    ("Aruba Controllers and Gateways", r"Mobility Controller|Mobility Conductor|Wi-Fi Controllers|Gateways?\b|\bArubaOS\b"),
    ("Access Point", r"Access Points?|\bI?AP-\d|Client Bridge|\bInstant\b"),
    # Software
    ("GreenLake", r"GreenLake"),
    ("Ezmeral", r"Ezmeral"),
    ("Morpheus", r"Morpheus"),
    ("OpsRamp", r"OpsRamp"),
    ("IceWall", r"IceWall"),
    ("AutoPass License Server", r"AutoPass"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]

# Text HPE puts after a product name instead of a version.
_NO_VERSION_PATTERN = re.compile(
    r"^(?:please refer|see |refer to|n/a)", re.IGNORECASE
)
_PRODUCT_SEPARATOR = re.compile(r"\s+(?:-{1,2}>?|–)\s+")


def product_line(name: str) -> str:
    """The product line an HPE product entry belongs to. Entries no line
    covers keep their own name (minus the HPE/Aruba prefix), so a new
    product still shows up rather than being dropped."""
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        if pattern.search(name):
            return line
    return re.sub(r"^(?:HPE|HP|Aruba)\s+", "", name).strip()


def _clean(text: str) -> str:
    return " ".join(text.replace("\xa0", " ").split())


def _normalize_severity(raw: str | None) -> str | None:
    if not raw:
        return None
    return SEVERITY_MAP.get(raw.strip().lower())


def _severity_from_cvss(score: float | None) -> str | None:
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


def _parse_hpe_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None


def _from_epoch_ms(value) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(int(value) / 1000, tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def _section(text: str, start: str, ends: tuple[str, ...]) -> str | None:
    """Text between a bulletin section heading and the next heading."""
    begin = text.find(start)
    if begin < 0:
        return None
    begin = text.find("\n", begin)
    if begin < 0:
        return None
    end = min(
        (
            position
            for heading in ends
            if (position := text.find(heading, begin)) >= 0
        ),
        default=len(text),
    )
    return text[begin:end].strip()


def _parse_products(section: str | None) -> list[ProductImpact]:
    """Group the "SUPPORTED SOFTWARE VERSIONS" entries by product line.
    Each entry ("HPE ProLiant DL380 Gen11 - Prior to BIOS v3.00...")
    becomes one affected_versions item on its line, model included, so
    the line keeps the per-model detail."""
    versions_by_line: dict[str, list[str]] = {}

    for raw_line in (section or "").split("\n"):
        entry = _clean(raw_line)
        if not entry or entry.lower().startswith("supported software"):
            continue

        parts = _PRODUCT_SEPARATOR.split(entry, maxsplit=1)
        name = parts[0].strip(" -:")
        version = parts[1].strip() if len(parts) > 1 else ""
        if not name:
            continue

        line = product_line(name)
        detail = re.sub(r"^(?:HPE|HP)\s+", "", name)
        if version and not _NO_VERSION_PATTERN.match(version):
            detail = f"{detail} - {version}"

        versions = versions_by_line.setdefault(line, [])
        if detail not in versions:
            versions.append(detail)

    return [
        ProductImpact(name=line, affected_versions=versions)
        for line, versions in versions_by_line.items()
    ]


def parse_hpe_bulletin(html: str) -> dict:
    """Pull the fields the search results lack out of a bulletin's
    document page."""
    text = BeautifulSoup(html, "html.parser").get_text("\n", strip=True)

    def label(name: str) -> str | None:
        match = re.search(rf"{name}:\s*([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})", text)
        return match.group(1) if match else None

    summary = _section(
        text,
        "VULNERABILITY SUMMARY",
        ("References:", "SUPPORTED SOFTWARE VERSIONS", "BACKGROUND"),
    )
    products_section = _section(
        text,
        "SUPPORTED SOFTWARE VERSIONS",
        ("BACKGROUND", "RESOLUTION"),
    )
    resolution = _section(
        text,
        "RESOLUTION",
        ("HISTORY", "Third Party Security Patches"),
    )

    # Every score HPE lists per CVE and CVSS version (first one per
    # version); the newest version is the CVE's score (v4.0 > v3.1 ...).
    scores_by_cve: dict[str, dict[str, tuple[float, str]]] = {}
    found = [(c, v, s) for c, v, s in CVSS_ROW_PATTERN.findall(text)]
    found += [(c, v, s) for c, s, v in CVSS_LINE_PATTERN.findall(text)]
    for cve_id, vector, score in found:
        version = _vector_version(vector)
        if version is not None:
            scores_by_cve.setdefault(cve_id.upper(), {}).setdefault(version, (float(score), vector))
    cvss_by_cve = {
        cve_id: by_version[max(by_version, key=float)]
        for cve_id, by_version in scores_by_cve.items()
    }

    return {
        "release_date": label("Release Date"),
        "last_updated": label("Last Updated"),
        "summary": summary,
        "resolution": resolution,
        "cves": sorted({c.upper() for c in CVE_PATTERN.findall(text)}),
        "cvss_by_cve": cvss_by_cve,
        "scores_by_cve": scores_by_cve,
        "products": _parse_products(products_section),
    }


def _vector_version(vector: str) -> str | None:
    match = re.match(r"CVSS:(\d\.\d)/", vector or "", re.IGNORECASE)
    return match.group(1) if match else None


def overall_risk(summary: list | None) -> str | None:
    """The page's overall risk: the highest severity in its "CVSS Severity
    from NVD" panel (/cve/summary), None when the panel is empty."""
    found = [
        _normalize_severity(str(entry.get("cvssSeverityName") or ""))
        for entry in summary or []
        if isinstance(entry, dict) and (entry.get("count") or 0) > 0
    ]
    found = [severity for severity in found if severity in SEVERITY_ORDER]
    return max(found, key=SEVERITY_ORDER.index) if found else None


def normalize_hpe_bulletin(
    raw: dict, detail: dict, summary: list | None = None
) -> AdvisoryRecord | None:
    """None for bulletins with no CVE ID -- mainly HPE Networking's
    "Advance Notification of Security Advisories" announcements, which
    only pre-announce the real bulletins -- since there's nothing to
    track.

    Scores: each CVE's newest CVSS version HPE lists (v4.0 over v3.x);
    the advisory's is the highest. Severity: the page's overall risk
    (summary: its "CVSS Severity from NVD" panel), else the band of the
    highest score, else the search index's rating (kmdoccvesecurity,
    which can disagree with the page: HPESBHF05181 High vs Medium). Per
    CVE: the band of its own score."""
    title = _clean(raw.get("kmdocfulltitle") or raw.get("title") or "")
    doc_id = raw["kmdocid"]
    match = BULLETIN_ID_PATTERN.match(title)
    advisory_id = match.group(1).upper() if match else doc_id
    # "HPESBNW05146 rev.1 - Multiple Vulnerabilities in ..." -> the part
    # after the ID/revision, so the title doesn't change on each revision.
    display_title = _PRODUCT_SEPARATOR.split(title, maxsplit=1)[-1] or title

    cves = sorted(
        {c.upper() for c in CVE_PATTERN.findall(raw.get("kmdoccveids") or "")}
        | set(detail["cves"])
    )
    if not cves:
        return None

    index_severity = _normalize_severity(
        next(iter(raw.get("kmdoccvesecurity") or []), None)
    )

    cvss_by_cve = detail["cvss_by_cve"]
    cve_details = []
    for cve_id in cves:
        score = cvss_by_cve.get(cve_id, (None, None))[0]
        cve_details.append(
            CVEImpact(
                cve_id=cve_id,
                cvss=score,
                severity=_severity_from_cvss(score),
            )
        )
    scores = [cve.cvss for cve in cve_details if cve.cvss is not None]

    page_risk = overall_risk(summary)
    severity = (
        page_risk
        or (_severity_from_cvss(max(scores)) if scores else None)
        or index_severity
    )

    published_at = _parse_hpe_date(detail["release_date"])
    updated_at = (
        _parse_hpe_date(detail["last_updated"])
        or _from_epoch_ms(raw.get("hpescuniversaldate"))
        or published_at
    )
    # HPE sometimes stamps a rev.1 bulletin's "Last Updated" a day
    # before its "Release Date" (its history line confirms the release
    # date), so the release date wins and updated can't precede it.
    if published_at and (updated_at is None or updated_at < published_at):
        updated_at = published_at

    products = [
        product.model_copy(update={"remediation": detail["resolution"]})
        for product in detail["products"]
    ]

    return AdvisoryRecord(
        vendor="HPE",
        advisory_id=advisory_id,
        title=display_title,
        description=detail["summary"],
        cves=cves,
        cve_details=cve_details,
        cvss=max(scores) if scores else None,
        severity=severity,
        products=products,
        published_at=published_at,
        updated_at=updated_at,
        source_url=raw.get("nimble_public_uri")
        or HPE_DOCUMENT_PAGE_URL.format(doc_id=doc_id),
        source_type="api",
        source_data={
            "doc_id": doc_id,
            "revision": raw.get("kmdocversion"),
            "full_title": title,
            "cvss_vectors": {
                cve_id: vector for cve_id, (_, vector) in cvss_by_cve.items()
            },
            # Every score HPE lists, per CVE and version ("4.0": 5.9).
            "cvss_scores": {
                cve_id: {version: score for version, (score, _) in by_version.items()}
                for cve_id, by_version in detail.get("scores_by_cve", {}).items()
            },
            "page_risk": page_risk,
            "index_severity": index_severity,
            # HPE's word: the page's overall risk, else the search
            # index's rating (ours: the band, cvss.apply_severity_rule).
            "vendor_severity": page_risk or index_severity,
        },
        collected_at=datetime.now(timezone.utc),
    )


def min_library_size(last_size: int | None) -> int:
    """The smallest plausible library: more than half the last successful
    run's, or MIN_LIBRARY_BULLETINS without one."""
    if last_size is None:
        return MIN_LIBRARY_BULLETINS
    return (last_size + 1) // 2


def coveo_search_url(token: str) -> str:
    """The search endpoint of the Coveo organization a token is for (the
    "organization" claim of its JWT payload)."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        org = claims["organization"]
    except (IndexError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"token names no Coveo organization: {exc}") from exc
    if not re.fullmatch(r"[a-z0-9]+", org):
        raise ValueError(f"unexpected Coveo organization {org!r}")
    return COVEO_ORG_SEARCH_URL.format(org=org)


class HPECollector(BaseCollector):
    vendor = "HPE"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days
        # Bulletins left out as re-dated old ones (advisory IDs).
        self.skipped_old: list[str] = []

    def fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        self.skipped_old = []
        self._risk_failures: list[str] = []
        records: list[AdvisoryRecord] = []

        now = datetime.now(timezone.utc)
        # Default: everything published or updated in the
        # last 365 days (rolling; default_window_start). Pass lookback_days explicitly for
        # a rolling window instead (e.g. 1 for a daily incremental sync).
        # hpescuniversaldate is the bulletin's last-updated date, and a
        # bulletin is never updated before it's released, so filtering
        # on it covers "published or updated" in one condition.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        old_before = cutoff - timedelta(days=OLD_BULLETIN_DAYS)

        # Both raise if the database can't be read: without it, old
        # re-dated bulletins can't be told apart from new ones, nor a
        # shrunken library from a normal one.
        known_ids = self._load_known_ids()
        min_library = min_library_size(self._last_library_size())

        with self._client() as client:
            try:
                authorization, search_url = self._fetch_search_access(client)
                self.source_total, results = self._search(
                    client, authorization, search_url, cutoff, min_library
                )
            except Exception as exc:
                self.add_issue(
                    item_id=None,
                    message=f"HPE bulletin search failed: {exc}",
                )
                return records

            for raw in results:
                doc_id = raw.get("kmdocid")
                title = raw.get("kmdocfulltitle") or raw.get("title") or ""
                if not BULLETIN_ID_PATTERN.match(_clean(title)):
                    continue
                try:
                    html = self._fetch_document(client, doc_id)
                    summary = self._fetch_risk(client, doc_id)
                    record = normalize_hpe_bulletin(
                        raw, parse_hpe_bulletin(html), summary
                    )
                except Exception as exc:
                    self.add_issue(
                        item_id=doc_id,
                        message=f"Could not normalize HPE bulletin: {exc}",
                    )
                    continue
                if record is None:
                    continue
                if (
                    record.advisory_id not in known_ids
                    and record.published_at is not None
                    and record.published_at < old_before
                ):
                    self.skipped_old.append(record.advisory_id)
                    continue
                records.append(record)

        if self._risk_failures:
            self.add_note(
                "Severity from the score (page's risk panel not read): "
                + ", ".join(self._risk_failures)
            )
        return records

    def _fetch_risk(self, client: httpx.Client, doc_id: str) -> list | None:
        """The page's "CVSS Severity from NVD" panel (/cve/summary). None
        when it can't be read (the severity then comes from the score;
        a grey note lists them)."""
        try:
            response = get_with_retry(
                client,
                HPE_CVE_SUMMARY_URL.format(doc_id=doc_id),
                waits=(3.0, 6.0),
                retry_after_cap=60.0,
                sleep=self.retry_sleep,
            )
            response.raise_for_status()
            body = response.json()
            if not isinstance(body, list):
                raise ValueError("summary is not a list")
            return body
        except Exception:
            self._risk_failures.append(doc_id)
            return None

    @staticmethod
    def _client() -> httpx.Client:
        return httpx.Client(
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
        )

    @staticmethod
    def _load_known_ids() -> set[str]:
        """Advisory IDs of the HPE bulletins already saved."""
        from sqlalchemy import select

        from app.db.models import Advisory, Vendor
        from app.db.session import SessionLocal

        with SessionLocal() as db:
            return set(
                db.scalars(
                    select(Advisory.advisory_id)
                    .join(Vendor, Vendor.id == Advisory.vendor_id)
                    .where(Vendor.name == HPECollector.vendor)
                ).all()
            )

    @staticmethod
    def _last_library_size() -> int | None:
        """The library size recorded by the last successful run."""
        from sqlalchemy import select

        from app.db.models import CollectorRun
        from app.db.session import SessionLocal

        with SessionLocal() as db:
            return db.scalar(
                select(CollectorRun.source_total)
                .where(CollectorRun.vendor == HPECollector.vendor)
                .where(CollectorRun.status == "success")
                .where(CollectorRun.source_total.is_not(None))
                .order_by(CollectorRun.started_at.desc())
                .limit(1)
            )

    @classmethod
    def _fetch_search_access(cls, client: httpx.Client) -> tuple[str, str]:
        """(Authorization header, search URL): from HPE's token endpoint,
        else from the library page in a headless browser."""
        try:
            return cls._fetch_token_http(client)
        except Exception as http_exc:
            try:
                return cls._fetch_token_browser()
            except Exception as browser_exc:
                raise RuntimeError(
                    f"token endpoint: {http_exc}; browser: {browser_exc}"
                ) from browser_exc

    @staticmethod
    def _fetch_token_http(client: httpx.Client) -> tuple[str, str]:
        response = client.get(
            HPE_TOKEN_URL,
            params={"searchHub": SEARCH_HUB},
            headers={"Referer": HPE_LIBRARY_URL},
        )
        response.raise_for_status()
        token = response.json().get("token")
        if not token:
            raise ValueError("token endpoint sent no token")
        return f"Bearer {token}", coveo_search_url(token)

    @staticmethod
    def _fetch_token_browser() -> tuple[str, str]:
        """Load the bulletin library in a headless browser and take the
        anonymous Coveo token and search URL from its own search request,
        whichever Coveo host it goes to."""
        last_exc: Exception | None = None

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                for _attempt in range(3):
                    page = browser.new_page()
                    try:
                        with page.expect_request(
                            lambda request: COVEO_SEARCH_PATH in request.url
                            and request.method == "POST",
                            timeout=60000,
                        ) as request_info:
                            page.goto(
                                HPE_LIBRARY_URL,
                                wait_until="domcontentloaded",
                                timeout=60000,
                            )
                        request = request_info.value
                        token = request.headers.get("authorization")
                        if token:
                            return token, request.url
                        last_exc = ValueError("search request had no token")
                    except Exception as exc:
                        last_exc = exc
                    finally:
                        page.close()
            finally:
                browser.close()

        raise last_exc or ValueError("could not get an HPE search token")

    @staticmethod
    def _search(
        client: httpx.Client,
        authorization: str,
        search_url: str,
        cutoff: datetime,
        min_library: int = MIN_LIBRARY_BULLETINS,
    ) -> tuple[int, list[dict]]:
        """(Bulletins in the whole library, results in the window)."""
        def query(aq: str, first: int, count: int) -> dict:
            response = client.post(
                search_url,
                json={
                    "aq": aq,
                    "searchHub": SEARCH_HUB,
                    "locale": "en",
                    "timezone": "UTC",
                    "sortCriteria": "@hpescuniversaldate descending",
                    "firstResult": first,
                    "numberOfResults": count,
                },
                headers={"Authorization": authorization},
            )
            response.raise_for_status()
            body = response.json()
            if not isinstance(body.get("totalCount"), int):
                raise ValueError("search response has no totalCount")
            return body

        library_size = query(COVEO_BASE_QUERY, 0, 0)["totalCount"]
        if library_size < min_library:
            raise ValueError(
                f"only {library_size} bulletins in the whole library "
                f"(expected at least {min_library}): the search "
                f"no longer matches HPE's index"
            )

        aq = f"{COVEO_BASE_QUERY} @hpescuniversaldate>={cutoff:%Y/%m/%d}"
        results: list[dict] = []
        total: int | None = None

        while total is None or len(results) < total:
            body = query(aq, len(results), PAGE_SIZE)
            total = body["totalCount"]
            batch = body.get("results") or []
            if not batch:
                break
            results.extend(result["raw"] for result in batch)

        if len(results) < total:
            raise ValueError(
                f"search stopped after {len(results)} of {total} results"
            )
        if any(not raw.get("kmdocid") for raw in results):
            raise ValueError("search results have no kmdocid")
        return library_size, results

    @staticmethod
    def _fetch_document(client: httpx.Client, doc_id: str) -> str:
        url = HPE_DOCUMENT_URL.format(doc_id=doc_id)
        last_exc: Exception | None = None

        for attempt in range(3):
            if attempt > 0:
                time.sleep(3.0 * attempt)
            try:
                response = client.get(url)
                response.raise_for_status()
                if "Release Date" not in response.text:
                    raise ValueError("bulletin page has no release date")
                return response.text
            except (httpx.HTTPError, ValueError) as exc:
                last_exc = exc

        raise last_exc
