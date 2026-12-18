"""
ManageEngine security advisories collector

Source: ManageEngine's own security advisory list
(https://www.manageengine.com/security/advisory/), which is backed by a
small JSON API on securitycontact.manageengine.com: /publiccve lists the
advisories (CVE, product(s), fixed version, summary, ManageEngine's
severity rating, release date) newest first. That API answers plain HTTP
clients with an empty body, so it's called from inside a headless
browser that has loaded the advisory page.

ManageEngine is its own CNA, so each CVE's CVSS score (which the
advisory list doesn't carry) comes from its cve.org CVE Record. NVD's
list of ManageEngine-assigned CVEs is used as a second discovery source
for CVEs published before ManageEngine adds them to its advisory list.

Endpoint Central's Secure Gateway Server isn't on the advisory list; its
readme (secure-gateway-server-readme.html, which renders SGS_README.csv:
build number, type, release note) is read as a third source. Its security
notes are upgrades of bundled components (Nginx, 7-Zip, JRE, ...); every
CVE a note names becomes a record with the "Secure Gateway Server"
product, fixed in the earliest build naming it. The CSV has no dates, so
each CVE's dates and CVSS come from its cve.org record.

(The previous version of this collector scraped ManageEngine's
Vulnerability Manager Plus patch database, which catalogues *other*
vendors' vulnerabilities -- Chrome, Windows, Adobe -- not ManageEngine's.)
"""

from datetime import datetime, timedelta, timezone
import csv
import io
import json
import re
import time

import httpx
from playwright.sync_api import sync_playwright

from app.collectors import nvd
from app.collectors.base import BaseCollector, default_window_start
from app.collectors.cvss import best_cveorg_cvss
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

ADVISORY_PAGE_URL = "https://www.manageengine.com/security/advisory/"
ADVISORY_API_URL = (
    "https://securitycontact.manageengine.com/publiccve"
    "?host=me&from={first}&limit={limit}"
    "&criteria=(For_product_search%3D%3D0)"
)
CVEORG_API = "https://cveawg.mitre.org/api/cve/{cve_id}"
# ManageEngine's (Zoho Corp's) CNA identifier. It also assigns CVEs for
# other Zoho products, so NVD finds are only kept for ManageEngine ones.
MANAGEENGINE_NVD_SOURCE_ID = "0fc0942c-577d-436f-ae8e-945763c79b02"
NVD_MAX_RANGE = timedelta(days=119)
HTTP_TIMEOUT = 30.0
PAGE_SIZE = 100

SGS_PRODUCT = "Secure Gateway Server"
SGS_README_URL = (
    "https://www.manageengine.com/products/desktop-central/"
    "secure-gateway-server-readme.html"
)
SGS_README_CSV_URL = (
    "https://download.manageengine.com/products/desktop-central/"
    "97943606/SGS_README.csv"
)
# Gap between cve.org requests made for the SGS readme's CVEs.
CVEORG_REQUEST_GAP = 1.0
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "none": "None",
}

# ManageEngine's official product list (securitycontact.manageengine.com
# /products, the product filter on the advisory page), minus its "None"
# placeholder, with its duplicate spellings (DataSecurity Plus, SPMP,
# LOG360UEBA, Remote Monitoring and Management) folded into the real
# product. "Vulnerability Patch Manager" isn't an official name (the
# product is Vulnerability Manager Plus) but is kept because it's
# monitored. Each name maps to the first line whose pattern it matches,
# so MSP / UEBA editions come before their base product.
PRODUCT_LINES: list[tuple[str, str]] = [
    ("Access Manager Plus", r"Access Manager Plus"),
    ("AD360", r"\bAD ?360\b"),
    ("ADAudit Plus", r"ADAudit Plus"),
    ("ADManager Plus", r"ADManager Plus"),
    ("ADSelfService Plus", r"ADSelfService Plus"),
    ("Analytics Plus", r"Analytics Plus"),
    ("AppCreator", r"AppCreator"),
    ("Application Control Plus", r"Application Control Plus"),
    ("Applications Manager", r"Applications Manager"),
    ("Archive Manager", r"Archive Manager"),
    ("Asset Explorer", r"Asset ?Explorer"),
    ("Browser Security Plus", r"Browser Security Plus"),
    ("Cloud Security Plus", r"Cloud Security Plus"),
    ("Data Security Plus", r"Data ?Security Plus"),
    ("DDI Central", r"DDI Central"),
    ("Device Control Plus", r"Device Control Plus"),
    ("Endpoint Central MSP", r"Endpoint Central MSP|Desktop Central MSP"),
    ("Endpoint Central", r"Endpoint Central|Desktop Central"),
    ("Endpoint DLP Plus", r"Endpoint DLP Plus"),
    ("EventLog Analyzer", r"EventLog Analyzer"),
    ("Exchange Reporter Plus", r"Exchange Reporter Plus"),
    ("Firewall Analyzer", r"Firewall Analyzer"),
    ("Key Manager Plus", r"Key Manager Plus"),
    ("Log360 UEBA", r"Log ?360 ?UEBA"),
    ("Log360", r"\bLog ?360\b"),
    ("M365 Manager Plus", r"M365 Manager Plus|O365 Manager Plus"),
    ("M365 Security Plus", r"M365 Security Plus|O365 Security Plus"),
    ("Malware Protection Plus", r"Malware Protection Plus"),
    ("Mobile Device Manager Plus MSP", r"Mobile Device Manager Plus MSP"),
    ("Mobile Device Manager Plus", r"Mobile Device Manager Plus"),
    ("NetFlow Analyzer", r"NetFlow Analyzer"),
    ("Network Configuration Manager", r"Network Configuration Manager"),
    ("OpManager", r"OpManager"),
    ("OpUtils", r"OpUtils"),
    ("OS Deployer", r"OS Deployer"),
    ("PAM360", r"PAM ?360"),
    ("Password Manager Pro", r"Password Manager Pro"),
    ("Patch Connect Plus", r"Patch Connect Plus"),
    ("Patch Manager Plus", r"Patch Manager Plus"),
    ("Ransomware Protection Plus", r"Ransomware Protection Plus"),
    ("RecoveryManager Plus", r"Recovery ?Manager Plus"),
    ("Remote Access Plus", r"Remote Access Plus"),
    # Endpoint Central component, not on the official product list;
    # collected from its own readme (see SGS_README_CSV_URL).
    ("Secure Gateway Server", r"Secure Gateway Server"),
    ("RMM Central", r"RMM Central|Remote Monitoring and Management"),
    ("ServiceDesk Plus MSP", r"ServiceDesk Plus MSP"),
    ("ServiceDesk Plus", r"ServiceDesk Plus"),
    ("SharePoint Manager Plus", r"SharePoint Manager Plus|\bSPMP\b"),
    ("SupportCenter Plus", r"SupportCenter Plus"),
    ("Vulnerability Manager Plus", r"Vulnerability Manager Plus"),
    ("Vulnerability Patch Manager", r"Vulnerability Patch Manager"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]


def product_line(name: str) -> str | None:
    """The ManageEngine product line a product name belongs to, or None
    if it isn't one of ManageEngine's products."""
    cleaned = " ".join(name.split())
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        if pattern.search(cleaned):
            return line
    return None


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


def _in_window(record: AdvisoryRecord, cutoff: datetime) -> bool:
    """Released / published in the window, or revised in it (updated_at:
    the latest of release, list addition and the CNA's own dateUpdated)."""
    return bool(
        (record.published_at and record.published_at >= cutoff)
        or (record.updated_at and record.updated_at >= cutoff)
    )


def _parse_date(value: str | None, fmt: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _cna_cvss(record: dict | None) -> tuple[float | None, str | None, str | None]:
    """(score, severity, vector) from the CNA's own CVSS: the newest
    version across all its metrics entries (app/collectors/cvss.py)."""
    cna = ((record or {}).get("containers") or {}).get("cna") or {}
    metrics = cna.get("metrics") or []
    score, severity, version = best_cveorg_cvss(metrics)
    if score is None:
        return None, None, None
    key = {"4.0": "cvssV4_0", "3.1": "cvssV3_1", "3.0": "cvssV3_0", "2.0": "cvssV2_0"}[version]
    vector = next(
        (m[key].get("vectorString") for m in metrics if (m.get(key) or {}).get("baseScore") is not None),
        None,
    )
    return score, severity, vector


class ManageEngineCollector(BaseCollector):
    vendor = "ManageEngine"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days
        # Every advisory-list entry by CVE, whatever its date (set by
        # _fetch_advisories).
        self._listed_items: dict[str, list[dict]] = {}

    def fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        records: list[AdvisoryRecord] = []

        now = datetime.now(timezone.utc)
        # Default: advisories released so far in the last 365
        # days (default_window_start), plus listed CVEs whose CVE record the CNA
        # revised in that time (a score added after publication, ...).
        # Pass lookback_days explicitly for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        try:
            advisories, listed = self._fetch_advisories(cutoff)
            all_listed = self._listed_items
        except Exception as exc:
            self.add_issue(
                item_id=None,
                message=f"ManageEngine advisory list failed: {exc}",
            )
            # Without the list, NVD finds can't be told apart from
            # CVEs ManageEngine released before the cutoff.
            return records

        # CVEs whose NVD entry changed in the window: candidates for a CNA
        # revision (NVD's lastModified also moves on NVD's own analysis,
        # so each is kept only if the CNA's dateUpdated is in the window).
        try:
            modified_ids = set(self._discover_nvd_cve_ids(cutoff, now, modified=True))
        except Exception as exc:
            self.add_issue(
                item_id=None,
                message=f"Failed to list revised ManageEngine CVEs from NVD: {exc}",
            )
            modified_ids = set()
        revised = {
            cve_id: all_listed[cve_id]
            for cve_id in sorted(modified_ids)
            if cve_id in all_listed and cve_id not in advisories
        }

        with httpx.Client(timeout=HTTP_TIMEOUT) as client:
            for cve_id, items in [*advisories.items(), *revised.items()]:
                try:
                    record = self._build_from_advisory(
                        client, cve_id, items
                    )
                    if _in_window(record, cutoff):
                        records.append(record)
                except Exception as exc:
                    self.add_issue(
                        item_id=cve_id,
                        message=f"Could not normalize ManageEngine advisory: {exc}",
                    )

            try:
                nvd_ids = self._discover_nvd_cve_ids(cutoff, now)
            except Exception as exc:
                self.add_issue(
                    item_id=None,
                    message=f"Failed to list ManageEngine-assigned CVEs from NVD: {exc}",
                )
                nvd_ids = []

            for cve_id in dict.fromkeys([*nvd_ids, *sorted(modified_ids)]):
                if cve_id in listed:
                    continue
                try:
                    record = self._build_from_cveorg(client, cve_id)
                except Exception as exc:
                    self.add_issue(
                        item_id=cve_id,
                        message=f"Failed to fetch cve.org record: {exc}",
                    )
                    continue
                if record is not None and _in_window(record, cutoff):
                    records.append(record)

            try:
                sgs_records = self._fetch_sgs_records(client, cutoff)
            except Exception as exc:
                self.add_issue(
                    item_id=None,
                    message=f"Secure Gateway Server readme failed: {exc}",
                )
                sgs_records = []

            # A CVE already collected above (not expected -- the readme's
            # CVEs are bundled components') gets the SGS product added
            # rather than a second record overwriting the first.
            by_cve = {record.advisory_id: record for record in records}
            for sgs_record in sgs_records:
                existing = by_cve.get(sgs_record.advisory_id)
                if existing is None:
                    records.append(sgs_record)
                    by_cve[sgs_record.advisory_id] = sgs_record
                elif all(p.name != SGS_PRODUCT for p in existing.products):
                    existing.products.extend(sgs_record.products)

        return records

    def _fetch_sgs_records(
        self,
        client: httpx.Client,
        cutoff: datetime,
    ) -> list[AdvisoryRecord]:
        """One record per CVE the Secure Gateway Server readme names,
        dated by its cve.org record (the readme has no dates) and kept
        when published or updated on/after cutoff. A CVE with no cve.org
        record yet is kept undated rather than dropped."""
        response = client.get(SGS_README_CSV_URL)
        response.raise_for_status()

        # CVE -> (earliest fixing build, that build's note naming it).
        fixes: dict[str, tuple[int, str]] = {}
        for row in csv.DictReader(io.StringIO(response.text)):
            note = " ".join((row.get("ReleaseNotes") or "").split())
            build = (row.get("BuildNumber") or "").strip()
            if not build.isdigit():
                continue
            for match in CVE_PATTERN.findall(note):
                cve_id = match.upper()
                if cve_id not in fixes or int(build) < fixes[cve_id][0]:
                    fixes[cve_id] = (int(build), note)

        records: list[AdvisoryRecord] = []

        for index, (cve_id, (build, note)) in enumerate(sorted(fixes.items())):
            if index:
                time.sleep(CVEORG_REQUEST_GAP)
            try:
                cveorg = self._fetch_cveorg(client, cve_id)
            except Exception as exc:
                self.add_issue(
                    item_id=cve_id,
                    message=f"Failed to fetch cve.org record: {exc}",
                )
                cveorg = None

            record = self._build_sgs_record(cve_id, build, note, cveorg)

            if (
                record.published_at is None
                or record.published_at >= cutoff
                or (record.updated_at is not None and record.updated_at >= cutoff)
            ):
                records.append(record)

        return records

    def _build_sgs_record(
        self,
        cve_id: str,
        build: int,
        note: str,
        cveorg: dict | None,
    ) -> AdvisoryRecord:
        metadata = (cveorg or {}).get("cveMetadata") or {}
        cna = ((cveorg or {}).get("containers") or {}).get("cna") or {}

        cve_description = next(
            (
                d.get("value")
                for d in cna.get("descriptions") or []
                if str(d.get("lang", "")).startswith("en") and d.get("value")
            ),
            None,
        )

        cvss, severity, vector = _cna_cvss(cveorg)
        severity = severity or _severity_from_cvss(cvss)

        published_at = _parse_iso(metadata.get("datePublished"))
        # The CNA's own dateUpdated (a revision of the CVE), not the
        # record's, which moves whenever an ADP such as CISA edits its part
        # (that pulled 2021 OpenSSL CVEs into a 2026 window).
        updated_at = (
            _parse_iso((cna.get("providerMetadata") or {}).get("dateUpdated"))
            or _parse_iso(metadata.get("dateUpdated"))
            or published_at
        )
        if published_at and (updated_at is None or updated_at < published_at):
            updated_at = published_at

        component = re.search(
            r"Upgraded (?:the )?(.+?) component",
            note,
            re.IGNORECASE,
        )
        subject = (
            cna.get("title")
            or (f"{component.group(1)} vulnerability" if component else None)
            or cve_id
        )

        description = "\n\n".join(
            part
            for part in (
                cve_description,
                f"{SGS_PRODUCT} build {build}: {note}",
            )
            if part
        )

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=f"{SGS_PRODUCT}: {subject}"[:500],
            description=description,
            cves=[cve_id],
            cve_details=[CVEImpact(cve_id=cve_id, cvss=cvss, severity=severity)],
            cvss=cvss,
            severity=severity,
            products=[
                ProductImpact(
                    name=SGS_PRODUCT,
                    remediation=f"Fixed in build {build}",
                    status="affected",
                )
            ],
            published_at=published_at,
            updated_at=updated_at,
            source_url=SGS_README_URL,
            source_type="html",
            source_data={
                "source": "sgs_readme",
                "fixed_build": build,
                "release_note": note,
                "cvss_vector": vector,
                "cve_assigner": metadata.get("assignerShortName"),
                "cve_state": metadata.get("state"),
            },
            collected_at=datetime.now(timezone.utc),
        )

    def _fetch_advisories(
        self,
        cutoff: datetime,
    ) -> tuple[dict[str, list[dict]], set[str]]:
        """Advisory list entries released on/after cutoff, grouped by CVE
        (ManageEngine occasionally lists one CVE twice), plus every CVE
        on the list regardless of date. The whole list (a few hundred
        entries) is read so NVD discovery can skip CVEs ManageEngine
        released before the cutoff even when their CVE was only
        published after it. Every entry, whatever its date, is kept in
        self._listed_items (for CVEs revised later)."""
        by_cve: dict[str, list[dict]] = {}
        listed: set[str] = set()
        self._listed_items = {}

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(
                    ADVISORY_PAGE_URL,
                    wait_until="domcontentloaded",
                    timeout=60000,
                )
                first = 1
                while True:
                    body = page.evaluate(
                        "url => fetch(url, {cache: 'no-store'}).then(r => r.text())",
                        ADVISORY_API_URL.format(first=first, limit=PAGE_SIZE),
                    )
                    batch = (json.loads(body) if body else {}).get("data") or []
                    for item in batch:
                        cve_id = (item.get("CVE_ID") or "").strip().upper()
                        if not cve_id:
                            continue
                        listed.add(cve_id)
                        self._listed_items.setdefault(cve_id, []).append(item)
                        released = _parse_date(item.get("Fixed"), "%d-%b-%Y")
                        if released is not None and released >= cutoff:
                            by_cve.setdefault(cve_id, []).append(item)
                    if len(batch) < PAGE_SIZE:
                        break
                    first += PAGE_SIZE
            finally:
                browser.close()

        if not listed:
            raise ValueError("advisory list came back empty")

        return by_cve, listed

    @staticmethod
    def _fetch_cveorg(client: httpx.Client, cve_id: str) -> dict | None:
        for attempt in range(3):
            if attempt:
                time.sleep(2.0 * attempt)
            try:
                response = client.get(CVEORG_API.format(cve_id=cve_id))
                if response.status_code == 404:
                    return None
                response.raise_for_status()
                return response.json()
            except httpx.HTTPError:
                if attempt == 2:
                    raise
        return None

    @staticmethod
    def _advisory_products(items: list[dict]) -> list[ProductImpact]:
        """Products named by the advisory entries: the main product with
        the entry's fixed version, plus any extra products, each with its
        own fixed version when Product_specific_details gives one
        ("Firewall Analyzer|<url>|01-Sep-2026|12.8.711")."""
        fixed_by_product: dict[str, str | None] = {}

        for item in items:
            main = ((item.get("Product") or {}).get("display_value") or "").strip()
            if main:
                fixed_by_product.setdefault(main, (item.get("Version") or "").strip() or None)
            for extra in item.get("Product_list") or []:
                name = (extra.get("display_value") or "").strip()
                if name:
                    fixed_by_product.setdefault(name, None)
            for detail in item.get("Product_specific_details") or []:
                parts = (detail.get("display_value") or "").split("|")
                name = parts[0].strip()
                version = parts[3].strip() if len(parts) > 3 else ""
                if name and version:
                    fixed_by_product[name] = version

        by_line: dict[str, ProductImpact] = {}
        for name, fixed in fixed_by_product.items():
            line = product_line(name) or name
            impact = by_line.setdefault(
                line, ProductImpact(name=line, status="affected")
            )
            if fixed and fixed not in impact.not_affected_versions:
                impact.not_affected_versions.append(fixed)

        for impact in by_line.values():
            if impact.not_affected_versions:
                impact.remediation = (
                    "Upgrade to version "
                    + " / ".join(impact.not_affected_versions)
                    + " or later."
                )
        return list(by_line.values())

    def _build_from_advisory(
        self, client: httpx.Client, cve_id: str, items: list[dict]
    ) -> AdvisoryRecord:
        item = items[0]
        cveorg = self._fetch_cveorg(client, cve_id)
        cna = ((cveorg or {}).get("containers") or {}).get("cna") or {}
        cvss, cvss_severity, vector = _cna_cvss(cveorg)

        # ManageEngine's own rating first; "Being Analyzed" or a missing
        # rating falls back to the CNA's rating, then to the standard
        # rating for the CVSS score, and is left empty without either.
        severity = (
            SEVERITY_MAP.get((item.get("CVSS_Severity_Rating") or "").strip().lower())
            or cvss_severity
            or _severity_from_cvss(cvss)
        )

        # "Fixed" is what the advisory page shows as "Released on". The
        # entry is added to the list (and the CVE published) later, and
        # the CNA can revise the CVE after that, so updated is the latest
        # of those -- never earlier than the release date.
        published_at = min(
            filter(None, (_parse_date(i.get("Fixed"), "%d-%b-%Y") for i in items)),
            default=None,
        )
        updated_candidates = [
            published_at,
            *(_parse_date((i.get("Added_Time") or "")[:11], "%d-%b-%Y") for i in items),
            _parse_iso((cna.get("providerMetadata") or {}).get("dateUpdated")),
        ]
        updated_at = max(filter(None, updated_candidates), default=None)

        description = (item.get("Summary") or "").strip() or next(
            (d.get("value") for d in cna.get("descriptions") or [] if d.get("value")),
            None,
        )
        products = self._advisory_products(items)
        title = (item.get("ADVISORY") or "").strip() or cve_id
        if products:
            title = f"{title} in {', '.join(p.name for p in products)}"

        source_url = ((item.get("CVE_Details_Link") or {}).get("url") or "").strip() or (
            f"https://www.cve.org/CVERecord?id={cve_id}"
        )

        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=title,
            description=description,
            cves=[cve_id],
            cve_details=[CVEImpact(cve_id=cve_id, cvss=cvss, severity=severity)],
            cvss=cvss,
            severity=severity,
            products=products,
            published_at=published_at,
            updated_at=updated_at,
            source_url=source_url,
            source_type="api",
            source_data={
                "manageengine_severity": item.get("CVSS_Severity_Rating"),
                # ManageEngine's own rating ("Being Analyzed" -> None).
                "vendor_severity": SEVERITY_MAP.get(
                    (item.get("CVSS_Severity_Rating") or "").strip().lower()
                ),
                "fixed_version": item.get("Version"),
                "cvss_vector": vector,
            },
            collected_at=datetime.now(timezone.utc),
        )

    def _build_from_cveorg(
        self, client: httpx.Client, cve_id: str
    ) -> AdvisoryRecord | None:
        """A ManageEngine CVE that isn't on the advisory list yet, built
        from its cve.org record. Other Zoho products the same CNA covers
        (e.g. Zoho Mail's WordPress plugin) are skipped."""
        cveorg = self._fetch_cveorg(client, cve_id)
        if not cveorg or cveorg.get("cveMetadata", {}).get("state") != "PUBLISHED":
            return None
        cna = cveorg["containers"]["cna"]
        description = next(
            (d.get("value") for d in cna.get("descriptions") or [] if d.get("value")),
            None,
        )

        by_line: dict[str, ProductImpact] = {}
        for affected in cna.get("affected") or []:
            line = product_line(affected.get("product") or "")
            if line is None:
                continue
            impact = by_line.setdefault(line, ProductImpact(name=line, status="affected"))
            for version in affected.get("versions") or []:
                value = version.get("version")
                if not value:
                    continue
                if version.get("status") == "affected" and value not in impact.affected_versions:
                    impact.affected_versions.append(value)
                elif version.get("status") == "unaffected" and value not in impact.not_affected_versions:
                    impact.not_affected_versions.append(value)
        if not by_line:
            return None

        cvss, severity, vector = _cna_cvss(cveorg)
        severity = severity or _severity_from_cvss(cvss)
        published_at = _parse_iso(cveorg["cveMetadata"].get("datePublished"))
        updated_at = _parse_iso((cna.get("providerMetadata") or {}).get("dateUpdated"))
        if published_at and (updated_at is None or updated_at < published_at):
            updated_at = published_at

        products = list(by_line.values())
        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=cve_id,
            title=(cna.get("title") or f"Vulnerability in {', '.join(p.name for p in products)}"),
            description=description,
            cves=[cve_id],
            cve_details=[CVEImpact(cve_id=cve_id, cvss=cvss, severity=severity)],
            cvss=cvss,
            severity=severity,
            products=products,
            published_at=published_at,
            updated_at=updated_at,
            source_url=f"https://www.cve.org/CVERecord?id={cve_id}",
            source_type="api",
            source_data={"cvss_vector": vector, "not_on_advisory_list_yet": True},
            collected_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _discover_nvd_cve_ids(start: datetime, end: datetime, *, modified: bool = False) -> list[str]:
        """CVE IDs ManageEngine's CNA published (modified=True: whose NVD
        entry last changed) between start and end, from NVD (discovery
        only)."""
        start_key, end_key = ("lastModStartDate", "lastModEndDate") if modified else ("pubStartDate", "pubEndDate")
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
                        "sourceIdentifier": MANAGEENGINE_NVD_SOURCE_ID,
                        start_key: window_start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                        end_key: window_end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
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
