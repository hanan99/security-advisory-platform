"""
Cisco security advisories collector

Source: the JSON API behind
https://sec.cloudapps.cisco.com/security/center/publicationListing.x
(the same one the page itself calls), which gives discovery data: dates,
Cisco's qualitative severity, and the CVE list. Each in-scope advisory's
CSAF document is then fetched for what the listing lacks -- per-CVE
CVSS v3 scores, the full summary, and affected products/versions. One
AdvisoryRecord is emitted per Cisco advisory (its own `identifier` is
already a stable, unique per-bulletin ID, same pattern as QNAP/Nutanix);
the advisory-level cvss is the highest of its CVEs' scores.
"""

from datetime import datetime, timedelta, timezone
import re
from urllib.parse import urlencode

import httpx

from app.collectors.base import BaseCollector, default_window_start
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)

CISCO_API = (
    "https://sec.cloudapps.cisco.com/security/center/publicationService.x"
)
CISCO_CSAF_URL = (
    "https://sec.cloudapps.cisco.com/security/center/contentjson/"
    "CiscoSecurityAdvisory/{advisory_id}/csaf/{advisory_id}.json"
)
HTTP_TIMEOUT = 30.0

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    # Cisco's "Informational" advisories carry no CVSS score; store them
    # as "None" (the CVSS qualitative rating for 0.0), the same as Palo
    # Alto's informational bulletins, rather than a separate "Info".
    "informational": "None",
    # CVSS v3 baseSeverity for a 0.0 score.
    "none": "None",
}


def _normalize_severity(raw: str | None) -> str | None:
    if not raw:
        return None
    return SEVERITY_MAP.get(raw.strip().lower())


def _parse_cisco_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


# Cisco's own product names are very granular ("Cisco Secure Firewall
# Threat Defense (FTD) Software", "Cisco Catalyst SD-WAN Controller",
# one entry per switch series, ...). Products are tracked per product
# line instead: each detailed name maps to the first line whose pattern
# it matches, so order matters -- more specific lines come before the
# broader ones they overlap with (Catalyst Center / Catalyst SD-WAN
# before Catalyst, Nexus Dashboard before Nexus, ...).
PRODUCT_LINES: list[tuple[str, str]] = [
    # Networking
    ("Catalyst Center", r"Catalyst Center|DNA Center"),
    ("Catalyst SD-WAN", r"SD-WAN|vEdge|vManage|vSmart|vBond|vContainer"),
    ("Wireless", r"Aironet|Wireless|WLAN|Airespace|Catalyst 9800"),
    ("Catalyst", r"Catalyst"),
    ("Meraki", r"Meraki"),
    ("ACI", r"\bACI\b|Application Policy Infrastructure Controller|APIC"),
    ("Nexus Dashboard", r"Nexus Dashboard|Data Center Network Manager|DCNM"),
    ("Nexus", r"Nexus|NX-OS|\bMDS\b"),
    ("IOS XE", r"IOS XE"),
    ("IOS XR", r"IOS XR|\bASR 9\d{3}|\bNCS\b|Network Convergence System"),
    ("IOS", r"(?:^|\s)IOS(?:\s|$)|IOS ROMMON|IOS XG"),
    ("Small Business", r"Small Business|\bRV\d{3}|\b(?:250|350X?|550X)\b|FindIT|Business \d{3}"),
    ("Industrial IoT", r"Industrial|IoT|IOx|Connected Grid|CGR\d|CG-OS"),
    ("Crosswork", r"Crosswork|WAN Automation Engine|\bWAE\b"),
    ("Network Services Orchestrator (NSO)", r"Network Services Orchestrator|\bNSO\b|ConfD"),
    ("Prime Infrastructure", r"Prime Infrastructure|Evolved Programmable Network Manager|EPNM"),
    ("Optical Networking", r"\bONS\b|Optical|Transport Controller"),
    ("Mobile Packet Core", r"Ultra|StarOS|Packet Core|\bASR 5\d{3}"),
    ("Cable (cBR-8)", r"cBR-8|Cable|Broadband"),
    # Security
    ("Secure Firewall ASA", r"Adaptive Security Appliance|\bASA\b|\bPIX\b"),
    ("Secure Firewall Threat Defense (FTD)", r"Threat Defense|\bFTD\b"),
    ("Secure Firewall Management Center (FMC)", r"Firewall Management Center|\bFMC\b|Firepower Management|Terminal Services Agent"),
    ("Firepower (FXOS)", r"FXOS|Firepower|Sourcefire"),
    ("Identity Services Engine (ISE)", r"Identity Services Engine|\bISE\b"),
    ("Secure Email and Web Manager", r"Email and Web Manager|Content Security Management"),
    ("Secure Email", r"Secure Email|Email Security|IronPort"),
    ("Secure Web Appliance", r"Secure Web Appliance|Web Security Appliance"),
    ("Secure Endpoint", r"Secure Endpoint|\bAMP\b|Advanced Malware Protection"),
    ("Secure Client (AnyConnect)", r"Secure Client|AnyConnect"),
    ("Secure Workload", r"Secure Workload|Tetration"),
    ("Cyber Vision", r"Cyber Vision"),
    ("Snort", r"Snort"),
    ("ClamAV", r"ClamAV"),
    ("Duo", r"\bDuo\b"),
    ("Umbrella", r"Umbrella"),
    ("ThousandEyes", r"ThousandEyes"),
    # Collaboration
    ("Contact Center", r"Contact Center|Finesse|Unified Intelligence Center|Customer Voice Portal|Enterprise Chat and Email|\bUCCX\b|\bUCCE\b"),
    ("Unified Communications Manager", r"Unified Communications Manager|Unified CM|\bCUCM\b|Session Management Edition"),
    ("Unity Connection", r"Unity Connection"),
    ("Webex", r"Webex|WebEx|Slido"),
    ("TelePresence & RoomOS", r"RoomOS|TelePresence|Telepresence|Meeting Management|Meeting Server|Acano|Expressway|Video Communication Server"),
    ("Jabber", r"Jabber"),
    ("IP Phones", r"IP Phone|IP Conference Phone|Analog Telephone|\bATA\b|Session Initiation Protocol|\bSIP\b"),
    ("BroadWorks", r"BroadWorks"),
    # Data center & compute
    ("UCS", r"Unified Computing System|\bUCS\b|Integrated Management Controller|HyperFlex"),
    ("Intersight", r"Intersight"),
    ("NFVIS", r"Enterprise NFV|\bNFVIS\b|Enterprise Network Compute System"),
    # Other
    ("Smart Licensing", r"Smart Software Manager|Smart Licensing|License"),
    ("AppDynamics", r"AppDynamics"),
    ("Splunk", r"Splunk"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]


def product_line(name: str) -> str:
    """The product line a detailed Cisco product name belongs to. Names
    no line covers keep their own name, minus the "Cisco" prefix and
    "Software" suffix, so a new product still shows up rather than being
    dropped."""
    cleaned = _clean_name(name)
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        if pattern.search(cleaned):
            return line
    cleaned = re.sub(r"^Cisco\s+", "", cleaned, flags=re.IGNORECASE)
    return re.sub(r"\s+Software$", "", cleaned, flags=re.IGNORECASE)


def _clean_name(name: str) -> str:
    # Cisco has stray double spaces in some names ("Cisco  UCS Invicta").
    return " ".join(name.split())


def _csaf_product_names(product_tree: dict) -> dict[str, tuple[str, str | None]]:
    """Map each CSAF product_id to (product name, version).

    Leaves normally sit under vendor > product_family > product_version
    > service_pack, where the family is the product and the leaf is the
    exact version; some products are a bare product_name leaf with no
    version. Platform-specific IDs ("FTD 7.0.0 when installed on
    Firepower 2100") only exist in `relationships` and are folded into
    the product/version they reference.
    """
    names: dict[str, tuple[str, str | None]] = {}

    def walk(branches: list[dict], product: str | None) -> None:
        for branch in branches:
            name = _clean_name(branch.get("name") or "")
            if branch.get("category") in ("product_family", "product_name"):
                product = name
                current = name
            else:
                current = product
            leaf = branch.get("product")
            if leaf and current:
                version = None if leaf.get("name") == current else leaf.get("name")
                names[leaf["product_id"]] = (current, version)
            walk(branch.get("branches") or [], current)

    walk(product_tree.get("branches") or [], None)

    for relation in product_tree.get("relationships") or []:
        base = names.get(relation.get("product_reference"))
        product_id = (relation.get("full_product_name") or {}).get("product_id")
        if base and product_id:
            names[product_id] = base

    return names


def _apply_csaf(record: AdvisoryRecord, csaf: dict) -> AdvisoryRecord:
    """Fill in per-CVE CVSS, the full description, and affected products
    from the advisory's CSAF document, which the listing API lacks."""
    product_names = _csaf_product_names(csaf.get("product_tree") or {})

    cve_details: dict[str, CVEImpact] = {}
    cvss_vectors: dict[str, str] = {}
    affected_ids: list[str] = []

    for vuln in csaf.get("vulnerabilities") or []:
        cve_id = (vuln.get("cve") or "").upper()
        if not CVE_PATTERN.fullmatch(cve_id):
            continue

        cvss_v3 = next(
            (
                score["cvss_v3"]
                for score in vuln.get("scores") or []
                if score.get("cvss_v3")
            ),
            {},
        )
        cve_details[cve_id] = CVEImpact(
            cve_id=cve_id,
            cvss=cvss_v3.get("baseScore"),
            severity=_normalize_severity(cvss_v3.get("baseSeverity"))
            or record.severity,
        )
        if cvss_v3.get("vectorString"):
            cvss_vectors[cve_id] = cvss_v3["vectorString"]

        affected_ids.extend(
            (vuln.get("product_status") or {}).get("known_affected") or []
        )

    # Group affected versions under their product line, keeping Cisco's
    # own (release) ordering. IDs the product tree doesn't define --
    # Cisco's CSAF occasionally references one -- are skipped.
    versions_by_product: dict[str, list[str]] = {}
    for product_id in affected_ids:
        if product_id not in product_names:
            continue
        product, version = product_names[product_id]
        versions = versions_by_product.setdefault(product_line(product), [])
        if version and version not in versions:
            versions.append(version)

    products = [
        ProductImpact(name=name, affected_versions=versions)
        for name, versions in versions_by_product.items()
    ]

    summary = next(
        (
            note.get("text")
            for note in (csaf.get("document") or {}).get("notes") or []
            if note.get("category") == "summary" and note.get("text")
        ),
        None,
    )

    if not cve_details:
        # No usable vulnerabilities section: keep the listing's CVEs.
        return record.model_copy(
            update={
                "description": _clean_text(summary) or record.description,
                "products": products or record.products,
            }
        )

    scores = [cve.cvss for cve in cve_details.values() if cve.cvss is not None]

    return record.model_copy(
        update={
            "description": _clean_text(summary) or record.description,
            "cves": sorted(cve_details),
            "cve_details": [cve_details[cve_id] for cve_id in sorted(cve_details)],
            "cvss": max(scores) if scores else None,
            "products": products,
            "source_data": {
                **(record.source_data or {}),
                "cvss_vectors": cvss_vectors,
            },
        }
    )


def _clean_text(text: str | None) -> str | None:
    if not text:
        return None
    return text.replace("\r\n", "\n").strip()


class CiscoCollector(BaseCollector):
    vendor = "Cisco"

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
        # Default: everything published or updated in the
        # last 365 days (default_window_start). Pass
        # lookback_days explicitly for a rolling window instead (e.g. 1
        # for a daily incremental sync).
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        limit = 100
        offset = 0
        total_count: int | None = None
        reached_cutoff = False

        list_client = httpx.Client(timeout=HTTP_TIMEOUT)
        try:
            while not reached_cutoff and (
                total_count is None or offset < total_count
            ):
                batch = self._fetch_page(list_client, offset, limit)

                if not batch:
                    if offset == 0:
                        # Cisco lists ~5k advisories: an empty first page
                        # means the API broke or changed.
                        self.require_items(0, "Cisco advisory listing")
                    else:
                        # Stopped before the window's start was reached.
                        self.incomplete = True
                        self.add_issue(
                            item_id=None,
                            message=(
                                f"Cisco listing ended early at {offset} of "
                                f"{total_count} advisories: older ones in the window not read"
                            ),
                        )
                    break

                if total_count is None:
                    total_count = batch[0].get(
                        "totalCount", len(batch)
                    )

                for item in batch:
                    # The listing is sorted by lastPublished, newest
                    # first, so once an item's last activity predates the
                    # cutoff, nothing after it can be in range -- stop
                    # instead of paging through Cisco's full ~5k-bulletin
                    # history.
                    last_activity = _parse_cisco_datetime(
                        item.get("lastPublished")
                    ) or _parse_cisco_datetime(item.get("firstPublished"))
                    if last_activity is not None and last_activity < cutoff:
                        reached_cutoff = True
                        break

                    try:
                        record = self._item_to_record(item)
                    except Exception as exc:
                        self.add_issue(
                            item_id=item.get("identifier"),
                            message=(
                                f"Could not normalize Cisco advisory: "
                                f"{exc}"
                            ),
                        )
                        continue

                    if record is None:
                        continue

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

                offset += limit

        except Exception as exc:
            # Pages after this one are unread: part of the window missing.
            self.incomplete = True
            self.add_issue(
                item_id=None,
                message=(
                    f"Cisco advisory listing failed after "
                    f"{len(records)} advisories already fetched: {exc}"
                ),
            )
        finally:
            list_client.close()

        with httpx.Client(timeout=HTTP_TIMEOUT) as client:
            for index, record in enumerate(records):
                try:
                    csaf = self._fetch_csaf(client, record.advisory_id)
                    records[index] = _apply_csaf(record, csaf)
                except Exception as exc:
                    # Keep the listing-only record (CVEs, severity, dates
                    # are still right) rather than dropping the advisory.
                    # It has no products: saving keeps the existing links.
                    records[index] = record.model_copy(update={"products_complete": False})
                    self.add_issue(
                        item_id=record.advisory_id,
                        message=(
                            "Could not load Cisco CSAF details "
                            f"(CVSS, products): {exc}"
                        ),
                    )

        return records

    def _fetch_csaf(self, client: httpx.Client, advisory_id: str) -> dict:
        """The advisory's CSAF document (shared retries: 429 / 5xx with
        Retry-After, dropped connections, timeouts)."""
        url = CISCO_CSAF_URL.format(advisory_id=advisory_id)
        return self.http_get(client, url).json()

    def _fetch_page(self, client: httpx.Client, offset: int, limit: int) -> list[dict]:
        """Fetch one page of Cisco's advisory listing.

        The comma in publicationTypeIDs must go out literally: if it's
        percent-encoded (`1%2C3`, which is what urlencode() and httpx's
        `params=` produce by default) the endpoint answers 200 with an
        empty body instead of an error.
        """
        params = {
            "criteria": "exact",
            "cves": "",
            "keyword": "",
            "last_published_date": "",
            "limit": limit,
            "offset": offset,
            "publicationTypeIDs": "1,3",
            "securityImpactRatings": "",
            "sort": "-day_sir",
            "title": "",
        }
        url = f"{CISCO_API}?{urlencode(params, safe=',')}"

        # An empty body (seen when the request is malformed or Cisco is
        # having trouble) is retried once more after the HTTP retries.
        last_exc: Exception | None = None
        for attempt in range(2):
            if attempt:
                self.retry_sleep(self.RETRY_WAITS[0])
            response = self.http_get(client, url)
            if response.content:
                return response.json()
            last_exc = ValueError("empty response body")
        raise last_exc

    @staticmethod
    def _item_to_record(item: dict) -> AdvisoryRecord | None:
        # Match real IDs rather than splitting on commas: Cisco puts
        # placeholders like "--" in this field for CVE-less bulletins.
        cve_ids = sorted(
            {cve.upper() for cve in CVE_PATTERN.findall(item.get("cve") or "")}
        )

        # Not every Cisco publication covers a CVE (e.g. some hardening
        # releases don't) -- skip those, there's nothing to track.
        if not cve_ids:
            return None

        severity = _normalize_severity(item.get("severity"))

        cve_details = [
            CVEImpact(cve_id=cve_id, cvss=None, severity=severity)
            for cve_id in cve_ids
        ]

        published_at = _parse_cisco_datetime(item.get("firstPublished"))
        updated_at = (
            _parse_cisco_datetime(item.get("lastPublished"))
            or published_at
        )

        return AdvisoryRecord(
            vendor="Cisco",
            advisory_id=item["identifier"],
            title=item.get("title") or item["identifier"],
            description=item.get("summary"),
            cves=cve_ids,
            cve_details=cve_details,
            cvss=None,
            severity=severity,
            products=[],
            published_at=published_at,
            updated_at=updated_at,
            source_url=item.get("url")
            or (
                "https://sec.cloudapps.cisco.com/security/center/"
                f"content/CiscoSecurityAdvisory/{item['identifier']}"
            ),
            source_data={
                # Cisco's SIR (cvss.apply_severity_rule: ours is the band).
                "vendor_severity": severity,
                "cwe": item.get("cwe"),
                "cisco_bug_id": item.get("ciscoBugId"),
                "status": item.get("status"),
                "workarounds": item.get("workarounds"),
            },
            source_type="api",
            collected_at=datetime.now(timezone.utc),
        )
