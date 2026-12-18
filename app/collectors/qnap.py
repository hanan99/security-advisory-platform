"""
QNAP security advisories collector

Sources:
- QNAP's advisory list API (/api/v1/security-advisory/get-list, the one
  https://www.qnap.com/en/security-advisories itself calls): every
  advisory in one response, with its release ("publication") and last
  update dates, severity, CVE list and summary.
- Each advisory's detail page, for its "Affected products" line (product
  names and versions in QNAP's own terms) and the CVE JSON 5 record QNAP
  attaches there for each of its own CVEs.
- Those attached records carry each CVE's CVSS score. Advisories about
  third-party CVEs (Linux kernel, Samba, Apache, ...) have no attachments;
  those scores come from the CVE's cve.org record (its CNA, else CISA's
  ADP score).

Products are tracked per QNAP product line (QTS, QuTS Hero, Qsync
Central, ...), each with the versions the advisory names.
"""

from datetime import datetime, timedelta, timezone
import html
import re
import time

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, default_window_start
from app.collectors.cvss import NOT_AFFECTED, best_cveorg_cvss, is_not_affected
from app.models.advisory import (
    AdvisoryRecord,
    CVEImpact,
    ProductImpact,
)
from app.services.product_names import candidate

QNAP_BASE = "https://www.qnap.com"
LIST_API_URL = f"{QNAP_BASE}/api/v1/security-advisory/get-list"
DETAIL_URL_TEMPLATE = f"{QNAP_BASE}/en/security-advisory/{{slug}}"
CVEORG_API = "https://cveawg.mitre.org/api/cve/{cve_id}"
HTTP_TIMEOUT = 40.0
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/128.0 Safari/537.36"
    ),
    "Referer": f"{QNAP_BASE}/en/security-advisories",
}

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

SEVERITY_MAP = {
    "critical": "Critical",
    "important": "High",
    "high": "High",
    "moderate": "Medium",
    "medium": "Medium",
    "low": "Low",
    "none": "None",
}

# QNAP's software products, from the products its advisories have named
# over the years (third-party components such as OpenSSL, Samba or the
# Linux kernel are not products of their own -- those advisories name
# the affected QNAP OS). Each name maps to the first line whose pattern
# it matches, so more specific lines come first (QVR Pro Client before
# QVR Pro before QVR, Qsync Central before Qsync, ...). QTS, QuTS Hero
# and the other existing names are kept as-is.
PRODUCT_LINES: list[tuple[str, str]] = [
    # Operating systems
    ("QuTS Hero", r"QuTS ?hero"),
    ("QuTS Cloud", r"QuTS ?cloud"),
    ("QTS", r"\bQTS\b|QNAP (?:x86|ARM(?:64)?)[- ]based NAS"),
    ("QES", r"\bQES\b"),
    ("QSS", r"\bQSS\b"),
    ("QuRouter", r"QuRouter"),
    ("QuNetSwitch", r"QuNetSwitch"),
    ("QVP (QVR Pro)", r"\bQVP\b|QVR Pro appliance"),
    # Surveillance
    ("QVR Pro Client", r"QVR Pro Client"),
    ("QVR Smart Client", r"QVR Smart Client"),
    ("QVR Pro", r"QVR Pro"),
    ("QVR", r"\bQVR\b|VioStor"),
    ("QUSBCam2", r"QUSBCam"),
    # Backup, sync and storage apps
    ("Qsync Central", r"Qsync Central"),
    ("Qsync", r"\bQsync\b"),
    ("HBS 3 Hybrid Backup Sync", r"\bHBS\b|Hybrid Backup Sync"),
    ("Hyper Data Protector", r"Hyper Data Protector"),
    ("NetBak Replicator", r"NetBak"),
    ("MARS (Multi-Application Recovery Service)", r"\bMARS\b|Multi-Application Recovery"),
    ("Qfiling", r"Qfiling"),
    ("Hybrid Mount", r"Hybrid Mount"),
    # File, media and productivity apps
    ("File Station", r"File Station"),
    ("Qfile", r"\bQfile\b"),
    ("Photo Station", r"Photo Station"),
    ("QuMagie", r"QuMagie"),
    ("Video Station", r"Video Station"),
    ("Music Station", r"Music Station"),
    ("Media Streaming Add-on", r"Media Streaming"),
    ("Multimedia Console", r"Multimedia Console"),
    ("Download Station", r"Download Station"),
    # "Notes Station 3 3.9.14": the "3" is the name, not the version.
    ("Notes Station 3", r"Notes Station(?: 3(?![\w.]))?"),
    ("Qsirch", r"Qsirch"),
    ("HybridDesk Station", r"HybridDesk"),
    ("QcalAgent", r"QcalAgent"),
    ("QNAP AI Core", r"AI Core"),
    # Platform, network and security apps
    ("Container Station", r"Container Station"),
    ("Virtualization Station", r"Virtualization Station"),
    ("Network & Virtual Switch", r"Network (?:&|and) Virtual Switch"),
    ("QVPN Device Client", r"QVPN Device Client"),
    ("QVPN Service", r"QVPN"),
    ("QuFirewall", r"QuFirewall"),
    ("QuFTP Service", r"QuFTP"),
    ("QuLog Center", r"QuLog"),
    ("Notification Center", r"Notification Center"),
    ("License Center", r"License Center"),
    ("myQNAPcloud", r"myQNAPcloud"),
    ("Qfinder Pro", r"Qfinder"),
    ("QNAP Authenticator", r"QNAP Authenticator"),
    ("Helpdesk", r"Helpdesk"),
    ("Malware Remover", r"Malware Remover"),
    ("Security Counselor", r"Security Counselor"),
    ("Surveillance Station", r"Surveillance Station"),
]

_PRODUCT_LINE_PATTERNS = [
    (line, re.compile(pattern, re.IGNORECASE))
    for line, pattern in PRODUCT_LINES
]

# A comma-separated chunk that's only a version ("h5.3.x", "2.8.2")
# belongs to the product named before it ("QuTS hero h5.2.x, h5.3.x").
_VERSION_ONLY = re.compile(r"^(?:version\s+)?[a-z]?\d[\w.\-]*(?:\s*\(.*\))?$", re.IGNORECASE)


def _match_line(text: str) -> tuple[str, re.Match] | None:
    for line, pattern in _PRODUCT_LINE_PATTERNS:
        match = pattern.search(text)
        if match:
            return line, match
    return None


def product_line(name: str) -> str | None:
    matched = _match_line(" ".join(name.split()))
    return matched[0] if matched else None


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


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _clean_html(value: str | None) -> str | None:
    if not value:
        return None
    text = BeautifulSoup(html.unescape(value), "html.parser").get_text("\n")
    text = "\n".join(line.strip() for line in text.splitlines() if line.strip())
    return text or None


def _metric_cvss(metrics: list[dict]) -> float | None:
    """The newest CVSS version across all the entries (cvss.py)."""
    return best_cveorg_cvss(metrics)[0]


def _version_from(tail: str) -> str | None:
    """The version part of what follows a product name, e.g. " (for Mac)
    7.13.x" -> "7.13.x (for Mac)", " 5 version 5.5.x" -> "5.5.x",
    " add-on 500.1.x" -> "500.1.x". None when no version is given (as in
    "All QuTS hero NAS models" -- the whole phrase is kept then), except
    for scope phrases like "on specific ... running Kernel 5.10", which
    are kept as-is."""
    tail = " ".join(tail.split())
    # QSA-26-18: "3.9.14 and earlier and earlier"
    tail = re.sub(r"\b(and earlier)(?:\s+and earlier)+", r"\1", tail, flags=re.IGNORECASE)
    explicit = re.search(r"\bversion\s+(\S+)", tail, re.IGNORECASE)
    token = explicit or re.search(r"(?:^|\s)([a-z]?\d+(?:\.[\w]+)+|[a-z]?\d+\.x|\d+)\b", tail, re.IGNORECASE)
    if token is None:
        return None
    if re.match(r"\s*(?:on|for|with|running)\b", tail, re.IGNORECASE) and not explicit:
        return tail.strip()
    version = tail[token.start(1):].strip() if not explicit else explicit.group(1)
    qualifier = re.search(r"\((for [^)]+)\)", tail[: token.start(1)])
    return f"{version} ({qualifier.group(1)})" if qualifier else version


def parse_affected_products(text: str) -> list[ProductImpact]:
    """Parse the detail page's "Affected products" section into product
    lines with versions. It's either one line ("QTS 5.2.x; QuTS hero
    h5.2.x, h5.3.x") or a list ("All QNAP x86-based NAS models", ...).
    A chunk naming no known product line is kept under its cleaned name
    (product_names.candidate); junk and lead-in sentences are skipped."""
    by_line: dict[str, ProductImpact] = {}
    last_line: str | None = None

    for segment in re.split(r"[;\n]", text):
        segment = " ".join(segment.split()).strip(" .")
        if not segment or re.search(r"following|affected by|confirmed", segment, re.IGNORECASE):
            continue
        for chunk in (c.strip() for c in segment.split(",")):
            if not chunk:
                continue
            if last_line and _VERSION_ONLY.match(chunk):
                versions = by_line[last_line].affected_versions
                if chunk not in versions:
                    versions.append(chunk)
                continue
            matched = _match_line(chunk)
            if matched is not None:
                line, match = matched
                detail = _version_from(chunk[match.end():]) or chunk
            else:
                # A name not in PRODUCT_LINES ("QNE (ADRA) 1.0.7") is kept
                # under its cleaned name; on save it joins an existing
                # product that's a near-duplicate of it.
                line = candidate(chunk)
                if line is None:
                    continue
                rest = chunk[len(line):] if chunk.startswith(line) else ""
                detail = _version_from(rest)
            impact = by_line.setdefault(line, ProductImpact(name=line, status="affected"))
            if detail and detail not in impact.affected_versions:
                impact.affected_versions.append(detail)
            last_line = line
        last_line = None

    return list(by_line.values())


_TABLE_AFFECTED = re.compile(
    r"\b(?:affected|critical|high|important|moderate|medium|low|resolved|fixed|patched)\b", re.IGNORECASE
)


def parse_product_table(soup: BeautifulSoup) -> list[ProductImpact]:
    """Products from the page's "Product | Severity" table, for pages
    without an "Affected products" line. QSA-26-21 (13.11.2026, OpenSSH
    "SSHhole", QNAP rating "Not Affected") has only this table, every row
    "Not affected": those products are kept with status not_affected and
    the version in not_affected_versions. A row that names a severity
    or "Affected" is affected, so is "Resolved" / "Fixed" (QSA-26-18's
    "Affected product | Status | Fixed version" table); "Under
    investigation" is under_investigation, anything else unknown -- or
    affected when the column header says "Affected product". Unknown names are kept, as in
    parse_affected_products."""
    by_line: dict[str, ProductImpact] = {}
    for table in soup.find_all("table"):
        rows = table.find_all("tr")
        if not rows:
            continue
        header = [" ".join(c.get_text(" ").split()).lower() for c in rows[0].find_all(["td", "th"])]
        if len(header) < 2 or "product" not in header[0] or not re.search(r"severity|status", header[1]):
            continue
        for tr in rows[1:]:
            cells = [" ".join(c.get_text(" ").split()) for c in tr.find_all(["td", "th"])]
            if len(cells) < 2 or not cells[0]:
                continue
            name, state = cells[0].strip(" ."), cells[1]
            matched = _match_line(name)
            if matched is not None:
                line, match = matched
                version = _version_from(name[match.end():])
            else:
                line = candidate(name)
                if line is None:
                    continue
                version = _version_from(name[len(line):] if name.startswith(line) else "")
            if re.search(r"\bnot\s+affected\b", state, re.IGNORECASE):
                status, versions = "not_affected", "not_affected_versions"
            elif _TABLE_AFFECTED.search(state):
                status, versions = "affected", "affected_versions"
            elif re.search(r"investigat", state, re.IGNORECASE):
                status, versions = "under_investigation", "affected_versions"
            else:
                status = "affected" if "affected" in header[0] else "unknown"
                versions = "affected_versions"
            impact = by_line.get(line)
            if impact is None:
                impact = by_line[line] = ProductImpact(name=line, status=status)
            elif status == "affected" or impact.status == "unknown":
                # Any affected row makes the product affected.
                impact.status = status
            target = getattr(impact, versions)
            if version and version not in target:
                target.append(version)
    return list(by_line.values())


class QnapCollector(BaseCollector):
    vendor = "QNAP"

    def __init__(self, *, lookback_days: int | None = None) -> None:
        super().__init__()
        if lookback_days is not None and lookback_days < 1:
            raise ValueError("lookback_days must be at least 1")
        self.lookback_days = lookback_days
        # CVEs scored from cve.org because QNAP's own CVE record failed
        # (a grey note); the last _get's failure (None: fine or 404).
        self._fallbacks: list[str] = []
        self._last_error: str | None = None

    def fetch(self) -> list[AdvisoryRecord]:
        self.issues.clear()
        records: list[AdvisoryRecord] = []

        now = datetime.now(timezone.utc)
        # Default: everything published or updated in the
        # last 365 days (rolling; default_window_start). A bulletin's last update is never
        # before its release, so filtering on the update date covers both.
        # Pass lookback_days explicitly for a rolling window instead.
        cutoff = (
            now - timedelta(days=self.lookback_days)
            if self.lookback_days is not None
            else default_window_start(now)
        )

        with httpx.Client(timeout=HTTP_TIMEOUT, headers=HEADERS, follow_redirects=True) as client:
            try:
                response = client.get(
                    LIST_API_URL,
                    params={"no_paginate": 1, "locale": "en", "search": "", "order": "asc"},
                )
                response.raise_for_status()
                items = response.json().get("items") or []
            except Exception as exc:
                self.add_issue(item_id=None, message=f"QNAP advisory list failed: {exc}")
                return records

            # The list holds every QNAP advisory (no paging): empty means
            # the API broke or changed, not "nothing new".
            if not self.require_items(len(items), "QNAP advisory list"):
                return records
            self._fallbacks = []

            for item in items:
                updated = _parse_date(item.get("last_update_date")) or _parse_date(
                    item.get("publication_date")
                )
                if updated is None or updated < cutoff:
                    continue
                try:
                    record = self._build_record(client, item)
                except Exception as exc:
                    self.add_issue(
                        item_id=item.get("bulletin_id"),
                        message=f"Could not normalize QNAP advisory: {exc}",
                    )
                    continue
                if record is not None:
                    records.append(record)

        if self._fallbacks:
            self.add_note("CVSS from cve.org (QNAP's CVE record didn't answer): " + ", ".join(self._fallbacks))
        return records

    def _build_record(self, client: httpx.Client, item: dict) -> AdvisoryRecord | None:
        bulletin_id = (item.get("bulletin_id") or "").strip()
        list_cves = [c.upper() for c in CVE_PATTERN.findall(item.get("cve_list") or "")]
        if not bulletin_id or not list_cves:
            return None

        source_url = DETAIL_URL_TEMPLATE.format(slug=bulletin_id.lower())
        page = self._get(client, source_url)
        if page is None and self._last_error:
            # Saved from the list alone (title, dates, severity, CVEs); the
            # page's products and attached CVE records come on a later run.
            self.add_issue(
                item_id=bulletin_id,
                message=f"Detail page not read ({self._last_error}): products and CVSS from the list / cve.org only",
            )
        soup = BeautifulSoup(page.text, "html.parser") if page is not None else None
        page_text = soup.get_text("\n") if soup is not None else ""

        # The detail page attaches QNAP's CVE record for each of its own
        # CVEs; the list API's CVE column can lag behind those.
        attachments = {
            match.group(1).upper(): (href if href.startswith("http") else QNAP_BASE + href)
            for href in (
                a["href"] for a in (soup.find_all("a", href=True) if soup is not None else [])
            )
            if (match := re.search(r"(CVE-\d{4}-\d{4,})\.json$", href, re.IGNORECASE))
        }
        cves = sorted(set(list_cves) | set(attachments))

        products = parse_affected_products(self._affected_section(page_text))
        if not products and soup is not None:
            # No "Affected products" line (QSA-26-21): the product table.
            products = parse_product_table(soup)
        if not products:
            products = self._products_from_attachments(client, attachments)
        if not products:
            self.add_issue(item_id=bulletin_id, message="No affected QNAP product found")

        cve_details = []
        for cve_id in cves:
            score = self._cve_cvss(client, cve_id, attachments.get(cve_id))
            cve_details.append(CVEImpact(cve_id=cve_id, cvss=score, severity=_severity_from_cvss(score)))
        scores = [cve.cvss for cve in cve_details if cve.cvss is not None]
        cvss = max(scores) if scores else None

        # QNAP's own rating first; a missing one falls back to the
        # standard rating for the highest CVE score, and stays empty
        # without either.
        rating = (item.get("severity") or "").strip()
        severity = SEVERITY_MAP.get(rating.lower()) or _severity_from_cvss(cvss)
        # Shown next to ours ("QNAP: High"); QNAP's "Not Affected" (QSA-26-21)
        # is kept as "Not affected" -- the severity stays the score's band
        # (cvss.apply_severity_rule).
        vendor_severity = NOT_AFFECTED if is_not_affected(rating) else SEVERITY_MAP.get(rating.lower())
        for cve in cve_details:
            cve.severity = cve.severity or severity

        published_at = _parse_date(item.get("publication_date"))
        updated_at = _parse_date(item.get("last_update_date")) or published_at
        if published_at and updated_at and updated_at < published_at:
            updated_at = published_at

        title = (item.get("title") or bulletin_id).strip()
        return AdvisoryRecord(
            vendor=self.vendor,
            advisory_id=f"QNAP-{bulletin_id}",
            title=title[:100],
            description=_clean_html(item.get("summary")) or title,
            cves=cves,
            cve_details=cve_details,
            cvss=cvss,
            severity=severity,
            products=products,
            published_at=published_at,
            updated_at=updated_at,
            source_url=source_url,
            source_data={"sa_id": bulletin_id, "status": item.get("status"),
                         "vendor_severity": vendor_severity},
            source_type="api",
            collected_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _affected_section(page_text: str) -> str:
        """The "Affected products" part of the page's header block (after
        "Release date", before "Severity"), excluding "Not affected"."""
        start = page_text.find("Release date")
        block = page_text[start: page_text.find("Severity", start)] if start >= 0 else ""
        begin = block.find("Affected products")
        if begin < 0:
            return ""
        section = block[begin + len("Affected products"):].lstrip(" :")
        cut = re.search(r"Not affected products", section, re.IGNORECASE)
        return section[: cut.start()] if cut else section

    def _products_from_attachments(self, client: httpx.Client, attachments: dict[str, str]) -> list[ProductImpact]:
        by_line: dict[str, ProductImpact] = {}
        for url in attachments.values():
            record = self._get_json(client, url) or {}
            for affected in ((record.get("containers") or {}).get("cna") or {}).get("affected") or []:
                line = product_line(affected.get("product") or "")
                if line:
                    by_line.setdefault(line, ProductImpact(name=line, status="affected"))
        return list(by_line.values())

    def _cve_cvss(self, client: httpx.Client, cve_id: str, attachment_url: str | None) -> float | None:
        attachment_failed = False
        if attachment_url:
            record = self._get_json(client, attachment_url) or {}
            attachment_failed = bool(self._last_error)
            score = _metric_cvss(((record.get("containers") or {}).get("cna") or {}).get("metrics"))
            if score is not None:
                return score
        record = self._get_json(client, CVEORG_API.format(cve_id=cve_id)) or {}
        if self._last_error:
            self.add_issue(item_id=cve_id, message=f"No CVSS: QNAP's CVE record and cve.org didn't answer ({self._last_error})"
                           if attachment_failed else f"No CVSS: cve.org didn't answer ({self._last_error})")
            return None
        containers = record.get("containers") or {}
        score = _metric_cvss((containers.get("cna") or {}).get("metrics"))
        if score is None:
            for adp in containers.get("adp") or []:
                score = _metric_cvss(adp.get("metrics"))
                if score is not None:
                    break
        if attachment_failed:
            self._fallbacks.append(cve_id)
        return score

    def _get(self, client: httpx.Client, url: str) -> httpx.Response | None:
        """The response, or None: 404 (nothing there; _last_error None) or
        a failure after the retries (_last_error says why)."""
        self._last_error = None
        for attempt in range(3):
            if attempt:
                time.sleep(2.0 * attempt)
            try:
                response = client.get(url)
                if response.status_code == 404:
                    return None
                response.raise_for_status()
                return response
            except httpx.HTTPError as exc:
                self._last_error = str(exc) or type(exc).__name__
                continue
        return None

    def _get_json(self, client: httpx.Client, url: str) -> dict | None:
        response = self._get(client, url)
        if response is None:
            return None
        try:
            return response.json()
        except ValueError:
            self._last_error = f"invalid JSON from {url}"
            return None
