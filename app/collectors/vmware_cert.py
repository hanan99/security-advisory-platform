"""
National CERT alerts about Broadcom's VMware advisories: an early source
for the VMware collector while Broadcom blocks automated access and NVD
lags (VMSA-2026-0007: published 03.09.2026, CVEs on NVD 07.10.2026).

Two public feeds, each holding its last ~50 items (8-10 days):
- Canadian Centre for Cyber Security (CCCS), Atom: every vendor's
  advisories. Its VMware alerts name the VMSA ID, the CVEs, products and
  versions, and link the Broadcom advisory -- but some came weeks late
  (AV26-1008 for VMSA-2026-0007: 07.10.2026).
- CSIRT Italia (ACN), RSS: alerts mixed with news, in Italian. Its
  VMware alerts came the same day (AL03/260903 for VMSA-2026-0007) and
  give CVEs, products and versions, severity in words and the Broadcom
  link, but no VMSA ID; it doesn't alert on every VMSA.

The feed entries carry only a title and a summary, so each VMware
alert's page is read (once per new or changed alert). An alert belongs
to a Broadcom advisory through the link it gives
(support-content-notification/.../SecurityAdvisories/0/<notificationId>),
the same notificationId Broadcom's list API and NVD's references use.

Only alerts whose title names VMware or Broadcom are read; of those,
only ones naming a VMware product line count (a Broadcom alert about
Brocade or Symantec is left out). An empty or unreadable feed, or a
VMware alert page without CVEs or a Broadcom link, is an error
(CertFeedError / CertAlertError), never "no alerts".
"""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import re
import time
from typing import Any, Callable
from xml.etree import ElementTree
from zoneinfo import ZoneInfo

from bs4 import BeautifulSoup
import httpx

CCCS = "CCCS"
CSIRT_ITA = "CSIRT-ITA"

CCCS_FEED_URL = "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en"
CSIRT_ITA_FEED_URL = "https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192"
# As the advisory page names them.
CERT_NAMES = {
    CCCS: "Canadian Centre for Cyber Security",
    CSIRT_ITA: "CSIRT Italia",
}

HTTP_TIMEOUT = 30.0
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) security-advisory-monitor"
# Between two page requests to the same site.
REQUEST_PAUSE_SECONDS = 2.0
# Before the one retry of a failed request.
RETRY_WAIT_SECONDS = 10.0
ACN_TIMEZONE = ZoneInfo("Europe/Rome")

TITLE_PATTERN = re.compile(r"\b(?:VMware|Broadcom)\b", re.IGNORECASE)
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
VMSA_PATTERN = re.compile(r"\bVMSA-\d{4}-\d{4}\b", re.IGNORECASE)
BROADCOM_NOTIFICATION_REF = re.compile(
    r"support\.broadcom\.com/web/ecx/support-content-notification/-/external/content/security-?advisories/0/(\d+)",
    re.IGNORECASE,
)
CCCS_SERIAL_PATTERN = re.compile(r"\bAV\d{2}-\d+\b")
ACN_CODE_PATTERN = re.compile(r"\b[A-Z]{2}\d{2}/\d{6}/CSIRT-ITA\b")
# "di cui una con gravità "critica" e una con gravità "alta""
ACN_SEVERITY_PATTERN = re.compile(r"gravit\S*\s*[\"“”«']?\s*(critica|alta|media|bassa)", re.IGNORECASE)
ACN_SEVERITY = {"critica": "Critical", "alta": "High", "media": "Medium", "bassa": "Low"}
SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]
# A version line under a product: "Prior to 26H1u1", "9.0.x.x",
# "8.x, tutte le versioni precedenti alla 8.0 U3k", "25H2".
_VERSION_LINE = re.compile(r"^(?:prior to|before|versions?\b|tutte|\d|v\d)", re.IGNORECASE)
_PRODUCT_SEPARATOR = re.compile(r"\s+[–—-]\s+")


class CertFeedError(RuntimeError):
    """A feed that couldn't be read or had no entries."""


class CertAlertError(RuntimeError):
    """A VMware alert page that couldn't be read or parsed."""


def _get(client: httpx.Client, url: str, retry_wait: float = RETRY_WAIT_SECONDS) -> str:
    """The page's text; one retry after retry_wait for a dropped
    connection, a timeout or a server error (not for 403/404)."""
    for attempt in (1, 2):
        try:
            response = client.get(url)
        except httpx.TransportError:
            if attempt == 2:
                raise
        else:
            if attempt == 2 or not (response.status_code == 429 or response.status_code >= 500):
                response.raise_for_status()
                return response.text
        time.sleep(retry_wait)
    raise AssertionError("unreachable")


def _clean(text: str) -> str:
    return " ".join((text or "").replace("\xa0", " ").split())


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).isoformat() if value else None


# ----------------------------------------------------------------------
# Feeds
# ----------------------------------------------------------------------

def parse_cccs_feed(xml: str) -> list[dict[str, Any]]:
    """Atom entries: {"url", "title", "updated"} (updated as datetime)."""
    namespace = {"atom": "http://www.w3.org/2005/Atom"}
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise CertFeedError(f"CCCS feed isn't valid XML: {exc}") from exc
    entries = []
    for entry in root.findall("atom:entry", namespace):
        link = entry.find("atom:link", namespace)
        updated = entry.findtext("atom:updated", default="", namespaces=namespace)
        try:
            updated_at = datetime.fromisoformat(updated.replace("Z", "+00:00"))
        except ValueError:
            updated_at = None
        url = link.get("href") if link is not None else None
        if not url or updated_at is None:
            raise CertFeedError("CCCS feed entry without a link or date")
        entries.append({
            "url": url.strip(),
            "title": _clean(entry.findtext("atom:title", default="", namespaces=namespace)),
            "updated": updated_at.astimezone(timezone.utc),
        })
    if not entries:
        raise CertFeedError("CCCS feed has no entries")
    return entries


def parse_csirt_ita_feed(xml: str) -> list[dict[str, Any]]:
    """RSS items: {"url", "title", "updated"} (dc:date, else pubDate)."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise CertFeedError(f"CSIRT Italia feed isn't valid XML: {exc}") from exc
    entries = []
    for item in root.iter("item"):
        url = _clean(item.findtext("link") or "")
        dc_date = item.findtext("{http://purl.org/dc/elements/1.1/}date") or ""
        try:
            updated_at = (
                datetime.fromisoformat(dc_date.replace("Z", "+00:00"))
                if dc_date
                else parsedate_to_datetime(item.findtext("pubDate") or "")
            )
        except (TypeError, ValueError):
            updated_at = None
        if not url or updated_at is None or updated_at.tzinfo is None:
            raise CertFeedError("CSIRT Italia feed item without a link or date")
        entries.append({
            "url": url,
            "title": _clean(item.findtext("title") or ""),
            "updated": updated_at.astimezone(timezone.utc),
        })
    if not entries:
        raise CertFeedError("CSIRT Italia feed has no entries")
    return entries


# ----------------------------------------------------------------------
# Alert pages
# ----------------------------------------------------------------------

def _main_text(html: str) -> tuple[BeautifulSoup, str]:
    soup = BeautifulSoup(html, "html.parser")
    main = soup.find("main") or soup.body or soup
    # CCCS writes dates as "July\xa030, 2026".
    return main, main.get_text("\n", strip=True).replace("\xa0", " ")


def _between(lines: list[str], start: Callable[[str], bool], end: Callable[[str], bool]) -> list[str]:
    out: list[str] = []
    inside = False
    for line in lines:
        if not inside:
            inside = start(line)
            continue
        if end(line):
            break
        out.append(line)
    return out


def parse_product_lines(lines: list[str], product_lines_in: Callable[[str], list[str]]) -> dict[str, list[str]]:
    """{product line: [versions]} from an alert's product list: a product
    name on its own line followed by its version lines ("Prior to 26H1u1",
    "9.0.x.x"), or "Product – versions prior to X" on one line."""
    products: dict[str, list[str]] = {}
    current: list[str] = []
    for raw in lines:
        line = _clean(raw)
        if not line:
            continue
        parts =_PRODUCT_SEPARATOR.split(line, maxsplit=1)
        found = [] if _VERSION_LINE.match(line) else product_lines_in(parts[0])
        if found:
            current = found
            for product in found:
                products.setdefault(product, [])
            if len(parts) > 1 and parts[1]:
                for product in found:
                    if parts[1] not in products[product]:
                        products[product].append(parts[1])
            continue
        for product in current:
            if line not in products[product]:
                products[product].append(line)
    return products


def _broadcom_links(main) -> list[tuple[str, str]]:
    """(notificationId, link text) per distinct Broadcom advisory link."""
    links: dict[str, str] = {}
    for anchor in main.find_all("a", href=True):
        match = BROADCOM_NOTIFICATION_REF.search(anchor["href"])
        if match and match.group(1) not in links:
            links[match.group(1)] = _clean(anchor.get_text(" "))
    return list(links.items())


def _parse_cccs_date(text: str, label: str) -> datetime | None:
    match = re.search(rf"^{label}:\s*\n?\s*([A-Z][a-z]+ \d{{1,2}}, \d{{4}})", text, re.MULTILINE)
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%B %d, %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_cccs_alert(html: str, url: str, product_lines_in: Callable[[str], list[str]]) -> list[dict[str, Any]]:
    """One alert dict per Broadcom advisory the page links (usually one).
    [] for a page naming no VMware product line."""
    main, text = _main_text(html)
    lines = text.split("\n")
    products = parse_product_lines(
        _between(
            lines,
            lambda line: re.search(r"following products?:?$", line, re.IGNORECASE) is not None,
            lambda line: line.startswith(("The Cyber Centre encourages", "Update ")) or line == "Update 1",
        ),
        product_lines_in,
    )
    if not products and not product_lines_in(text):
        return []
    links = _broadcom_links(main)
    page_cves = sorted({cve.upper() for cve in CVE_PATTERN.findall(text)})
    if not links or not page_cves:
        raise CertAlertError(f"CCCS alert {url} has no {'Broadcom link' if not links else 'CVE IDs'}")
    serial = CCCS_SERIAL_PATTERN.search(text)
    published = _parse_cccs_date(text, "Date")
    updated = _parse_cccs_date(text, "Updated") or published
    if published is None:
        raise CertAlertError(f"CCCS alert {url} has no date")
    alerts = []
    for notification_id, link_text in links:
        vmsa = VMSA_PATTERN.search(link_text)
        link_cves = sorted({cve.upper() for cve in CVE_PATTERN.findall(link_text)})
        # "VMSA-2026-0007: VMware Workstation and Fusion updates address
        # ... (CVE-2026-59346, CVE-2026-59347)" -> the title part.
        title = re.sub(r"^VMSA-\d{4}-\d{4}(?:\.\d+)?\s*:\s*", "", link_text)
        title = re.sub(r"\s*\((?:CVE-[^)]*)\)\s*$", "", title).strip()
        alerts.append({
            "cert": CCCS,
            "alert_id": serial.group(0) if serial else None,
            "url": url,
            "notification_id": notification_id,
            "vmsa_id": vmsa.group(0).upper() if vmsa else None,
            "title": title if vmsa and title else None,
            "summary": None,
            "cves": link_cves if len(links) > 1 and link_cves else page_cves,
            "products": products,
            "severity": None,
            "published": _iso(published),
            "updated": _iso(updated),
        })
    return alerts


def _parse_acn_datetime(text: str, label: str) -> datetime | None:
    match = re.search(rf"{label}\s*\n\s*(\d{{2}}/\d{{2}}/\d{{2}})(?: ore (\d{{1,2}}:\d{{2}}))?", text)
    if not match:
        return None
    try:
        parsed = datetime.strptime(f"{match.group(1)} {match.group(2) or '00:00'}", "%d/%m/%y %H:%M")
    except ValueError:
        return None
    return parsed.replace(tzinfo=ACN_TIMEZONE).astimezone(timezone.utc)


def parse_csirt_ita_alert(html: str, url: str, product_lines_in: Callable[[str], list[str]]) -> list[dict[str, Any]]:
    """As parse_cccs_alert, for a CSIRT Italia alert (no VMSA ID)."""
    main, text = _main_text(html)
    lines = text.split("\n")
    products = parse_product_lines(
        _between(lines, lambda line: line.startswith("Prodotti e/o versioni affette"),
                 lambda line: line.startswith(("Azioni di mitigazione", "CVE (", "Riferimenti"))),
        product_lines_in,
    )
    if not products:
        return []
    links = _broadcom_links(main)
    cve_lines = _between(lines, lambda line: line.startswith("CVE ("), lambda line: line.startswith("Riferimenti"))
    cves = sorted({cve.upper() for cve in CVE_PATTERN.findall("\n".join(cve_lines) or text)})
    if not links or not cves:
        raise CertAlertError(f"CSIRT Italia alert {url} has no {'Broadcom link' if not links else 'CVE IDs'}")
    summary = " ".join(_between(lines, lambda line: line == "Sintesi", lambda line: line == "Tipologia")) or None
    severities = {ACN_SEVERITY[word.lower()] for word in ACN_SEVERITY_PATTERN.findall(summary or "")}
    published = _parse_acn_datetime(text, "Data pubblicazione")
    updated = _parse_acn_datetime(text, "Data Ultimo Aggiornamento") or published
    if published is None:
        raise CertAlertError(f"CSIRT Italia alert {url} has no publication date")
    code = ACN_CODE_PATTERN.search(text)
    # The page's first <h1> is the site's name; <title> is "<alert> - ACN".
    page_title = BeautifulSoup(html, "html.parser").title
    title = re.sub(r"\s+-\s+ACN$", "", _clean(page_title.get_text())) if page_title else None
    return [{
        "cert": CSIRT_ITA,
        "alert_id": code.group(0) if code else None,
        "url": url,
        "notification_id": notification_id,
        "vmsa_id": None,
        "title": title,
        "summary": summary,
        "cves": cves,
        "products": products,
        "severity": max(severities, key=SEVERITY_ORDER.index) if severities else None,
        "published": _iso(published),
        "updated": _iso(updated),
    } for notification_id, _ in links]


def cert_alert_note(source_data: dict | None) -> str | None:
    """The advisory page's note for an advisory built from CERT alerts,
    e.g. "From CERT alerts (Canadian Centre for Cyber Security AV26-1008,
    CSIRT Italia AL03/260903/CSIRT-ITA); CVSS from NVD". None otherwise."""
    if not isinstance(source_data, dict) or source_data.get("source") != "cert_alert":
        return None
    alerts = source_data.get("cert_alerts") or []
    names = ", ".join(
        f"{CERT_NAMES.get(alert.get('cert'), alert.get('cert'))} {alert.get('alert_id') or ''}".strip()
        for alert in alerts
    )
    details = "CVSS from NVD" if source_data.get("nvd") else "details pending (no CVSS until NVD or Broadcom has it)"
    return f"From CERT alert{'s' if len(alerts) > 1 else ''} ({names}); {details}"


# ----------------------------------------------------------------------
# Reading the feeds
# ----------------------------------------------------------------------

SOURCES = (
    (CCCS, CCCS_FEED_URL, parse_cccs_feed, parse_cccs_alert),
    (CSIRT_ITA, CSIRT_ITA_FEED_URL, parse_csirt_ita_feed, parse_csirt_ita_alert),
)


def fetch_cert_alerts(
    *,
    since: datetime,
    known: dict[str, str],
    product_lines_in: Callable[[str], list[str]],
    client: httpx.Client | None = None,
    pause: float = REQUEST_PAUSE_SECONDS,
    retry_wait: float = RETRY_WAIT_SECONDS,
    sources=SOURCES,
) -> tuple[list[dict[str, Any]], list[str]]:
    """(alerts, problems). Reads each feed, keeps the VMware/Broadcom
    entries updated since `since`, and reads each one's page unless
    `known` (alert page URL -> the "updated" it was saved with) says it
    hasn't changed. A source that fails, or whose feed doesn't reach back
    to `since`, is a problem; the other source is still read. Each
    request is retried once (see _get)."""
    own_client = client is None
    client = client or httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True, headers={"User-Agent": USER_AGENT})
    alerts: list[dict[str, Any]] = []
    problems: list[str] = []
    try:
        for name, feed_url, parse_feed, parse_alert in sources:
            try:
                entries = parse_feed(_get(client, feed_url, retry_wait))
            except (httpx.HTTPError, CertFeedError) as exc:
                problems.append(f"{name} feed: {exc}")
                continue
            oldest = min(entry["updated"] for entry in entries)
            if oldest > since:
                problems.append(
                    f"{name} feed reaches back only to {oldest:%Y-%m-%d %H:%M} UTC, "
                    f"not to the window start {since:%Y-%m-%d %H:%M} UTC"
                )
            for entry in entries:
                if entry["updated"] < since or not TITLE_PATTERN.search(entry["title"]):
                    continue
                if known.get(entry["url"]) == _iso(entry["updated"]):
                    continue
                time.sleep(pause)
                try:
                    found = parse_alert(_get(client, entry["url"], retry_wait), entry["url"], product_lines_in)
                except (httpx.HTTPError, CertAlertError) as exc:
                    problems.append(f"{name} alert {entry['url']}: {exc}")
                    continue
                for alert in found:
                    # The feed's date: what `known` compares next time.
                    alert["feed_updated"] = _iso(entry["updated"])
                alerts.extend(found)
    finally:
        if own_client:
            client.close()
    return alerts, problems
