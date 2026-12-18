"""
Product names in an advisory's raw vendor data that its collector doesn't
keep, for the monthly product sync (app/services/product_sync.py).
Collection itself is unchanged; this only reads.

- Commvault: the affected table's "Product" column (the collector keeps
  only the components named in the title / resolution).
- Nutanix: the portal's "Affected versions" text (the collector keeps
  only names it knows).
- QNAP: the detail page's "Affected products" (source_data has only the
  bulletin id, so the page is read again).
- VMware: the response matrix's "VMware Product" cells (a name the
  collector doesn't know is dropped when the row also names a known one).
- Rubrik: the CVE record's affected products on cve.org (OpenCVE's list
  ends in "and N more").

Each function returns raw names; product_sync cleans and filters them.
Names the collector maps to a known product line come back as that line.
"""

import re
import time
from collections.abc import Callable

import httpx

from app.db.models import Advisory

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
TIMEOUT = 30.0
# Pause before each page / record fetched again (QNAP pages, cve.org).
FETCH_INTERVAL_SECONDS = 1.0
CVEORG_API = "https://cveawg.mitre.org/api/cve/{cve_id}"

_SPLIT = re.compile(r"[,;\n]|\band\b|\s/\s")


def _get(client: httpx.Client, url: str) -> httpx.Response:
    time.sleep(FETCH_INTERVAL_SECONDS)
    response = client.get(url, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT, follow_redirects=True)
    response.raise_for_status()
    return response


def commvault(advisory: Advisory, client: httpx.Client) -> list[str]:
    from app.collectors.commvault import _detect_components

    names = []
    for row in (advisory.source_data or {}).get("product_rows") or []:
        name = " ".join(str((row or {}).get("Product") or "").split())
        if name:
            names.extend(_detect_components(name) or [name])
    return names


def nutanix(advisory: Advisory, client: httpx.Client) -> list[str]:
    from app.collectors.nutanix import product_lines_in

    names = []
    for part in _SPLIT.split((advisory.source_data or {}).get("affected_text") or ""):
        part = part.strip()
        if part:
            names.extend(product_lines_in(part) or [part])
    return names


def qnap(advisory: Advisory, client: httpx.Client) -> list[str]:
    from bs4 import BeautifulSoup

    from app.collectors.qnap import QnapCollector, product_line

    page = _get(client, advisory.source_url)
    text = BeautifulSoup(page.text, "html.parser").get_text("\n")
    names = []
    for segment in re.split(r"[;\n]", QnapCollector._affected_section(text)):
        segment = " ".join(segment.split()).strip(" .")
        # Same skip as the collector's parser: lead-in sentences.
        if not segment or re.search(r"following|affected by|confirmed", segment, re.IGNORECASE):
            continue
        for chunk in (c.strip() for c in segment.split(",")):
            if chunk:
                names.append(product_line(chunk) or chunk)
    return names


def vmware(advisory: Advisory, client: httpx.Client) -> list[str]:
    from app.collectors.vmware import product_lines_in

    names = []
    for row in (advisory.source_data or {}).get("response_matrix") or []:
        cell = " ".join(str((row or {}).get("VMware Product") or "").split())
        for part in cell.split(","):
            part = part.strip()
            if part:
                names.extend(product_lines_in(part) or [part])
    return names


def rubrik(advisory: Advisory, client: httpx.Client) -> list[str]:
    cve_id = advisory.advisory_id
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id or "", re.IGNORECASE):
        return []
    record = _get(client, CVEORG_API.format(cve_id=cve_id.upper())).json()
    containers = (record or {}).get("containers") or {}
    affected = list((containers.get("cna") or {}).get("affected") or [])
    for adp in containers.get("adp") or []:
        affected.extend((adp or {}).get("affected") or [])
    names = []
    for entry in affected:
        vendor = str((entry or {}).get("vendor") or "")
        if vendor and "rubrik" not in vendor.lower():
            continue
        name = " ".join(str((entry or {}).get("product") or "").split())
        if name:
            names.append(name)
    return names


# Vendor slug -> extractor. Vendors not here keep every name already
# (Cisco, Citrix, HPE, Ivanti, ManageEngine, Microsoft, Palo Alto, Ruckus,
# Trend Micro, Veeam, Fortinet).
EXTRACTORS: dict[str, Callable[[Advisory, httpx.Client], list[str]]] = {
    "commvault": commvault,
    "nutanix": nutanix,
    "qnap": qnap,
    "rubrik": rubrik,
    "vmware": vmware,
}
