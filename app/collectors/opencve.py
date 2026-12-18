"""
OpenCVE list pages (app.opencve.io/cve/?vendor=X&page=N), shared by the
Ivanti, Rubrik, Ruckus and Trend Micro collectors.

OpenCVE changed its list layout on 13.11.2026: each CVE is now an
<article class="opencve-cve-card"> (ID link, description, CVSS badge
"CVSS 3.1 · 7.8 High", vendor and product tags, "Updated Nov 21, 2024")
instead of a <table> row, so every collector found 0 rows and its run
failed with "OpenCVE (vendor x) listed nothing". parse_list_page reads the
cards and still reads the old table (two <tr>s per CVE: data row, then a
description row), so either layout works. Paging is unchanged: 20 per
page, 404 past the last page. CVE detail pages (embedded NVD / cve.org
JSON) didn't change.

An empty result stays a problem for the callers (require_items): OpenCVE
lists every CVE a vendor ever had, so a page 1 without rows means the
page changed again.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from bs4 import BeautifulSoup

OPENCVE_BASE = "https://app.opencve.io"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


@dataclass
class OpenCVERow:
    cve_id: str
    url: str | None
    description: str = ""
    # Product names per OpenCVE vendor slug ({"rubrik": ["Cdm"], ...});
    # the old table had no vendor per product (all under "").
    products_by_vendor: dict[str, list[str]] = field(default_factory=dict)
    # OpenCVE's own last-modified date (not the CVE's publish date).
    updated: datetime | None = None
    cvss: float | None = None
    severity: str | None = None

    def products(self, vendor: str | None = None) -> list[str]:
        """Product names of one vendor slug (all products when None or
        when the page didn't say which vendor a product belongs to)."""
        if vendor is not None and vendor in self.products_by_vendor:
            return list(self.products_by_vendor[vendor])
        if vendor is not None and set(self.products_by_vendor) - {""}:
            return []
        return [name for names in self.products_by_vendor.values() for name in names]

    def products_text(self, vendor: str | None = None) -> str:
        """The products as the old list column gave them: "A, B"."""
        return ", ".join(self.products(vendor))

    @property
    def cvss_text(self) -> str:
        """The CVSS as the old list column gave it: "7.8 High" ("" without)."""
        if self.cvss is None:
            return ""
        return f"{self.cvss} {self.severity or ''}".strip()


def _date(text: str) -> datetime | None:
    text = " ".join((text or "").split())
    for fmt in ("%b %d, %Y", "%B %d, %Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _score(text: str) -> tuple[float | None, str | None]:
    """"CVSS 3.1 · 7.8 High" or "7.8 High" -> (7.8, "High")."""
    text = " ".join((text or "").split())
    text = re.sub(r"^CVSS\s*\d(?:\.\d)?\s*[·\-:]?\s*", "", text, flags=re.IGNORECASE)
    match = re.match(r"(\d+(?:\.\d+)?)\s*([A-Za-z]+)?", text)
    if not match:
        return None, None
    return float(match.group(1)), match.group(2)


def _cards(soup: BeautifulSoup) -> list[OpenCVERow]:
    rows = []
    for card in soup.select("article.opencve-cve-card"):
        link = card.select_one("a.opencve-cve-card-id") or card.find("a", href=re.compile(r"/cve/CVE-"))
        cve_id = link.get_text(strip=True).upper() if link else ""
        if not CVE_ID.fullmatch(cve_id):
            continue
        description = card.select_one(".opencve-cve-card-description")
        badge = card.select_one(".opencve-detail-badge-cvss")
        updated = card.select_one(".opencve-cve-card-updated")
        products: dict[str, list[str]] = {}
        for tag in card.select("a.opencve-project-tag"):
            query = parse_qs(urlparse(tag.get("href") or "").query)
            if "product" not in query:
                continue
            vendor = (query.get("vendor") or [""])[0]
            products.setdefault(vendor, []).append(tag.get_text(" ", strip=True))
        cvss, severity = _score(badge.get_text(" ", strip=True) if badge else "")
        rows.append(OpenCVERow(
            cve_id=cve_id,
            url=f"{OPENCVE_BASE}{link['href']}" if link.get("href", "").startswith("/") else link.get("href"),
            description=description.get_text(" ", strip=True) if description else "",
            products_by_vendor=products,
            updated=_date(re.sub(r"^\s*Updated\s*", "", updated.get_text(" ", strip=True) if updated else "")),
            cvss=cvss,
            severity=severity,
        ))
    return rows


def _table(soup: BeautifulSoup) -> list[OpenCVERow]:
    """The layout before 13.11.2026: <td>ID</td><td>vendors</td>
    <td>products</td><td>updated</td><td>CVSS</td>, then a description row."""
    rows = []
    for tr in soup.find_all("tr"):
        link = tr.find("a", href=re.compile(r"^/cve/CVE-\d{4}-\d{4,}"))
        cells = tr.find_all("td")
        if link is None or len(cells) < 4:
            continue
        description = ""
        next_tr = tr.find_next_sibling("tr")
        if next_tr is not None:
            cell = next_tr.find("td", class_="col-md-12")
            description = cell.get_text(" ", strip=True) if cell else ""
        products = re.sub(r"^\d+", "", cells[2].get_text(strip=True))
        names = [p.strip() for p in products.split(",") if p.strip()]
        cvss, severity = _score(cells[4].get_text(" ", strip=True) if len(cells) > 4 else "")
        rows.append(OpenCVERow(
            cve_id=link.get_text(strip=True).upper(),
            url=f"{OPENCVE_BASE}{link['href']}",
            description=description,
            products_by_vendor={"": names} if names else {},
            updated=_date(cells[3].get_text(strip=True)),
            cvss=cvss,
            severity=severity,
        ))
    return rows


def parse_list_page(html: str) -> list[OpenCVERow]:
    """The CVEs on one OpenCVE list page, either layout, in page order."""
    soup = BeautifulSoup(html, "html.parser")
    rows = _cards(soup) or _table(soup)
    seen: set[str] = set()
    return [row for row in rows if not (row.cve_id in seen or seen.add(row.cve_id))]
