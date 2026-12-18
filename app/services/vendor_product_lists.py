"""
Vendors' own live product lists, for the monthly product sync
(app/services/product_sync.py). Each function returns the vendor's
current product names, already mapped the way its collector names them
(so a list name and an advisory name of one product match), and raises
when the list can't be read -- the sync then reports that vendor as
failed instead of silently using an old list.

Vendors with a list (checked 2026-10-15):
- Fortinet: the PSIRT page's product filter
- Veeam: the knowledge base's product filter
- Palo Alto Networks: security.paloaltonetworks.com/api/v1/products
- ManageEngine: securitycontact.manageengine.com/products (the advisory
  page's product filter; it answers only with a JSON Accept header)
- Citrix: every product named in its security bulletins
  (discover_citrix_products)
The others have no list page; their products come from advisories.
"""

import httpx
from bs4 import BeautifulSoup

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
TIMEOUT = 30.0


class ProductListError(Exception):
    """The vendor's product list couldn't be read."""


def _unique(names) -> list[str]:
    return list(dict.fromkeys(" ".join(str(n).split()) for n in names if n and str(n).strip()))


def fortinet() -> list[str]:
    from app.collectors.fortinet import PSIRT_LISTING_URL

    try:
        response = httpx.get(PSIRT_LISTING_URL, headers={"User-Agent": USER_AGENT},
                             timeout=TIMEOUT, follow_redirects=True)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise ProductListError(f"Fortinet product list: {exc}") from exc
    select = BeautifulSoup(response.text, "html.parser").find("select", id="product_filter")
    names = _unique(option.get_text(strip=True) for option in (select.find_all("option") if select else []))
    if not names:
        raise ProductListError("Fortinet product list: no product filter on the page")
    return names


def veeam() -> list[str]:
    import html

    from app.collectors.veeam import KB_ARTICLES_API, _clean_product_name

    try:
        response = httpx.get(KB_ARTICLES_API, params={"type": "security", "offset": 0, "limit": 1},
                             timeout=TIMEOUT)
        response.raise_for_status()
        filters = response.json().get("filters") or []
    except (httpx.HTTPError, ValueError) as exc:
        raise ProductListError(f"Veeam product list: {exc}") from exc
    items = next((f.get("items") or [] for f in filters if f.get("name") == "product"), [])
    names = _unique(_clean_product_name(html.unescape(item.get("text") or "")) for item in items)
    if not names:
        raise ProductListError("Veeam product list: empty")
    return names


PALOALTO_PRODUCTS_API = "https://security.paloaltonetworks.com/api/v1/products"


def paloalto() -> list[str]:
    from app.collectors.paloalto import _normalize_product_name

    try:
        response = httpx.get(PALOALTO_PRODUCTS_API, headers={"User-Agent": USER_AGENT},
                             timeout=TIMEOUT, follow_redirects=True)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise ProductListError(f"Palo Alto Networks product list: {exc}") from exc
    names = data.get("data") if isinstance(data, dict) else None
    if not isinstance(names, list) or not names:
        raise ProductListError("Palo Alto Networks product list: empty")
    return _unique(_normalize_product_name(str(name)) for name in names)


MANAGEENGINE_PRODUCTS_API = "https://securitycontact.manageengine.com/products"


def manageengine() -> list[str]:
    from app.collectors.manageengine import ADVISORY_PAGE_URL, product_line

    try:
        response = httpx.get(
            MANAGEENGINE_PRODUCTS_API,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                     "Referer": ADVISORY_PAGE_URL, "Origin": "https://www.manageengine.com"},
            timeout=TIMEOUT,
            follow_redirects=True,
        )
        response.raise_for_status()
        items = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise ProductListError(f"ManageEngine product list: {exc}") from exc
    if not isinstance(items, list) or not items:
        raise ProductListError("ManageEngine product list: empty")
    names = []
    for item in items:
        name = " ".join(str((item or {}).get("value") or (item or {}).get("label") or "").split())
        if name and name.lower() != "none":
            names.append(product_line(name) or name)
    return _unique(names)


def citrix() -> list[str]:
    from app.collectors.citrix import discover_citrix_products, product_line

    names = _unique(product_line(name) for name in discover_citrix_products())
    if not names:
        raise ProductListError("Citrix product list: no bulletin products found")
    return names


# Vendor slug (app/services/scheduled_collection.JOBS) -> its live list.
LIVE_LISTS = {
    "citrix": citrix,
    "fortinet": fortinet,
    "manageengine": manageengine,
    "paloalto": paloalto,
    "veeam": veeam,
}
