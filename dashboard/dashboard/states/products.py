import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..constants import VENDORS
from ..url_state import first, has_any, positive_int, query_values, replace_url
from ..utils import api_client, date_label
from ..types import ProductListItem

# The API's vendor name -> (display name, vendor page).
_VENDOR_PAGES = {
    vendor["api_vendor"].lower(): (vendor["name"], f"/vendors/{vendor['slug']}")
    for vendor in VENDORS
}

SHOW_CHOICES = ["All products", "Monitoring", "Not monitoring", "New products"]
SORT_CHOICES = ["Vendor (A–Z)", "Product (A–Z)", "Monitoring first"]

# The choices in the URL (url_state.py): ?show=monitoring&sort=product.
SHOW_URL = {"All products": "all", "Monitoring": "monitoring", "Not monitoring": "not-monitoring",
            "New products": "new"}
SORT_URL = {"Vendor (A–Z)": "vendor", "Product (A–Z)": "product", "Monitoring first": "monitoring"}
PAGE_SIZES = (25, 50, 100)


class ProductsState(rx.State):
    products: list[ProductListItem] = []

    loading: bool = False
    error_message: str = ""
    # Which products: SHOW_CHOICES (monitored only, as before, by default).
    show: str = "Monitoring"
    sort_by: str = "Vendor (A–Z)"
    search_query: str = ""

    current_page: int = 1
    # The page to show once loaded (load_page); 0 = none.
    _restore_page: int = 0
    page_size: int = 25

    @rx.event
    def set_show(
        self,
        value: str,
    ):
        self.show = value
        self.current_page = 1
        return self._sync_url()

    @rx.event
    def set_sort_by(
        self,
        value: str,
    ):
        self.sort_by = value
        self.current_page = 1
        return self._sync_url()

    @rx.event
    def set_search_query(
        self,
        value: str,
    ):
        self.search_query = value
        self.current_page = 1
        return self._sync_url()

    @rx.var
    def filtered_products(
        self,
    ) -> list[ProductListItem]:
        query = self.search_query.strip().lower()

        products = [
            product
            for product in self.products
            if (
                self.show == "All products"
                # Added by the latest monthly product sync.
                or (self.show == "New products" and product["new"])
                or (
                    self.show in ("Monitoring", "Not monitoring")
                    and product["monitored"] == (self.show == "Monitoring")
                )
            )
            and (
                not query
                or query in product["product"].lower()
                or query in product["vendor"].lower()
            )
        ]

        def vendor(product) -> str:
            return product["vendor"].lower()

        def name(product) -> str:
            return product["product"].lower()

        if self.sort_by == "Product (A–Z)":
            key = lambda product: (name(product), vendor(product))
        elif self.sort_by == "Monitoring first":
            key = lambda product: (
                not product["monitored"],
                vendor(product),
                name(product),
            )
        else:
            key = lambda product: (vendor(product), name(product))

        return sorted(products, key=key)

    @rx.var
    def new_count(self) -> int:
        """Products the latest monthly product sync added (the badge)."""
        return sum(1 for product in self.products if product["new"])

    @rx.var
    def total_pages(self) -> int:
        total = len(self.filtered_products)

        if total == 0:
            return 1

        return (
            total + self.page_size - 1
        ) // self.page_size

    @rx.var
    def paginated_products(
        self,
    ) -> list[ProductListItem]:
        start = (
            self.current_page - 1
        ) * self.page_size
        end = start + self.page_size

        return self.filtered_products[
            start:end
        ]

    @rx.event
    def previous_page(self):
        if self.current_page > 1:
            self.current_page -= 1
        return self._sync_url()

    @rx.event
    def next_page(self):
        if self.current_page < self.total_pages:
            self.current_page += 1
        return self._sync_url()


    @rx.event
    def first_page(self):
        self.current_page = 1
        return self._sync_url()

    @rx.event
    def last_page(self):
        self.current_page = self.total_pages
        return self._sync_url()

    @rx.event
    def set_page_size(
        self,
        value: str,
    ):
        self.page_size = int(value)
        self.current_page = 1
        return self._sync_url()

    @rx.event
    def load_page(self):
        """On opening the page: ?show=monitoring (the dashboard's
        "Monitoring Products" card) selects "Monitoring", whatever was
        chosen before. Only here, not in load_products, which also runs
        after switching a product's monitoring."""
        # Also Back, a reload or a link: all choices are in the URL
        # (url_state.py); the card's link has only ?show=monitoring.
        values = query_values(self)
        if has_any(values, ("show", "sort", "q", "page", "size")):
            shows = {value: label for label, value in SHOW_URL.items()}
            sorts = {value: label for label, value in SORT_URL.items()}
            self.show = shows.get(first(values, "show"), "Monitoring")
            self.sort_by = sorts.get(first(values, "sort"), SORT_CHOICES[0])
            self.search_query = first(values, "q")
            size = positive_int(values, "size", PAGE_SIZES[0])
            self.page_size = size if size in PAGE_SIZES else PAGE_SIZES[0]
            self._restore_page = positive_int(values, "page")
        else:
            self._restore_page = self.current_page
        return ProductsState.load_products

    def _sync_url(self):
        pairs = [("show", SHOW_URL.get(self.show, "monitoring"))]
        if self.sort_by != SORT_CHOICES[0]:
            pairs.append(("sort", SORT_URL.get(self.sort_by, "vendor")))
        if self.search_query.strip():
            pairs.append(("q", self.search_query.strip()))
        if self.page_size != PAGE_SIZES[0]:
            pairs.append(("size", str(self.page_size)))
        if self.current_page != 1:
            pairs.append(("page", str(self.current_page)))
        return replace_url("/products", pairs)

    @rx.event
    async def load_products(self):
        self.loading = True
        self.error_message = ""
        self.products = []
        self.current_page = 1

        try:
            async with api_client(
                state=self,
            ) as client:
                products_response = await client.get(
                    f"{API_BASE_URL}/api/products/"
                )
                products_response.raise_for_status()

                monitored_response = await client.get(
                    f"{API_BASE_URL}/api/monitored-products/"
                )
                monitored_response.raise_for_status()

            products_data = products_response.json()
            monitored_data = monitored_response.json()

            product_items = (
                products_data
                if isinstance(products_data, list)
                else products_data.get(
                    "items",
                    products_data.get(
                        "value",
                        [],
                    ),
                )
            )

            monitored_items = (
                monitored_data
                if isinstance(monitored_data, list)
                else monitored_data.get(
                    "items",
                    monitored_data.get(
                        "value",
                        [],
                    ),
                )
            )

            monitored_ids = {
                item["product_id"]
                for item in monitored_items
                if item.get(
                    "enabled",
                    False,
                )
            }

            def vendor_page(api_name: str) -> tuple[str, str]:
                return _VENDOR_PAGES.get(api_name.lower(), (api_name, ""))

            def added(item: dict) -> tuple[str, str, str]:
                """(label, href, date) of a product the monthly sync added."""
                if not item.get("added_automatically_at"):
                    return "", "", ""
                when = date_label(item["added_automatically_at"])
                if item.get("added_from") == "advisory":
                    advisory_id = item.get("added_from_advisory_id")
                    return (
                        str(item.get("added_from_advisory_ref") or "Advisory"),
                        f"/advisories/{advisory_id}" if advisory_id else "",
                        when,
                    )
                return "Vendor list", "", when

            self.products = [
                {
                    "id": int(item["id"]),
                    "vendor": vendor_page(str(item.get("vendor") or "Unknown"))[0],
                    "vendor_href": vendor_page(str(item.get("vendor") or "Unknown"))[1],
                    "product": str(
                        item.get("product")
                        or ""
                    ),
                    "monitored": (
                        item["id"]
                        in monitored_ids
                    ),
                    "new": bool(item.get("added_in_last_run")),
                    "added_label": added(item)[0],
                    "added_href": added(item)[1],
                    "added_date": added(item)[2],
                }
                for item in product_items
            ]

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.error_message = str(exc)

        finally:
            self.loading = False

        # Opening the page (load_page): the page it was on.
        if self._restore_page:
            self.current_page = min(self._restore_page, self.total_pages)
            self._restore_page = 0
            return self._sync_url()
    @rx.event
    async def toggle_product(
        self,
        product_id: int,
        enabled: bool,
    ) -> None:
        """Toggle monitoring for a single product."""
        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.put(
                    f"{API_BASE_URL}/api/monitored-products/{product_id}",
                    json={"enabled": enabled},
                )
                response.raise_for_status()
            
            # Refresh products, staying on the same page.
            page = self.current_page
            await self.load_products()
            self.current_page = min(page, self.total_pages)
        except Exception as exc:
            self.error_message = f"Failed to toggle product: {str(exc)}"
