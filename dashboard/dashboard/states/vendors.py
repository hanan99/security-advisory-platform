import reflex as rx
from ..config import API_BASE_URL
from ..utils import api_client
from ..url_state import first, flag, query_values, replace_url
from ..components.back import remember_page_name
from ..constants import VENDORS
from ..types import (
    ProductSearchResult,
    VendorProduct,
    VendorClientItem,
)

# Rows that fit in the vendor page's boxes (components/list_box.py,
# 380px): product rows are about 77px, client rows about 45px under the
# table header. More than that: "Show all".
PRODUCT_ROWS_VISIBLE = 4
CLIENT_ROWS_VISIBLE = 7


class VendorsState(rx.State):
    product_search_query: str = ""

    all_products: list[
        ProductSearchResult
    ] = []

    product_search_results: list[
        ProductSearchResult
    ] = []

    loading: bool = False
    error_message: str = ""

    @rx.event
    async def load_products(self):
        self.loading = True
        self.error_message = ""
        self.all_products = []
        self.product_search_results = []
        # Back, a reload or a link: the search in the URL (url_state.py).
        values = query_values(self)
        if "q" in values:
            self.product_search_query = first(values, "q")

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/products/"
                    )
                )

                response.raise_for_status()

                data = response.json()

                products = (
                    data
                    if isinstance(data, list)
                    else data.get(
                        "items",
                        data.get(
                            "value",
                            [],
                        ),
                    )
                )

                results: list[
                    ProductSearchResult
                ] = []

                for item in products:
                    vendor_name = str(
                        item.get(
                            "vendor",
                            "",
                        )
                    )

                    vendor_config = next(
                        (
                            vendor
                            for vendor in VENDORS
                            if (
                                vendor["api_vendor"]
                                .lower()
                                == vendor_name.lower()
                            )
                        ),
                        None,
                    )

                    if vendor_config is None:
                        continue

                    results.append(
                        {
                            "id": item["id"],
                            "product": str(
                                item.get(
                                    "product",
                                    "",
                                )
                            ),
                            "vendor": vendor_name,
                            "href": (
                                "/vendors/"
                                + vendor_config["slug"]
                                + "?product="
                                + str(
                                    item.get(
                                        "product",
                                        "",
                                    )
                                )
                            ),
                        }
                    )

                self.all_products = results

        except Exception as exc:
            self.error_message = str(exc)

        finally:
            self.loading = False

        # The search typed before: its results again.
        return self.set_product_search_query(self.product_search_query)

    @rx.event
    def set_product_search_query(
        self,
        value: str,
    ):
        self.product_search_query = value
        sync_url = replace_url(
            "/vendors",
            [("q", value.strip())] if value.strip() else [],
        )

        query = (
            value
            .strip()
            .lower()
        )

        if not query:
            self.product_search_results = []
            return sync_url

        self.product_search_results = [
            product
            for product in self.all_products
            if (
                query
                in product["product"].lower()
                or query
                in product["vendor"].lower()
            )
        ]
        return sync_url



class VendorState(rx.State):
    vendor_name: str = ""
    api_vendor_name: str = ""
    products: list[VendorProduct] = []
    product_count: int = 0
    monitored_count: int = 0
    loading: bool = False
    error_message: str = ""
    product_search_query: str = ""
    vendor_id: int = 0

    # False: the products list is a fixed-height box that scrolls
    # inside itself; True: "Show all" grows it to the full list.
    products_expanded: bool = False
    # The same for the clients table.
    clients_expanded: bool = False

    clients: list[
        VendorClientItem
    ] = []

    client_count: int = 0

    @rx.event
    async def load_vendor(self):
        self.loading = True
        self.error_message = ""
        self.products = []
        # "Show all" of each box: from the URL (Back, a reload), else
        # closed.
        values = query_values(self)
        self.products_expanded = flag(values, "all_products")
        self.clients_expanded = flag(values, "all_clients")

        self.clients = []
        self.client_count = 0
        self.vendor_id = 0

        try:
            path = (
                self.router.url.path
                .rstrip("/")
            )

            slug = path.split("/")[-1]

            vendor_config = next(
                (
                    vendor
                    for vendor in VENDORS
                    if vendor["slug"] == slug
                ),
                None,
            )

            if vendor_config is None:
                self.error_message = (
                    f"Unknown vendor: {slug}"
                )
                return

            query_params = (
                self.router.url.query_parameters
            )

            product_query = (
                query_params.get(
                    "product"
                )
            )

            if isinstance(
                product_query,
                list,
            ):
                product_query = (
                    product_query[0]
                    if product_query
                    else ""
                )

            self.product_search_query = str(
                product_query
                or ""
            )

            self.vendor_name = (
                vendor_config["name"]
            )

            api_vendor = (
                vendor_config["api_vendor"]
            )
            self.api_vendor_name = api_vendor
            async with api_client(
                state=self,
            ) as client:

                vendor_response = await client.get(
                    f"{API_BASE_URL}/api/vendors/"
                )

                vendor_response.raise_for_status()

                vendor_data = vendor_response.json()

                db_vendor = next(
                    (
                        item
                        for item in vendor_data
                        if str(
                            item.get("name", "")
                        ).lower()
                        == api_vendor.lower()
                    ),
                    None,
                )

                if db_vendor is None:
                    raise ValueError(
                        (
                            "Vendor not found in database: "
                            f"{api_vendor}"
                        )
                    )

                self.vendor_id = int(
                    db_vendor["id"]
                )

                clients_response = await client.get(
                    (
                        f"{API_BASE_URL}/api/vendors/"
                        f"{self.vendor_id}/clients"
                    )
                )

                clients_response.raise_for_status()

                clients_data = clients_response.json()

                self.clients = [
                    {
                        "client_id": int(
                            item["client_id"]
                        ),
                        "client_name": str(
                            item.get(
                                "client_name",
                                "",
                            )
                        ),
                        "analysis_enabled": bool(
                            item.get(
                                "analysis_enabled",
                                False,
                            )
                        ),
                        "remediation_enabled": bool(
                            item.get(
                                "remediation_enabled",
                                False,
                            )
                        ),
                        "sla_remediation": str(
                            item.get(
                                "sla_remediation"
                            )
                            or ""
                        ),
                        "remediation_notes": str(
                            item.get(
                                "remediation_notes"
                            )
                            or ""
                        ),
                        "href": (
                            f"/clients/{item['client_id']}"
                        ),
                    }
                    for item in clients_data
                ]

                self.client_count = len(
                    self.clients
                )

                product_response = (
                    await client.get(
                        (
                            f"{API_BASE_URL}/"
                            "api/products/"
                        ),
                        params={
                            "vendor": api_vendor,
                        },
                    )
                )

                product_response.raise_for_status()

                product_data = (
                    product_response.json()
                )

                if isinstance(
                    product_data,
                    list,
                ):
                    product_items = product_data
                else:
                    product_items = (
                        product_data.get(
                            "value",
                            product_data.get(
                                "items",
                                [],
                            ),
                        )
                    )

                monitored_response = (
                    await client.get(
                        (
                            f"{API_BASE_URL}/"
                            "api/monitored-products/"
                        )
                    )
                )

                monitored_response.raise_for_status()

                monitored_data = (
                    monitored_response.json()
                )

                if isinstance(
                    monitored_data,
                    list,
                ):
                    monitored_items = (
                        monitored_data
                    )
                else:
                    monitored_items = (
                        monitored_data.get(
                            "value",
                            monitored_data.get(
                                "items",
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

                self.products = [
                    {
                        "id": item["id"],
                        "name": item["product"],
                        "monitored": (
                            item["id"]
                            in monitored_ids
                        ),
                    }
                    for item in product_items
                ]

                self.product_count = len(
                    self.products
                )

                self.monitored_count = sum(
                    1
                    for item in self.products
                    if item["monitored"]
                )

        except Exception as exc:
            self.error_message = str(exc)

        finally:
            self.loading = False

        # Names the page for the next page's "Back to Citrix".
        if self.vendor_name:
            return remember_page_name(self.vendor_name)

    @rx.event
    async def update_product_monitoring(
        self,
        product_id: int,
        enabled: bool,
    ):
        self.error_message = ""

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.put(
                    (
                        f"{API_BASE_URL}/"
                        f"api/monitored-products/{product_id}"
                    ),
                    json={
                        "enabled": enabled,
                    },
                )

                response.raise_for_status()

                saved = response.json()

                saved_enabled = bool(
                    saved.get(
                        "enabled",
                        enabled,
                    )
                )

                self.products = [
                    {
                        **item,
                        "monitored": saved_enabled,
                    }
                    if item["id"] == product_id
                    else item
                    for item in self.products
                ]

                self.monitored_count = sum(
                    1
                    for item in self.products
                    if item["monitored"]
                )

        except Exception as exc:
            self.error_message = str(exc)

    @rx.var
    def all_products_monitored(self) -> bool:
        return (
            self.product_count > 0
            and self.monitored_count
            == self.product_count
        )


    @rx.event
    async def update_all_product_monitoring(
        self,
        enabled: bool,
    ):
        self.error_message = ""

        try:
            async with api_client(
                state=self,
                timeout=20.0,
            ) as client:
                response = await client.put(
                    (
                        f"{API_BASE_URL}/"
                        "api/monitored-products/"
                        f"vendor/{self.api_vendor_name}"
                    ),
                    json={
                        "enabled": enabled,
                    },
                )

                response.raise_for_status()

            self.products = [
                {
                    **item,
                    "monitored": enabled,
                }
                for item in self.products
            ]

            self.monitored_count = (
                self.product_count
                if enabled
                else 0
            )

        except Exception as exc:
            self.error_message = str(exc)

    def _sync_url(self):
        """The search and open boxes in the URL (url_state.py)."""
        pairs = []
        if self.product_search_query.strip():
            pairs.append(("product", self.product_search_query.strip()))
        if self.products_expanded:
            pairs.append(("all_products", "1"))
        if self.clients_expanded:
            pairs.append(("all_clients", "1"))
        return replace_url(self.router.url.path, pairs)

    @rx.event
    def set_product_search_query(
        self,
        value: str,
    ):
        self.product_search_query = value
        return self._sync_url()

    @rx.event
    def toggle_products_expanded(self):
        self.products_expanded = (
            not self.products_expanded
        )
        return self._sync_url()

    @rx.event
    def toggle_clients_expanded(self):
        self.clients_expanded = (
            not self.clients_expanded
        )
        return self._sync_url()

    @rx.var
    def has_more_clients(self) -> bool:
        return (
            self.client_count
            > CLIENT_ROWS_VISIBLE
        )

    @rx.var
    def has_more_products(self) -> bool:
        return (
            len(self.filtered_products)
            > PRODUCT_ROWS_VISIBLE
        )

    @rx.var
    def filtered_products(
        self,
    ) -> list[VendorProduct]:
        query = (
            self.product_search_query
            .strip()
            .lower()
        )

        products = self.products

        if query:
            products = [
                product
                for product in products
                if query
                in product["name"].lower()
            ]

        return sorted(
            products,
            key=lambda product: (
                not product["monitored"]
            ),
        )