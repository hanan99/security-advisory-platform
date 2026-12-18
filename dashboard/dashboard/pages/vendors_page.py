import reflex as rx

from ..components.back import back_link

from ..components.sidebar import sidebar
from ..states.account import AccountState
from ..components.list_box import LIST_BOX_HEIGHT, list_card_header, scroll_table
from ..constants import VENDORS
from ..states.vendors import (
    VendorState,
    VendorsState,
)

def product_search_result_row(
    product,
) -> rx.Component:
    return rx.link(
        rx.box(
            rx.hstack(
                rx.vstack(
                    rx.text(
                        product["product"],
                        size="3",
                        weight="medium",
                    ),

                    rx.text(
                        product["vendor"],
                        size="2",
                        color="var(--gray-9)",
                    ),

                    align="start",
                    spacing="1",
                ),

                rx.spacer(),

                rx.icon(
                    "arrow-right",
                    size=16,
                ),

                width="100%",
                align="center",
            ),

            padding="12px 14px",
            border_bottom=(
                "1px solid var(--gray-5)"
            ),
            width="100%",
            cursor="pointer",

            _hover={
                "background": "var(--gray-3)",
            },
        ),

        href=product["href"],
        color="inherit",
        text_decoration="none",
        width="100%",
    )

def vendor_card(
    vendor: dict[str, str],
) -> rx.Component:
    return rx.link(
        rx.card(
            rx.vstack(
                rx.hstack(
                    rx.icon(
                        "shield-check",
                        size=22,
                    ),
                    rx.heading(
                        vendor["name"],
                        size="4",
                    ),
                    spacing="3",
                    align="center",
                ),

                rx.text(
                    "View products and monitoring settings",
                    size="2",
                    color="var(--gray-9)",
                ),

                rx.hstack(
                    rx.text(
                        "Manage vendor",
                        size="2",
                        weight="medium",
                    ),
                    rx.icon(
                        "arrow-right",
                        size=16,
                    ),
                    spacing="2",
                ),

                align="start",
                spacing="4",
                width="100%",
            ),
            width="100%",
            min_height="150px",
            cursor="pointer",
        ),
        href="/vendors/" + vendor["slug"],
        color="inherit",
        text_decoration="none",
        width="100%",
    )

def vendors_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(

                rx.box(
                    rx.heading(
                        "Vendors",
                        size="7",
                    ),
                    rx.text(
                        (
                            "Manage vendor products and "
                            "security advisory monitoring."
                        ),
                        size="3",
                        color="var(--gray-9)",
                    ),
                ),

                rx.box(
                    rx.input(
                        placeholder=(
                            "Search products or services..."
                        ),
                        value=(
                            VendorsState
                            .product_search_query
                        ),
                        on_change=(
                            VendorsState
                            .set_product_search_query
                        ),
                        width="400px",
                    ),

                    rx.cond(
                        (
                            VendorsState
                            .product_search_query
                            != ""
                        ),
                        rx.card(
                            rx.vstack(
                                rx.foreach(
                                    VendorsState
                                    .product_search_results,
                                    product_search_result_row,
                                ),

                                align="start",
                                spacing="0",
                                width="100%",
                            ),

                            width="600px",
                            margin_top="8px",
                        ),
                        rx.fragment(),
                    ),

                    width="100%",
                ),
                rx.grid(
                    *[
                        vendor_card(vendor)
                        for vendor in VENDORS
                    ],
                    columns="4",
                    spacing="4",
                    width="100%",
                ),

                spacing="6",
                align="start",
                width="100%",
            ),

            class_name="app-content",
            padding="32px",
            min_height="100vh",
        ),

        width="100%",
    )

def vendor_product_row(
    product,
) -> rx.Component:
    return rx.box(
        rx.hstack(
            rx.vstack(
                rx.text(
                    product["name"],
                    size="3",
                    weight="medium",
                ),
                rx.text(
                    "Product ID: ",
                    product["id"],
                    size="2",
                    color="var(--gray-9)",
                ),
                align="start",
                spacing="1",
            ),

            rx.spacer(),

            rx.text(
                rx.cond(
                    product["monitored"],
                    "Monitoring ON",
                    "Monitoring OFF",
                ),
                size="2",
                color="var(--gray-9)",
            ),

            rx.switch(
                checked=product["monitored"],
                disabled=AccountState.read_only,
                on_change=lambda checked: (
                    VendorState.update_product_monitoring(
                        product["id"],
                        checked,
                    )
                ),
                color_scheme="green",
            ),

            spacing="3",
            align="center",
            width="100%",
        ),

        padding="14px 0",
        border_bottom=(
            "1px solid var(--gray-5)"
        ),
        width="100%",
    )

def vendor_client_row(
    client,
) -> rx.Component:
    return rx.table.row(
        rx.table.cell(
            rx.hstack(
                rx.text(
                    client["client_name"],
                    weight="medium",
                ),

                rx.icon(
                    "arrow-right",
                    size=14,
                ),

                spacing="2",
                align="center",
            ),
            white_space="nowrap",
        ),

        rx.table.cell(
            rx.badge(
                rx.cond(
                    client[
                        "analysis_enabled"
                    ],
                    "Yes",
                    "No",
                ),
                color_scheme=rx.cond(
                    client[
                        "analysis_enabled"
                    ],
                    "green",
                    "gray",
                ),
            )
        ),

        rx.table.cell(
            rx.badge(
                rx.cond(
                    client[
                        "remediation_enabled"
                    ],
                    "Yes",
                    "No",
                ),
                color_scheme=rx.cond(
                    client[
                        "remediation_enabled"
                    ],
                    "green",
                    "gray",
                ),
            )
        ),

        rx.table.cell(
            rx.cond(
                client[
                    "sla_remediation"
                ] != "",
                client[
                    "sla_remediation"
                ],
                "—",
            ),
            white_space="nowrap",
        ),

        rx.table.cell(
            rx.cond(
                client[
                    "remediation_notes"
                ] != "",
                client[
                    "remediation_notes"
                ],
                "—",
            )
        ),

        on_click=rx.redirect(
            client["href"]
        ),

        cursor="pointer",

        _hover={
            "background": (
                "var(--gray-2)"
            ),
        },
    )


def products_list(max_height) -> rx.Component:
    return rx.box(
        rx.foreach(
            VendorState.filtered_products,
            vendor_product_row,
        ),

        max_height=max_height,
        overflow_y="auto",
        padding_right="8px",
        width="100%",
    )


def vendor_products_card() -> rx.Component:
    """Products in a fixed-height box that scrolls inside itself, so
    the page stays short; "Show all" grows it to the full list."""
    return rx.card(
        rx.vstack(
            list_card_header(
                "Products",
                VendorState.product_count,
                VendorState.has_more_products,
                VendorState.products_expanded,
                VendorState.toggle_products_expanded,
            ),

            rx.cond(
                VendorState.products_expanded,
                products_list("none"),
                products_list(LIST_BOX_HEIGHT),
            ),

            align="start",
            width="100%",
        ),

        width="100%",
        min_width="0",
    )


def vendor_clients_card() -> rx.Component:
    """Clients in a box as tall as the products box, scrolling inside
    itself the same way; "Show all" grows it to the full list."""
    return rx.card(
        rx.vstack(
            list_card_header(
                "Clients",
                VendorState.client_count,
                VendorState.has_more_clients,
                VendorState.clients_expanded,
                VendorState.toggle_clients_expanded,
            ),

            rx.cond(
                VendorState.clients.length()
                > 0,

                # A fixed height only when rows are hidden, so a short
                # list doesn't leave an empty box.
                scroll_table(
                    ["Client", "Analysis", "Remediation", "SLA", "Remediation notes"],
                    rx.foreach(
                        VendorState.clients,
                        vendor_client_row,
                    ),
                    scroll=(
                        VendorState.has_more_clients
                        & ~VendorState.clients_expanded
                    ),
                ),

                rx.text(
                    (
                        "No clients currently use "
                        "this technology."
                    ),
                    color="var(--gray-9)",
                ),
            ),

            align="start",
            width="100%",
        ),

        width="100%",
        min_width="0",
    )


def vendor_detail_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(

                back_link(),

                rx.box(
                    rx.heading(
                        VendorState.vendor_name,
                        size="7",
                    ),
                    rx.text(
                        (
                            "Products and monitoring "
                            "configuration"
                        ),
                        size="3",
                        color="var(--gray-9)",
                    ),
                ),

                rx.hstack(
                    rx.badge(
                        VendorState.product_count,
                        " products",
                        variant="soft",
                    ),
                    rx.badge(
                        VendorState.monitored_count,
                        " monitored",
                        variant="soft",
                    ),
                    spacing="3",
                ),

                rx.hstack(
                    rx.switch(
                        checked=(
                            VendorState.all_products_monitored
                        ),
                        disabled=AccountState.read_only,
                        on_change=(
                            VendorState.update_all_product_monitoring
                        ),
                        color_scheme="green",
                        size="2",
                    ),
                    rx.text(
                        "Monitor all products",
                        weight="medium",
                        size="2",
                    ),
                    spacing="3",
                    align="center",
                ),

                rx.cond(
                    VendorState.error_message != "",
                    rx.box(
                        rx.text(
                            VendorState.error_message,
                            size="2",
                        ),
                        padding="12px 16px",
                        border="1px solid var(--red-7)",
                        border_radius="8px",
                        background="var(--red-3)",
                        width="100%",
                    ),
                    rx.fragment(),
                ),

                rx.input(
                    placeholder="Search products or services...",
                    value=VendorState.product_search_query,
                    on_change=VendorState.set_product_search_query,
                    width="100%",
                    max_width="350px",
                ),

                # Side by side on wide screens, stacked on narrow ones;
                # either way the clients start where the products box
                # ends, not after the full product list.
                rx.grid(
                    vendor_products_card(),
                    vendor_clients_card(),
                    columns=rx.breakpoints(
                        initial="1",
                        md="2",
                    ),
                    spacing="5",
                    align="start",
                    width="100%",
                ),

                spacing="5",
                align="start",
                width="100%",
            ),

            class_name="app-content",
            padding="32px",
            min_height="100vh",
        ),

        width="100%",
    )
