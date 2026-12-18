import reflex as rx

from ..components.sidebar import sidebar
from ..states.account import AccountState
from ..states.products import SHOW_CHOICES, SORT_CHOICES, ProductsState

def product_row(
    product,
) -> rx.Component:
    return rx.table.row(
        # The vendor's page.
        rx.table.cell(
            rx.cond(
                product["vendor_href"] != "",
                rx.link(
                    product["vendor"],
                    href=product["vendor_href"],
                    weight="medium",
                ),
                rx.text(product["vendor"]),
            )
        ),

        rx.table.cell(
            rx.hstack(
                rx.text(product["product"]),
                rx.cond(
                    product["new"],
                    rx.badge("New", color_scheme="blue", variant="soft"),
                    rx.fragment(),
                ),
                spacing="2",
                align="center",
            )
        ),

        # Added by the monthly product sync: from the vendor's list or
        # which advisory, and when.
        rx.table.cell(
            rx.cond(
                product["added_label"] != "",
                rx.hstack(
                    rx.cond(
                        product["added_href"] != "",
                        rx.link(product["added_label"], href=product["added_href"], size="2"),
                        rx.text(product["added_label"], size="2"),
                    ),
                    rx.text(product["added_date"], size="1", color="var(--gray-9)"),
                    spacing="2",
                    align="center",
                ),
                rx.text("—", color="var(--gray-10)"),
            )
        ),

        rx.table.cell(
            rx.cond(
                product["monitored"],
                rx.badge(
                    "Monitoring",
                    color_scheme="green",
                    variant="soft",
                ),
                rx.badge(
                    "Not monitoring",
                    color_scheme="gray",
                    variant="soft",
                ),
            )
        ),

        rx.table.cell(
            rx.switch(
                checked=product["monitored"],
                disabled=AccountState.read_only,
                on_change=lambda checked: ProductsState.toggle_product(
                    product_id=product["id"],
                    enabled=checked,
                ),
            ),
        ),
    )


def pagination_controls() -> rx.Component:
    return rx.hstack(
        rx.button(
            "<<",
            on_click=ProductsState.first_page,
            disabled=(
                ProductsState.current_page <= 1
            ),
            variant="soft",
        ),

        rx.button(
            "<",
            on_click=ProductsState.previous_page,
            disabled=(
                ProductsState.current_page <= 1
            ),
            variant="soft",
        ),

        rx.text(
            "Page ",
            ProductsState.current_page,
            " of ",
            ProductsState.total_pages,
            color="var(--gray-9)",
        ),

        rx.button(
            ">",
            on_click=ProductsState.next_page,
            disabled=(
                ProductsState.current_page
                >= ProductsState.total_pages
            ),
            variant="soft",
        ),

        rx.button(
            ">>",
            on_click=ProductsState.last_page,
            disabled=(
                ProductsState.current_page
                >= ProductsState.total_pages
            ),
            variant="soft",
        ),

        spacing="2",
        align="center",
    )

def products_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(
                rx.heading(
                    "Products",
                    size="7",
                ),

                rx.text(
                    (
                        "All collected products and "
                        "their monitoring status. Toggle switches to enable/disable monitoring. "
                        "New products (added by the monthly product sync) start with monitoring off."
                    ),
                    color="var(--gray-9)",
                ),
                rx.hstack(
                    rx.hstack(
                        rx.input(
                            placeholder="Search products or vendors...",
                            value=ProductsState.search_query,
                            on_change=ProductsState.set_search_query,
                            width="320px",
                        ),

                        rx.hstack(
                            rx.text("Show", color="var(--gray-9)"),
                            rx.select(
                                SHOW_CHOICES,
                                value=ProductsState.show,
                                on_change=ProductsState.set_show,
                                width="160px",
                            ),
                            # Products the latest monthly product sync
                            # added; a click shows them.
                            rx.cond(
                                ProductsState.new_count > 0,
                                rx.badge(
                                    ProductsState.new_count.to_string() + " new",
                                    color_scheme="blue",
                                    variant="solid",
                                    cursor="pointer",
                                    on_click=ProductsState.set_show("New products"),
                                ),
                                rx.fragment(),
                            ),
                            spacing="2",
                            align="center",
                        ),

                        rx.hstack(
                            rx.text("Sort by", color="var(--gray-9)"),
                            rx.select(
                                SORT_CHOICES,
                                value=ProductsState.sort_by,
                                on_change=ProductsState.set_sort_by,
                                width="170px",
                            ),
                            spacing="2",
                            align="center",
                        ),

                        spacing="4",
                        align="center",
                        wrap="wrap",
                    ),

                    rx.hstack(
                        pagination_controls(),
                        
                        rx.text(
                            "Rows per page:",
                            color="var(--gray-9)",
                        ),

                        rx.select(
                            [
                                "25",
                                "50",
                                "100",
                            ],
                            value=ProductsState.page_size.to_string(),
                            on_change=ProductsState.set_page_size,
                            width="90px",
                        ),

                        spacing="3",
                        align="center",
                    ),

                    justify="between",
                    align="center",
                    wrap="wrap",
                    spacing="4",
                    width="100%",
                ),
                rx.cond(
                    ProductsState.error_message != "",
                    rx.callout(
                        ProductsState.error_message,
                        icon="triangle_alert",
                        color_scheme="red",
                        width="100%",
                    ),
                    rx.fragment(),
                ),

                rx.cond(
                    ProductsState.loading,
                    rx.center(
                        rx.spinner(),
                        width="100%",
                        padding="32px",
                    ),
                    rx.cond(
                        ProductsState.filtered_products.length()
                        == 0,
                        rx.callout(
                            "No products found.",
                            icon="info",
                        ),
                        rx.vstack(
                            rx.table.root(
                                rx.table.header(
                                    rx.table.row(
                                        rx.table.column_header_cell(
                                            "Vendor"
                                        ),
                                        rx.table.column_header_cell(
                                            "Product"
                                        ),
                                        rx.table.column_header_cell(
                                            "Added automatically"
                                        ),
                                        rx.table.column_header_cell(
                                            "Status"
                                        ),
                                        rx.table.column_header_cell(
                                            "Monitor"
                                        ),
                                    )
                                ),

                                rx.table.body(
                                    rx.foreach(
                                        ProductsState.paginated_products,
                                        product_row,
                                    )
                                ),

                                width="100%",
                            ),

                            rx.center(
                                pagination_controls(),
                                width="100%",
                            ),

                            spacing="4",
                            width="100%",
                        ),
                    ),
                ),

                spacing="5",
                align="start",
                width="100%",
            ),

            class_name="app-content",
            padding="32px",
            box_sizing="border-box",
            min_height="100vh",
        ),

        width="100%",
    )
