import reflex as rx

from ..components.sidebar import sidebar
from ..states.activity import ActivityState


def activity_row(
    item,
) -> rx.Component:
    return rx.table.row(
        rx.table.cell(
            rx.text(
                item["time"],
                size="2",
                color="var(--gray-9)",
                white_space="nowrap",
            )
        ),

        rx.table.cell(
            rx.text(
                item["username"],
                weight="medium",
            )
        ),

        rx.table.cell(
            rx.badge(
                item["action"],
                variant="soft",
            )
        ),

        rx.table.cell(
            rx.badge(
                item["type_label"],
                variant="outline",
            )
        ),

        rx.table.cell(
            rx.cond(
                item["href"] != "",
                rx.link(
                    item["item_label"],
                    href=item["href"],
                    weight="medium",
                    text_decoration="none",
                ),
                rx.text(
                    item["item_label"],
                    weight="medium",
                ),
            )
        ),

        rx.table.cell(
            rx.text(
                item["summary"],
                size="2",
            )
        ),
    )


def pagination_controls() -> rx.Component:
    return rx.hstack(
        rx.button(
            "<",
            on_click=(
                ActivityState.previous_page
            ),
            disabled=(
                ActivityState.current_page
                <= 1
            ),
            variant="soft",
        ),

        rx.text(
            "Page ",
            ActivityState.current_page,
            " of ",
            ActivityState.total_pages,
            color="var(--gray-9)",
        ),

        rx.button(
            ">",
            on_click=(
                ActivityState.next_page
            ),
            disabled=(
                ActivityState.current_page
                >= ActivityState.total_pages
            ),
            variant="soft",
        ),

        spacing="2",
        align="center",
    )


def activity_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(
                # ---------------------------------
                # Page heading
                # ---------------------------------
                rx.box(
                    rx.heading(
                        "Recent Changes",
                        size="7",
                    ),

                    rx.text(
                        (
                            "Recent analyst activity, "
                            "workflow changes and "
                            "client updates."
                        ),
                        color="var(--gray-9)",
                    ),

                    width="100%",
                ),

                # ---------------------------------
                # Main filters
                # ---------------------------------
                rx.hstack(
                    rx.button(
                        "All",
                        on_click=lambda: (
                            ActivityState
                            .change_entity_filter(
                                ""
                            )
                        ),
                        variant="soft",
                    ),

                    rx.button(
                        "Workflow",
                        on_click=lambda: (
                            ActivityState
                            .change_entity_filter(
                                "ADVISORY_WORKFLOW"
                            )
                        ),
                        variant="soft",
                    ),

                    rx.button(
                        "Client CVE",
                        on_click=lambda: (
                            ActivityState
                            .change_entity_filter(
                                "CLIENT_CVE_TRACKING"
                            )
                        ),
                        variant="soft",
                    ),

                    rx.button(
                        "Clients",
                        on_click=lambda: (
                            ActivityState
                            .change_entity_filter(
                                "CLIENT"
                            )
                        ),
                        variant="soft",
                    ),

                    rx.button(
                        "Products",
                        on_click=lambda: (
                            ActivityState
                            .change_entity_filter(
                                "PRODUCT"
                            )
                        ),
                        variant="soft",
                    ),

                    spacing="2",
                    wrap="wrap",
                    width="100%",
                ),

                # ---------------------------------
                # Analyst search + pagination
                # ---------------------------------
                rx.hstack(
                    rx.hstack(
                        rx.input(
                            placeholder=(
                                "Filter by analyst..."
                            ),
                            value=(
                                ActivityState
                                .username_filter
                            ),
                            on_change=(
                                ActivityState
                                .set_username_filter
                            ),
                            width="260px",
                        ),

                        # CVE number or part of it (Enter applies).
                        rx.input(
                            rx.input.slot(rx.icon("search", size=14)),
                            placeholder="Search by CVE, e.g. CVE-2026-12345",
                            value=ActivityState.cve_filter,
                            on_change=ActivityState.set_cve_filter,
                            on_key_down=ActivityState.cve_key_down,
                            width="280px",
                            aria_label="Search by CVE",
                        ),

                        rx.button(
                            "Apply",
                            on_click=(
                                ActivityState
                                .apply_filters
                            ),
                            variant="soft",
                        ),

                        rx.button(
                            "Clear",
                            on_click=(
                                ActivityState
                                .clear_filters
                            ),
                            variant="ghost",
                        ),

                        spacing="2",
                        align="center",
                    ),

                    pagination_controls(),

                    justify="between",
                    align="center",
                    width="100%",
                    wrap="wrap",
                ),

                # ---------------------------------
                # Errors
                # ---------------------------------
                rx.cond(
                    ActivityState.error_message
                    != "",
                    rx.callout(
                        ActivityState
                        .error_message,
                        icon="triangle_alert",
                        color_scheme="red",
                        width="100%",
                    ),
                    rx.fragment(),
                ),

                # ---------------------------------
                # Activity table
                # ---------------------------------
                rx.cond(
                    ActivityState.loading,

                    rx.center(
                        rx.spinner(),
                        width="100%",
                        padding="48px",
                    ),

                    rx.cond(
                        ActivityState.items.length()
                        == 0,

                        rx.card(
                            rx.center(
                                rx.vstack(
                                    rx.heading(
                                        ActivityState.empty_title,
                                        size="4",
                                    ),

                                    rx.text(
                                        (
                                            "There are no "
                                            "audit entries "
                                            "matching the "
                                            "current filters."
                                        ),
                                        color="var(--gray-9)",
                                    ),

                                    align="center",
                                    spacing="2",
                                ),

                                padding="48px",
                                width="100%",
                            ),

                            width="100%",
                        ),

                        rx.card(
                            rx.table.root(
                                rx.table.header(
                                    rx.table.row(
                                        rx.table.column_header_cell(
                                            "Time"
                                        ),
                                        rx.table.column_header_cell(
                                            "User"
                                        ),
                                        rx.table.column_header_cell(
                                            "Action"
                                        ),
                                        rx.table.column_header_cell(
                                            "Type"
                                        ),
                                        rx.table.column_header_cell(
                                            "Item"
                                        ),
                                        rx.table.column_header_cell(
                                            "Change"
                                        ),
                                    )
                                ),

                                rx.table.body(
                                    rx.foreach(
                                        ActivityState.items,
                                        activity_row,
                                    )
                                ),

                                width="100%",
                                variant="surface",
                            ),

                            width="100%",
                            overflow_x="auto",
                        ),
                    ),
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