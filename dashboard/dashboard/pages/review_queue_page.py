import reflex as rx

from ..components.assign import assignee_select
from ..components.date_field import date_field
from ..components.schedule_dialog import planned_info
from ..components.not_affected import row_opacity
from ..components.help import help_link
from ..components.sidebar import sidebar
from ..constants import VENDORS
from ..states.review_queue import (
    ALL_CLIENTS,
    VIEW_BY_ADVISORY,
    VIEW_BY_CLIENT,
    ReviewQueueClientState,
    ReviewQueueState,
)

SEVERITY_OPTIONS = [
    "All severities",
    "Critical",
    "High",
    "Medium",
    "Low",
    "None",
]

VENDOR_OPTIONS = ["All vendors"] + [v["name"] for v in VENDORS]


# At most two lines, then "…".
TWO_LINES = {
    "display": "-webkit-box",
    "-webkit-line-clamp": "2",
    "-webkit-box-orient": "vertical",
    "overflow": "hidden",
    "overflow_wrap": "anywhere",
}

# The CVEs column: fixed, so a long list wraps instead of stretching the row.
CVE_COLUMN_WIDTH = "150px"


def advisory_cell(item: dict) -> rx.Component:
    """Advisory ID + linked title: the first column of both views, and the
    widest; the title shows at most two lines (all of it on hover)."""
    return rx.table.cell(
        rx.vstack(
            rx.text(
                item["advisory_id"],
                size="1",
                color="var(--gray-10)",
                white_space="nowrap",
            ),
            rx.link(
                item["title"],
                href=item["href"],
                title=item["title"],
                style=TWO_LINES,
            ),
            spacing="0",
            align="start",
        ),
        min_width="220px",
    )


def cves_cell(item: dict) -> rx.Component:
    """The first CVEs, one per line, then "+N more": hover shows them
    all, a click opens the full list."""
    return rx.table.cell(
        rx.vstack(
            rx.foreach(
                item["cve_preview"],
                lambda cve: rx.text(cve, size="2", white_space="nowrap"),
            ),
            rx.cond(
                item["cves_more"] > 0,
                rx.popover.root(
                    rx.popover.trigger(
                        rx.link(
                            "+",
                            item["cves_more"].to_string(),
                            " more",
                            size="1",
                            title=item["cves"],
                            cursor="pointer",
                            white_space="nowrap",
                        ),
                    ),
                    rx.popover.content(
                        rx.flex(
                            rx.foreach(
                                item["cves"].split(", "),
                                lambda cve: rx.text(cve, size="2", white_space="nowrap"),
                            ),
                            wrap="wrap",
                            spacing="1",
                            column_gap="12px",
                        ),
                        max_width="min(360px, 90vw)",
                        max_height="240px",
                        overflow_y="auto",
                    ),
                ),
            ),
            spacing="0",
            align="start",
        ),
        width=CVE_COLUMN_WIDTH,
        min_width=CVE_COLUMN_WIDTH,
    )


def narrow_cell(value) -> rx.Component:
    return rx.table.cell(value, white_space="nowrap", width="1%")


def advisory_columns(item: dict) -> list[rx.Component]:
    """Vendor .. Updated, the same in both views."""
    return [
        narrow_cell(item["vendor"]),
        cves_cell(item),
        narrow_cell(item["cvss"]),
        narrow_cell(item["severity"]),
        narrow_cell(item["published_date"]),
        narrow_cell(item["updated_date"]),
    ]


ADVISORY_HEADERS = [
    "Vendor",
    "CVEs",
    "CVSS",
    "Severity",
    "Published",
    "Updated",
]


def header_row(*names: str) -> rx.Component:
    return rx.table.header(
        rx.table.row(
            *(
                rx.table.column_header_cell(name, white_space="nowrap")
                for name in names
            )
        )
    )


def queue_table(header: rx.Component, rows) -> rx.Component:
    """On a narrow screen the table scrolls inside its box; the page
    itself never scrolls sideways."""
    return rx.box(
        rx.table.root(
            header,
            rx.table.body(rows),
            width="100%",
            # Visible sideways scrollbar (assets/theme.css).
            class_name="wide-table",
        ),
        width="100%",
        max_width="100%",
        overflow_x="auto",
    )


def advisory_row(item: dict) -> rx.Component:
    return rx.table.row(
        advisory_cell(item),
        *advisory_columns(item),
    )


def client_row(item: dict) -> rx.Component:
    return rx.table.row(
        advisory_cell(item),
        rx.table.cell(
            rx.text(
                item["client_name"],
                title=item["client_name"],
                white_space="nowrap",
                overflow="hidden",
                text_overflow="ellipsis",
                max_width="180px",
            ),
        ),
        narrow_cell(
            rx.vstack(
                rx.badge(
                    item["client_status"],
                    color_scheme=rx.match(
                        item["client_status"],
                        ("Updated", "green"),
                        ("Scheduled", "blue"),
                        ("Not affected", "gray"),
                        "orange",
                    ),
                    variant="soft",
                ),
                # Patch scheduling (trial).
                planned_info(item["planned_label"], item["planned_overdue"],
                             item["client_status"] == "Scheduled"),
                spacing="1",
                align="start",
            )
        ),
        rx.table.cell(
            assignee_select(
                item["review_id"], item["review_note"],
                lambda value: ReviewQueueClientState.assign(item["id"], item["client_id"], "review", value),
                label="Review",
            )
        ),
        rx.table.cell(
            assignee_select(
                item["update_id"], item["update_note"],
                lambda value: ReviewQueueClientState.assign(item["id"], item["client_id"], "update", value),
                label="Scheduled",
            )
        ),
        *advisory_columns(item),
        # Not affected rows: last (the API's order) and lighter.
        opacity=row_opacity(item["client_status"] == "Not affected"),
    )


def pagination_controls(state) -> rx.Component:
    return rx.hstack(
        rx.icon_button(
            rx.icon("chevrons-left", size=16),
            on_click=state.first_page,
            disabled=state.page <= 1,
            variant="outline",
            size="2",
        ),
        rx.icon_button(
            rx.icon("chevron-left", size=16),
            on_click=state.previous_page,
            disabled=state.page <= 1,
            variant="outline",
            size="2",
        ),
        rx.text(
            "Page ",
            state.page,
            " of ",
            state.total_pages,
            size="2",
            weight="medium",
        ),
        rx.icon_button(
            rx.icon("chevron-right", size=16),
            on_click=state.next_page,
            disabled=state.page >= state.total_pages,
            variant="outline",
            size="2",
        ),
        rx.icon_button(
            rx.icon("chevrons-right", size=16),
            on_click=state.last_page,
            disabled=state.page >= state.total_pages,
            variant="outline",
            size="2",
        ),
        spacing="2",
        align="center",
    )


def date_range(label: str, state, prefix: str) -> rx.Component:
    return rx.hstack(
        rx.text(label, size="2", weight="medium"),
        date_field(
            getattr(state, f"{prefix}_from"),
            getattr(state, f"set_{prefix}_from"),
            label=f"{label.rstrip(':')} from",
        ),
        rx.text("to", size="2", color="var(--gray-9)"),
        date_field(
            getattr(state, f"{prefix}_to"),
            getattr(state, f"set_{prefix}_to"),
            label=f"{label.rstrip(':')} to",
        ),
        spacing="2",
        align="center",
    )


def filter_bar(state, *view_filters: rx.Component) -> rx.Component:
    """The shared filters, after the view's own ones."""
    return rx.vstack(
        rx.hstack(
            *view_filters,
            rx.input(
                placeholder="Min CVSS",
                type="number",
                min="0",
                max="10",
                step="0.1",
                value=state.min_cvss,
                on_change=state.set_min_cvss,
                on_blur=state.apply_min_cvss,
                on_key_down=state.min_cvss_key_down,
                width="110px",
            ),
            rx.select(
                SEVERITY_OPTIONS,
                value=rx.cond(
                    state.selected_severity == "",
                    "All severities",
                    state.selected_severity,
                ),
                on_change=state.set_severity,
                width="160px",
            ),
            rx.select(
                VENDOR_OPTIONS,
                value=rx.cond(
                    state.selected_vendor == "",
                    "All vendors",
                    state.selected_vendor,
                ),
                on_change=state.set_vendor,
                width="180px",
            ),
            rx.hstack(
                rx.switch(
                    checked=state.monitored_only,
                    on_change=state.set_monitored_only,
                ),
                rx.text("Monitoring products only", size="2"),
                spacing="2",
                align="center",
            ),
            spacing="3",
            align="center",
            wrap="wrap",
        ),
        rx.hstack(
            date_range("Published:", state, "published"),
            date_range("Updated:", state, "updated"),
            spacing="5",
            align="center",
            wrap="wrap",
        ),
        rx.hstack(
            rx.button(
                "Last 7 days",
                on_click=state.set_last_days(7),
                variant="soft",
                size="1",
            ),
            rx.button(
                "Last 30 days",
                on_click=state.set_last_days(30),
                variant="soft",
                size="1",
            ),
            rx.text(
                "Presets: published or updated in that period. "
                "Both ranges set: matches published OR updated.",
                size="1",
                color="var(--gray-9)",
            ),
            rx.spacer(),
            rx.button(
                "Clear filters",
                on_click=state.clear_filters,
                variant="outline",
                size="1",
                disabled=~state.has_filters,
            ),
            spacing="2",
            align="center",
            width="100%",
            wrap="wrap",
        ),
        spacing="3",
        width="100%",
    )


def status_tab(label: str, status: str) -> rx.Component:
    return rx.button(
        label,
        on_click=ReviewQueueState.set_status(status),
        variant=rx.cond(
            ReviewQueueState.selected_status == status,
            "solid",
            "outline",
        ),
    )


def results(state, empty: str, table: rx.Component, noun: str) -> rx.Component:
    return rx.vstack(
        rx.text(
            state.total.to_string() + noun,
            size="2",
            color_scheme="gray",
        ),
        rx.cond(
            state.error != "",
            rx.callout(
                state.error,
                icon="triangle_alert",
                color_scheme="red",
            ),
        ),
        rx.cond(
            state.total == 0,
            rx.cond(
                state.error == "",
                rx.callout(empty, icon="circle_check"),
            ),
            table,
        ),
        rx.cond(
            state.total > 0,
            rx.center(
                pagination_controls(state),
                width="100%",
                padding_top="12px",
            ),
        ),
        spacing="4",
        width="100%",
        align="start",
    )


def by_advisory_view() -> rx.Component:
    state = ReviewQueueState

    return rx.vstack(
        rx.hstack(
            status_tab("New", "NEW"),
            status_tab("Reviewing", "REVIEWING"),
            status_tab("Applicable", "APPLICABLE"),
            spacing="3",
            wrap="wrap",
        ),
        filter_bar(state),
        results(
            state,
            "No advisories in this queue.",
            queue_table(
                header_row("Advisory", *ADVISORY_HEADERS),
                rx.foreach(state.items, advisory_row),
            ),
            " advisories",
        ),
        spacing="5",
        width="100%",
        align="start",
    )


def by_client_view() -> rx.Component:
    state = ReviewQueueClientState

    return rx.vstack(
        filter_bar(
            state,
            rx.select.root(
                rx.select.trigger(placeholder="All clients"),
                rx.select.content(
                    rx.select.item("All clients", value=ALL_CLIENTS),
                    rx.foreach(
                        state.client_options,
                        lambda option: rx.select.item(
                            option["name"],
                            value=option["id"],
                        ),
                    ),
                ),
                value=state.selected_client,
                on_change=state.set_client,
            ),
            rx.select.root(
                rx.select.trigger(),
                rx.select.content(
                    rx.select.item("Still open (Reviewing, Scheduled)", value="open"),
                    rx.select.item("Reviewing", value="reviewing"),
                    rx.select.item("Scheduled", value="scheduled"),
                    rx.select.item("Updated", value="updated"),
                    rx.select.item("Not affected", value="not_affected"),
                    rx.select.item("All client statuses", value="all"),
                ),
                value=state.client_status,
                on_change=state.set_client_status,
            ),
        ),
        rx.text(
            "Advisories that are New, Reviewing or Applicable. A client's "
            "status is its least advanced over the advisory's CVEs: "
            "Updated means Updated for all of them. Clients marked Not "
            "affected come last.",
            size="1",
            color="var(--gray-9)",
        ),
        results(
            state,
            "Nothing left to do for these filters.",
            queue_table(
                header_row("Advisory", "Client", "Client status", "Review", "Scheduled", *ADVISORY_HEADERS),
                rx.foreach(state.items, client_row),
            ),
            " client rows",
        ),
        spacing="5",
        width="100%",
        align="start",
    )


def review_queue_page() -> rx.Component:
    return rx.box(
        sidebar(),
        rx.box(
            rx.vstack(
                rx.hstack(
                    rx.heading(
                        "Review Queue",
                        size="7",
                    ),
                    help_link("review-queue", "Review Queue"),
                    spacing="2",
                    align="center",
                ),
                rx.text(
                    "Advisories waiting for analyst review, and what each "
                    "affected client still needs.",
                ),
                rx.segmented_control.root(
                    rx.segmented_control.item("By advisory", value=VIEW_BY_ADVISORY),
                    rx.segmented_control.item("By client", value=VIEW_BY_CLIENT),
                    value=ReviewQueueState.view,
                    on_change=ReviewQueueState.set_view,
                ),
                rx.cond(
                    ReviewQueueState.view == VIEW_BY_CLIENT,
                    by_client_view(),
                    by_advisory_view(),
                ),
                width="100%",
                spacing="5",
                align="start",
            ),
            class_name="app-content",
            padding="32px",
            box_sizing="border-box",
            min_height="100vh",
        ),

        width="100%",
    )
