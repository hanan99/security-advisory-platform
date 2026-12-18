import reflex as rx

from ..components.sidebar import sidebar
from ..states.system_health import SystemHealthState


def status_badge(
    status,
    color,
) -> rx.Component:
    return rx.badge(
        status,
        color_scheme=color,
        variant="soft",
    )


def overdue_badge() -> rx.Component:
    return rx.badge(
        "overdue",
        color_scheme="red",
        variant="solid",
    )


def labelled_value(
    label: str,
    value,
) -> rx.Component:
    return rx.vstack(
        rx.text(
            label,
            size="1",
            color="var(--gray-9)",
        ),
        rx.text(
            value,
            weight="medium",
        ),
        spacing="1",
        align="start",
    )


# ---------------------------------
# 1. Banner
# ---------------------------------
def problem_item(
    problem,
) -> rx.Component:
    return rx.el.li(
        rx.text(
            problem,
            size="2",
        ),
    )


def status_banner() -> rx.Component:
    return rx.cond(
        SystemHealthState.ok,
        rx.callout(
            "All systems OK",
            icon="circle_check",
            color_scheme="green",
            size="2",
            width="100%",
        ),
        rx.callout.root(
            rx.callout.icon(
                rx.icon("triangle_alert"),
            ),
            rx.vstack(
                rx.text(
                    "Problems found (",
                    SystemHealthState.problem_count,
                    ")",
                    weight="bold",
                ),
                rx.el.ul(
                    rx.foreach(
                        SystemHealthState.problems,
                        problem_item,
                    ),
                    style={
                        "padding_left": "18px",
                        "margin": "0",
                    },
                ),
                spacing="1",
                align="start",
            ),
            color_scheme="red",
            size="2",
            width="100%",
        ),
    )


# ---------------------------------
# 5. Schedule, 4. Backup
# ---------------------------------
def schedule_card() -> rx.Component:
    return rx.card(
        rx.vstack(
            rx.heading(
                "Next runs",
                size="4",
            ),
            rx.hstack(
                labelled_value(
                    "Next collection window",
                    SystemHealthState.next_window,
                ),
                labelled_value(
                    "Window times",
                    SystemHealthState.window_times,
                ),
                labelled_value(
                    "Next backup",
                    SystemHealthState.next_backup,
                ),
                labelled_value(
                    "Next product sync",
                    SystemHealthState.next_product_sync,
                ),
                labelled_value(
                    "Next audit log retention",
                    SystemHealthState.next_audit_retention,
                ),
                spacing="7",
                wrap="wrap",
            ),
            rx.cond(
                SystemHealthState.schedule_note != "",
                rx.text(
                    SystemHealthState.schedule_note,
                    size="2",
                    color="var(--amber-11)",
                ),
                rx.fragment(),
            ),
            spacing="3",
            align="start",
        ),
        width="100%",
    )


def backup_card() -> rx.Component:
    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.heading(
                    "Nightly backup",
                    size="4",
                ),
                status_badge(
                    SystemHealthState.backup_status,
                    SystemHealthState.backup_color,
                ),
                rx.cond(
                    SystemHealthState.backup_overdue,
                    overdue_badge(),
                    rx.fragment(),
                ),
                spacing="2",
                align="center",
            ),
            rx.hstack(
                labelled_value(
                    "Last run",
                    SystemHealthState.backup_last_run,
                ),
                labelled_value(
                    "Duration",
                    SystemHealthState.backup_duration,
                ),
                labelled_value(
                    "Last successful",
                    SystemHealthState.backup_last_success,
                ),
                labelled_value(
                    "Restore test passed",
                    SystemHealthState.backup_restore_test,
                ),
                labelled_value(
                    "Backups kept",
                    SystemHealthState.backup_kept,
                ),
                spacing="7",
                wrap="wrap",
            ),
            rx.cond(
                SystemHealthState.backup_summary != "",
                rx.text(
                    SystemHealthState.backup_summary,
                    size="2",
                    color="var(--gray-11)",
                ),
                rx.fragment(),
            ),
            spacing="3",
            align="start",
        ),
        width="100%",
    )


def product_sync_card() -> rx.Component:
    """The monthly product sync: new products from the vendors' lists
    and last month's advisories."""
    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.heading(
                    "Monthly product sync",
                    size="4",
                ),
                status_badge(
                    SystemHealthState.product_sync_status,
                    SystemHealthState.product_sync_color,
                ),
                rx.cond(
                    SystemHealthState.product_sync_overdue,
                    overdue_badge(),
                    rx.fragment(),
                ),
                spacing="2",
                align="center",
            ),
            rx.hstack(
                labelled_value(
                    "Last run",
                    SystemHealthState.product_sync_last_run,
                ),
                labelled_value(
                    "Duration",
                    SystemHealthState.product_sync_duration,
                ),
                labelled_value(
                    "Last successful",
                    SystemHealthState.product_sync_last_success,
                ),
                labelled_value(
                    "Products added",
                    SystemHealthState.product_sync_added,
                ),
                spacing="7",
                wrap="wrap",
            ),
            rx.cond(
                SystemHealthState.product_sync_summary != "",
                rx.text(
                    SystemHealthState.product_sync_summary,
                    size="2",
                    color="var(--gray-11)",
                ),
                rx.fragment(),
            ),
            rx.link(
                "New products",
                href="/products?show=new",
                size="2",
            ),
            spacing="3",
            align="start",
        ),
        width="100%",
    )


def audit_retention_card() -> rx.Component:
    """The nightly audit log retention: Recent Changes keeps the last
    AUDIT_RETENTION_DAYS days."""
    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.heading(
                    "Audit log retention",
                    size="4",
                ),
                status_badge(
                    SystemHealthState.audit_retention_status,
                    SystemHealthState.audit_retention_color,
                ),
                rx.cond(
                    SystemHealthState.audit_retention_overdue,
                    overdue_badge(),
                    rx.fragment(),
                ),
                spacing="2",
                align="center",
            ),
            rx.hstack(
                labelled_value(
                    "Last run",
                    SystemHealthState.audit_retention_last_run,
                ),
                labelled_value(
                    "Last successful",
                    SystemHealthState.audit_retention_last_success,
                ),
                spacing="7",
                wrap="wrap",
            ),
            rx.cond(
                SystemHealthState.audit_retention_summary != "",
                rx.text(
                    SystemHealthState.audit_retention_summary,
                    size="2",
                    color="var(--gray-11)",
                ),
                rx.fragment(),
            ),
            spacing="3",
            align="start",
        ),
        width="100%",
    )


# ---------------------------------
# 3. Vendors
# ---------------------------------
def vendor_row(
    vendor,
) -> rx.Component:
    return rx.table.row(
        rx.table.cell(
            # The name opens the vendor's own advisory list (new tab).
            rx.cond(
                vendor["site_url"] != "",
                rx.link(
                    rx.hstack(
                        rx.text(
                            vendor["vendor"],
                            weight="medium",
                            white_space="nowrap",
                        ),
                        rx.icon("external-link", size=12),
                        spacing="1",
                        align="center",
                    ),
                    href=vendor["site_url"],
                    is_external=True,
                    title="Open the vendor's security advisories",
                ),
                rx.text(
                    vendor["vendor"],
                    weight="medium",
                ),
            )
        ),
        rx.table.cell(
            rx.hstack(
                status_badge(
                    vendor["status"],
                    vendor["color"],
                ),
                rx.cond(
                    vendor["overdue"],
                    overdue_badge(),
                    rx.fragment(),
                ),
                spacing="1",
            )
        ),
        rx.table.cell(
            rx.text(
                vendor["last_run"],
                size="2",
                white_space="nowrap",
            )
        ),
        rx.table.cell(
            rx.text(
                vendor["last_success"],
                size="2",
                white_space="nowrap",
            )
        ),
        rx.table.cell(
            rx.text(
                vendor["error_message"],
                size="1",
                color="var(--gray-11)",
                white_space="pre-wrap",
                word_break="break-word",
            ),
            rx.cond(
                vendor["info_message"] != "",
                rx.text(
                    vendor["info_message"],
                    size="1",
                    color="var(--gray-9)",
                ),
            ),
            max_width="520px",
        ),
    )


def vendors_card() -> rx.Component:
    return rx.card(
        rx.vstack(
            rx.heading(
                "Vendors",
                size="4",
            ),
            rx.text(
                (
                    "Overdue: no successful run in 24 hours, "
                    "even if no failure was recorded."
                ),
                size="2",
                color="var(--gray-9)",
            ),
            rx.table.root(
                rx.table.header(
                    rx.table.row(
                        rx.table.column_header_cell("Vendor"),
                        rx.table.column_header_cell("Status"),
                        rx.table.column_header_cell("Last run"),
                        rx.table.column_header_cell("Last successful"),
                        rx.table.column_header_cell("Error"),
                    )
                ),
                rx.table.body(
                    rx.foreach(
                        SystemHealthState.vendors,
                        vendor_row,
                    )
                ),
                width="100%",
                variant="surface",
            ),
            spacing="3",
            align="start",
            width="100%",
        ),
        width="100%",
        overflow_x="auto",
    )


# ---------------------------------
# 2. Collection windows
# ---------------------------------
def window_vendor_row(
    vendor,
) -> rx.Component:
    return rx.table.row(
        rx.table.cell(
            rx.text(
                vendor["vendor"],
                size="2",
            )
        ),
        rx.table.cell(
            status_badge(
                vendor["status"],
                vendor["color"],
            )
        ),
        rx.table.cell(
            rx.text(
                vendor["duration"],
                size="2",
            )
        ),
        rx.table.cell(
            rx.text(
                vendor["counts"],
                size="2",
                white_space="nowrap",
            )
        ),
        rx.table.cell(
            rx.text(
                vendor["error_message"],
                size="1",
                color="var(--gray-11)",
                white_space="pre-wrap",
                word_break="break-word",
            ),
            rx.cond(
                vendor["info_message"] != "",
                rx.text(
                    vendor["info_message"],
                    size="1",
                    color="var(--gray-9)",
                ),
            ),
            max_width="520px",
        ),
    )


def window_item(
    window,
) -> rx.Component:
    return rx.el.details(
        rx.el.summary(
            rx.hstack(
                rx.text(
                    window["started"],
                    weight="medium",
                    white_space="nowrap",
                ),
                rx.badge(
                    window["kind"],
                    variant="outline",
                ),
                status_badge(
                    window["status"],
                    window["color"],
                ),
                rx.text(
                    window["duration"],
                    size="2",
                    color="var(--gray-9)",
                ),
                rx.text(
                    window["summary"],
                    size="2",
                ),
                spacing="3",
                align="center",
                wrap="wrap",
                display="inline-flex",
            ),
            cursor="pointer",
            padding="8px 0",
        ),
        rx.box(
            rx.table.root(
                rx.table.header(
                    rx.table.row(
                        rx.table.column_header_cell("Vendor"),
                        rx.table.column_header_cell("Result"),
                        rx.table.column_header_cell("Duration"),
                        rx.table.column_header_cell("Advisories"),
                        rx.table.column_header_cell("Error"),
                    )
                ),
                rx.table.body(
                    rx.foreach(
                        window["vendors"],
                        window_vendor_row,
                    )
                ),
                size="1",
                width="100%",
            ),
            padding="4px 0 12px 16px",
            overflow_x="auto",
        ),
        border_bottom="1px solid var(--gray-4)",
        width="100%",
    )


def windows_card() -> rx.Component:
    return rx.card(
        rx.vstack(
            rx.heading(
                "Collection windows",
                size="4",
            ),
            rx.text(
                (
                    "The last 20 windows and catch-ups, "
                    "Italian time. Click one for its vendors."
                ),
                size="2",
                color="var(--gray-9)",
            ),
            rx.cond(
                SystemHealthState.windows.length() == 0,
                rx.text(
                    "No collection window recorded yet.",
                    color="var(--gray-9)",
                ),
                rx.box(
                    rx.foreach(
                        SystemHealthState.windows,
                        window_item,
                    ),
                    width="100%",
                ),
            ),
            spacing="3",
            align="start",
            width="100%",
        ),
        width="100%",
    )


def system_health_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(
                rx.hstack(
                    rx.box(
                        rx.heading(
                            "System Health",
                            size="7",
                        ),
                        rx.text(
                            (
                                "Whether the automatic jobs -- "
                                "collection, backup and the monthly product sync -- are working."
                            ),
                            color="var(--gray-9)",
                        ),
                    ),
                    rx.hstack(
                        rx.cond(
                            SystemHealthState.generated_at != "",
                            rx.text(
                                "Checked ",
                                SystemHealthState.generated_at,
                                size="2",
                                color="var(--gray-9)",
                            ),
                            rx.fragment(),
                        ),
                        rx.button(
                            "Refresh",
                            on_click=SystemHealthState.load_health,
                            loading=SystemHealthState.loading,
                            variant="soft",
                        ),
                        spacing="3",
                        align="center",
                    ),
                    justify="between",
                    align="center",
                    width="100%",
                    wrap="wrap",
                ),

                rx.cond(
                    SystemHealthState.error_message != "",
                    rx.callout(
                        SystemHealthState.error_message,
                        icon="triangle_alert",
                        color_scheme="red",
                        width="100%",
                    ),
                    rx.fragment(),
                ),

                rx.cond(
                    SystemHealthState.loaded,
                    rx.vstack(
                        status_banner(),
                        windows_card(),
                        vendors_card(),
                        backup_card(),
                        product_sync_card(),
                        audit_retention_card(),
                        schedule_card(),
                        spacing="5",
                        width="100%",
                    ),
                    rx.cond(
                        SystemHealthState.loading,
                        rx.center(
                            rx.spinner(),
                            width="100%",
                            padding="48px",
                        ),
                        rx.fragment(),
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
