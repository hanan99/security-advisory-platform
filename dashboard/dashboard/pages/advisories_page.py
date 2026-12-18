import reflex as rx

from ..components.date_field import date_field
from ..components.help import help_link
from ..components.permissions import editable
from ..components.sidebar import sidebar
from ..components.status_select import list_status, list_status_dialog, list_status_error
from ..components.saved_searches import delete_saved_search_dialog, saved_searches_menu
from ..components.unsaved import cancel_attrs, unsaved_marker
from ..states.account import AccountState
from ..states.advisories import AdvisoriesState
from ..constants import ADVISORY_STATUS_LABELS, VENDORS


def _truncate_cves(cves_str: str, max_count: int = 3) -> str:
    """Truncate CVE list for display."""
    if not cves_str:
        return ""
    cves = [c.strip() for c in cves_str.split(",") if c.strip()]
    if len(cves) <= max_count:
        return ", ".join(cves)
    return ", ".join(cves[:max_count]) + f", ... +{len(cves) - max_count} more"

def advisory_list_row(
    advisory,
) -> rx.Component:
    # In selection mode only (CVE users): the checkbox sits outside the
    # row's link, so a click on it doesn't open the advisory.
    return rx.hstack(
        rx.cond(
            AdvisoriesState.selection_mode & ~AccountState.read_only,
            rx.checkbox(
                checked=(
                    AdvisoriesState.all_matching
                    | AdvisoriesState.selected_ids.contains(advisory["id"])
                ),
                on_change=lambda checked: AdvisoriesState.toggle_row(advisory["id"], checked),
                aria_label="Select this advisory",
                padding_left="8px",
            ),
        ),
        _advisory_link(advisory),
        align="center",
        width="100%",
        spacing="2",
    )


def _advisory_link(
    advisory,
) -> rx.Component:
    return rx.link(
        rx.box(
            rx.hstack(

                rx.vstack(
                    rx.hstack(
                        rx.badge(
                            advisory["vendor"],
                            variant="soft",
                        ),

                        rx.text(
                            advisory["advisory_id"],
                            weight="medium",
                            size="2",
                        ),

                        spacing="2",
                    ),

                    rx.text(
                        advisory["title"],
                        weight="medium",
                        size="3",
                    ),

                    rx.text(
                        rx.cond(
                            advisory["cves"].contains(", CVE-2") | advisory["cves"].contains(", CVE-2") | advisory["cves"].contains(", CVE-2"),
                            rx.cond(
                                True,
                                rx.text("See full list in details →"),
                            ),
                            advisory["cves"]
                        ),
                        size="2",
                        color="var(--gray-9)",
                    ),

                    align="start",
                    spacing="2",
                    width="100%",
                ),

                rx.spacer(),

                rx.vstack(
                    rx.badge(
                        advisory["severity"],
                        variant="soft",
                    ),

                    rx.text(
                        "CVSS ",
                        advisory["cvss"],
                        size="2",
                        color="var(--gray-9)",
                    ),

                    align="end",
                    spacing="2",
                    min_width="80px",
                ),

                rx.vstack(
                    # CVE users change it here; in selection mode the bulk
                    # bar does that, so the badge again.
                    list_status(
                        advisory,
                        AdvisoriesState,
                        rx.badge(
                            advisory["status"],
                            variant="outline",
                        ),
                        hidden=AdvisoriesState.selection_mode,
                    ),

                    rx.text(
                        "Published: ",
                        advisory["published_date"],
                        size="2",

                        color="var(--gray-9)",
                    ),

                    rx.text(
                        "Updated: ",
                        advisory["updated_date"],
                        size="2",
                        color="var(--gray-9)",
                    ),

                    # "Detected today": why it's in Today's CVEs.
                    rx.cond(
                        advisory["detected"] != "",
                        rx.text(
                            "Detected: ",
                            advisory["detected"],
                            size="2",
                            color="var(--gray-9)",
                        ),
                    ),

                    align="end",
                    spacing="2",
                    min_width="190px",
                ),

                rx.icon(
                    "chevron-right",
                    size=16,
                ),

                width="100%",
                align="center",
                spacing="4",
            ),

            padding="16px",
            border_bottom=(
                "1px solid var(--gray-5)"
            ),
            border_radius="8px",
            width="100%",
            cursor="pointer",

            _hover={
                "background": "var(--gray-3)",
            },
        ),

        href=advisory["href"],
        color="inherit",
        text_decoration="none",
        width="100%",
    )


def pagination_controls(
    compact: bool = False,
) -> rx.Component:

    button_size = "1" if compact else "2"
    icon_size = 14 if compact else 16

    return rx.hstack(
        rx.icon_button(
            rx.icon(
                "chevrons-left",
                size=icon_size,
            ),
            on_click=AdvisoriesState.first_page,
            disabled=(
                AdvisoriesState.page <= 1
            ),
            variant="outline",
            size=button_size,
        ),

        rx.icon_button(
            rx.icon(
                "chevron-left",
                size=icon_size,
            ),
            on_click=AdvisoriesState.previous_page,
            disabled=(
                AdvisoriesState.page <= 1
            ),
            variant="outline",
            size=button_size,
        ),

        rx.text(
            "Page ",
            AdvisoriesState.page,
            " of ",
            AdvisoriesState.total_pages,
            size="2",
            weight="medium",
        ),

        rx.icon_button(
            rx.icon(
                "chevron-right",
                size=icon_size,
            ),
            on_click=AdvisoriesState.next_page,
            disabled=(
                AdvisoriesState.page
                >= AdvisoriesState.total_pages
            ),
            variant="outline",
            size=button_size,
        ),

        rx.icon_button(
            rx.icon(
                "chevrons-right",
                size=icon_size,
            ),
            on_click=AdvisoriesState.last_page,
            disabled=(
                AdvisoriesState.page
                >= AdvisoriesState.total_pages
            ),
            variant="outline",
            size=button_size,
        ),

        spacing="2",
        align="center",
    )


def save_search_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            unsaved_marker(AdvisoriesState.save_search_dirty),
            rx.dialog.title(
                "Save current search"
            ),

            rx.dialog.description(
                (
                    "Save the current filters so they "
                    "can be reopened from the dashboard."
                )
            ),

            rx.vstack(
                rx.box(
                    rx.text(
                        "Search name",
                        size="2",
                        weight="medium",
                    ),

                    rx.input(
                        placeholder=(
                            "e.g. Critical Fortinet"
                        ),
                        value=(
                            AdvisoriesState
                            .save_search_name
                        ),
                        on_change=(
                            AdvisoriesState
                            .set_save_search_name
                        ),
                        width="100%",
                    ),

                    width="100%",
                ),

                rx.cond(
                    (
                        AdvisoriesState
                        .save_search_error
                        != ""
                    ),
                    rx.text(
                        AdvisoriesState
                        .save_search_error,
                        size="2",
                        color="var(--red-9)",
                    ),
                    rx.fragment(),
                ),

                rx.hstack(
                    rx.button(
                        "Cancel",
                        variant="outline",
                        on_click=(
                            AdvisoriesState
                            .close_save_dialog
                        ),
                        custom_attrs=cancel_attrs(),
                    ),

                    rx.button(
                        "Save search",
                        on_click=(
                            AdvisoriesState
                            .save_current_search
                        ),
                    ),

                    justify="end",
                    spacing="3",
                    width="100%",
                ),

                spacing="4",
                width="100%",
            ),

            max_width="450px",
        ),

        open=AdvisoriesState.save_dialog_open,
        on_open_change=(
            AdvisoriesState.set_save_dialog_open
        ),
    )


def vendor_filter() -> rx.Component:
    """Several vendors at once: a checklist; the advisories of any
    chosen vendor are shown (none chosen: all vendors). Applied with
    Search, like the other filters."""
    return rx.popover.root(
        rx.popover.trigger(
            rx.button(
                rx.text(
                    AdvisoriesState.vendors_label,
                    overflow="hidden",
                    text_overflow="ellipsis",
                    white_space="nowrap",
                ),
                rx.icon("chevron-down", size=14),
                variant="surface",
                color_scheme="gray",
                width="180px",
                justify="between",
                aria_label="Vendors",
            ),
        ),
        rx.popover.content(
            rx.vstack(
                rx.hstack(
                    rx.text("Vendors", weight="medium", size="2"),
                    rx.spacer(),
                    rx.button(
                        "Clear",
                        variant="ghost",
                        size="1",
                        on_click=AdvisoriesState.clear_vendors,
                    ),
                    width="100%",
                    align="center",
                ),
                *[
                    rx.checkbox(
                        vendor["name"],
                        checked=AdvisoriesState.selected_vendors.contains(
                            vendor["name"]
                        ),
                        on_change=lambda checked, name=vendor["name"]: (
                            AdvisoriesState.toggle_vendor(name, checked)
                        ),
                        size="2",
                    )
                    for vendor in VENDORS
                ],
                spacing="2",
                align="start",
            ),
            max_height="min(420px, 70vh)",
            overflow_y="auto",
        ),
    )


# The advisory page's five statuses, Completed included.
BULK_STATUS_LABELS = list(ADVISORY_STATUS_LABELS.values())


def selection_bar() -> rx.Component:
    """Selection mode ("Select"): what's selected, the two ways to
    select, and the action."""
    return rx.cond(
        AdvisoriesState.selection_mode,
        rx.hstack(
            rx.text(
                AdvisoriesState.selected_count,
                " selected",
                weight="medium",
                size="2",
                min_width="90px",
            ),
            rx.button(
                "Select all on this page (",
                AdvisoriesState.advisories.length(),
                ")",
                on_click=AdvisoriesState.select_page,
                disabled=AdvisoriesState.page_all_selected | (AdvisoriesState.advisories.length() == 0),
                variant="soft",
                size="1",
            ),
            rx.button(
                "Select all ",
                AdvisoriesState.total,
                " advisories in this search",
                on_click=AdvisoriesState.select_all_matching,
                disabled=AdvisoriesState.all_matching | (AdvisoriesState.total == 0),
                variant="soft",
                size="1",
            ),
            rx.button(
                "Clear selection",
                on_click=AdvisoriesState.clear_selection,
                disabled=AdvisoriesState.selected_count == 0,
                variant="ghost",
                size="1",
            ),
            rx.spacer(),
            rx.menu.root(
                rx.menu.trigger(
                    rx.button(
                        "Set workflow status…",
                        rx.icon("chevron-down", size=14),
                        size="2",
                        disabled=AdvisoriesState.selected_count == 0,
                    ),
                ),
                rx.menu.content(
                    *[
                        rx.menu.item(
                            label,
                            on_click=AdvisoriesState.open_bulk_dialog(label),
                        )
                        for label in BULK_STATUS_LABELS
                    ],
                ),
            ),
            align="center",
            wrap="wrap",
            row_gap="8px",
            width="100%",
            padding="8px 12px",
            border="1px solid var(--accent-7)",
            border_radius="8px",
            background="var(--accent-2)",
            position="sticky",
            top="0",
            z_index="5",
        ),
    )


def skipped_list() -> rx.Component:
    """The skipped advisories, behind "Show them" (at most 200 listed)."""
    return rx.cond(
        AdvisoriesState.bulk_skipped_total > 0,
        rx.vstack(
            rx.link(
                rx.cond(AdvisoriesState.bulk_show_skipped, "Hide them", "Show them"),
                on_click=AdvisoriesState.toggle_bulk_skipped,
                size="2",
                cursor="pointer",
            ),
            rx.cond(
                AdvisoriesState.bulk_show_skipped,
                rx.vstack(
                    rx.foreach(
                        AdvisoriesState.bulk_skipped_items,
                        lambda item: rx.link(item["label"], href=item["href"], size="2"),
                    ),
                    rx.cond(
                        AdvisoriesState.bulk_skipped_total > AdvisoriesState.bulk_skipped_items.length(),
                        rx.text("First 200 shown.", size="1", color="var(--gray-9)"),
                    ),
                    max_height="240px",
                    overflow_y="auto",
                    spacing="1",
                    width="100%",
                ),
            ),
            spacing="1",
            align="start",
            width="100%",
        ),
    )


def bulk_status_dialog() -> rx.Component:
    return rx.alert_dialog.root(
        rx.alert_dialog.content(
            rx.alert_dialog.title(
                "Set ",
                AdvisoriesState.bulk_dialog_count,
                rx.cond(AdvisoriesState.bulk_dialog_count == 1, " advisory", " advisories"),
                " to ",
                AdvisoriesState.bulk_status_label,
                "?",
            ),
            rx.cond(
                AdvisoriesState.bulk_error != "",
                rx.callout(
                    AdvisoriesState.bulk_error,
                    icon="triangle_alert",
                    color_scheme="red",
                    size="1",
                    width="100%",
                    margin_top="12px",
                ),
            ),
            rx.hstack(
                rx.alert_dialog.cancel(
                    rx.button("Cancel", variant="soft", color_scheme="gray"),
                ),
                rx.button(
                    "Confirm",
                    on_click=AdvisoriesState.apply_bulk_status,
                    loading=AdvisoriesState.bulk_busy,
                ),
                justify="end",
                spacing="3",
                margin_top="16px",
                width="100%",
            ),
            max_width="460px",
        ),
        open=AdvisoriesState.bulk_dialog_open,
        on_open_change=AdvisoriesState.set_bulk_dialog_open,
    )


def bulk_result_message() -> rx.Component:
    return rx.cond(
        AdvisoriesState.bulk_result != "",
        rx.callout.root(
            rx.vstack(
                rx.hstack(
                    rx.text(AdvisoriesState.bulk_result, size="2"),
                    rx.spacer(),
                    rx.cond(
                        AdvisoriesState.bulk_action_id > 0,
                        rx.button(
                            "Undo",
                            on_click=AdvisoriesState.undo_bulk_status,
                            loading=AdvisoriesState.bulk_busy,
                            variant="outline",
                            size="1",
                            title=rx.cond(
                                AdvisoriesState.bulk_undo_until != "",
                                "Possible until " + AdvisoriesState.bulk_undo_until,
                                "",
                            ),
                        ),
                    ),
                    rx.icon(
                        "x",
                        size=14,
                        cursor="pointer",
                        on_click=AdvisoriesState.dismiss_bulk_result,
                        aria_label="Dismiss",
                    ),
                    align="center",
                    width="100%",
                ),
                rx.cond(
                    (AdvisoriesState.bulk_action_id > 0) & (AdvisoriesState.bulk_undo_until != ""),
                    rx.text(
                        "Undo possible until ",
                        AdvisoriesState.bulk_undo_until,
                        ".",
                        size="1",
                        color="var(--gray-9)",
                    ),
                ),
                skipped_list(),
                spacing="1",
                width="100%",
            ),
            color_scheme="green",
            size="1",
            width="100%",
        ),
    )


def advisories_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(

                rx.hstack(
                    rx.box(
                        rx.hstack(
                            rx.heading(
                                "Advisories",
                                size="7",
                            ),
                            help_link("advisories-page", "the Advisories page"),
                            align="center",
                            spacing="2",
                        ),
                        rx.text(
                            (
                                "Browse and review collected "
                                "security advisories."
                            ),
                            size="3",
                            color="var(--gray-9)",
                        ),
                    ),

                    rx.spacer(),


                    rx.badge(
                        AdvisoriesState.total,
                        " advisories",
                        variant="soft",
                    ),

                    # Every advisory of the current search (all pages),
                    # in the list's order.
                    rx.button(
                        rx.icon("file-down", size=16),
                        "Export PDF",
                        on_click=AdvisoriesState.export_pdf,
                        loading=AdvisoriesState.exporting,
                        variant="outline",
                    ),

                    width="100%",
                    align="center",
                ),
                rx.cond(
                    AdvisoriesState.export_message != "",
                    rx.callout(
                        AdvisoriesState.export_message,
                        icon="triangle_alert",
                        color_scheme="amber",
                        size="1",
                        width="100%",
                    ),
                ),
                # Main filter row
                rx.hstack(
                    rx.input(
                        placeholder="Search advisory ID, title, CVE...",
                        value=AdvisoriesState.search_query,
                        on_change=AdvisoriesState.set_search_query,
                        width="350px",
                    ),

                    vendor_filter(),

                    rx.select(
                        [
                            "All severities",
                            "Critical",
                            "High",
                            "Medium",
                            "Low",
                            "None",
                        ],
                        value=rx.cond(
                            AdvisoriesState.selected_severity == "",
                            "All severities",
                            AdvisoriesState.selected_severity,
                        ),
                        on_change=AdvisoriesState.set_severity,
                        width="160px",
                    ),

                    rx.input(
                        placeholder="Min CVSS",
                        type="number",
                        min="0",
                        max="10",
                        step="0.1",
                        value=AdvisoriesState.min_cvss,
                        on_change=AdvisoriesState.set_min_cvss,
                        width="110px",
                    ),

                    rx.select(
                        [
                            "All statuses",
                            *ADVISORY_STATUS_LABELS.values(),
                        ],
                        value=AdvisoriesState.selected_status_label,
                        on_change=AdvisoriesState.set_status,
                        width="190px",
                    ),

                    spacing="3",
                    width="100%",
                    wrap="wrap",
                ),



                # Second filter row
                rx.hstack(
                    rx.input(
                        placeholder="Product...",
                        value=AdvisoriesState.selected_product,
                        on_change=AdvisoriesState.set_product,
                        width="200px",

                    ),

                    rx.text(
                        "Published:",
                        size="2",
                        weight="medium",
                        margin_left="20px",
                    ),

                    date_field(
                        AdvisoriesState.published_from,
                        AdvisoriesState.set_published_from,
                        label="Published from",
                    ),

                    rx.text(
                        "to",
                        size="2",
                        color="var(--gray-9)",
                    ),

                    date_field(
                        AdvisoriesState.published_to,
                        AdvisoriesState.set_published_to,
                        label="Published to",
                    ),

                    # Sets both ranges: published OR updated in the period.
                    rx.button(
                        "Last 7 days",
                        on_click=AdvisoriesState.set_last_days(7),
                        variant="soft",
                        size="1",
                        margin_left="20px",
                    ),

                    rx.button(
                        "Last 30 days",
                        on_click=AdvisoriesState.set_last_days(30),
                        variant="soft",
                        size="1",
                    ),

                    spacing="3",
                    align="center",
                    width="100%",
                    wrap="wrap",
                ),

                # Third filter row: updated date range + sort
                rx.hstack(
                    rx.text(
                        "Updated:",
                        size="2",
                        weight="medium",
                    ),

                    date_field(
                        AdvisoriesState.updated_from,
                        AdvisoriesState.set_updated_from,
                        label="Updated from",
                    ),

                    rx.text(
                        "to",
                        size="2",
                        color="var(--gray-9)",
                    ),

                    date_field(
                        AdvisoriesState.updated_to,
                        AdvisoriesState.set_updated_to,
                        label="Updated to",
                    ),

                    rx.text(
                        "Both ranges set: matches published OR updated",
                        size="1",
                        color="var(--gray-9)",
                    ),

                    rx.text(
                        "Sort by:",
                        size="2",
                        weight="medium",
                        margin_left="20px",
                    ),

                    rx.select(
                        ["Published date", "Updated date", "Detected date"],
                        value=AdvisoriesState.sort_by_label,
                        on_change=AdvisoriesState.set_sort_by,
                        width="170px",
                    ),

                    rx.select(
                        ["Newest first", "Oldest first"],
                        value=rx.cond(
                            AdvisoriesState.sort_order == "asc",
                            "Oldest first",
                            "Newest first",
                        ),
                        on_change=AdvisoriesState.set_sort_order,
                        width="150px",
                    ),

                    spacing="3",
                    align="center",
                    width="100%",
                    wrap="wrap",
                ),

                rx.hstack(
                    rx.switch(
                        checked=AdvisoriesState.relevant_only,
                        on_change=AdvisoriesState.set_relevant_only,
                    ),

                    rx.text(
                        "Monitoring products only",
                        size="2",
                    ),

                    rx.switch(
                        checked=AdvisoriesState.potential_clients,
                        on_change=AdvisoriesState.set_potential_clients,
                        margin_left="20px",
                    ),

                    rx.text(
                        "Has potentially affected clients",
                        size="2",
                    ),

                    # Set from the dashboard's Today's CVEs; removable.
                    rx.cond(
                        AdvisoriesState.detected_today,
                        rx.badge(
                            "Detected today",
                            rx.icon(
                                "x",
                                size=12,
                                cursor="pointer",
                                on_click=AdvisoriesState.remove_detected_today,
                                aria_label="Remove the Detected today filter",
                            ),
                            variant="soft",
                            color_scheme="blue",
                            margin_left="20px",
                        ),
                    ),

                    # Set from the dashboard's "Last 7 days"; removable.
                    rx.cond(
                        AdvisoriesState.detected_days > 0,
                        rx.badge(
                            "Detected in the last ",
                            AdvisoriesState.detected_days,
                            " days",
                            rx.icon(
                                "x",
                                size=12,
                                cursor="pointer",
                                on_click=AdvisoriesState.remove_detected_days,
                                aria_label="Remove the Detected in the last days filter",
                            ),
                            variant="soft",
                            color_scheme="blue",
                            margin_left="20px",
                        ),
                    ),

                    # Set from the dashboard's "To check"; removable.
                    rx.cond(
                        AdvisoriesState.potential_clients,
                        rx.badge(
                            "Has potentially affected clients",
                            rx.icon(
                                "x",
                                size=12,
                                cursor="pointer",
                                on_click=AdvisoriesState.remove_potential_clients,
                                aria_label="Remove the Has potentially affected clients filter",
                            ),
                            variant="soft",
                            color_scheme="orange",
                            margin_left="20px",
                        ),
                    ),

                    # Set from the dashboard's Priority Queue; removable.
                    rx.cond(
                        AdvisoriesState.priority,
                        rx.badge(
                            "Priority queue: monitoring products, CVSS ≥ 7.0",
                            rx.icon(
                                "x",
                                size=12,
                                cursor="pointer",
                                on_click=AdvisoriesState.remove_priority,
                                aria_label="Remove the Priority queue filter",
                            ),
                            variant="soft",
                            color_scheme="orange",
                            margin_left="20px",
                        ),
                    ),

                    align="center",
                    wrap="wrap",
                    row_gap="8px",
                ),

                # Actions + top pagination
                rx.hstack(
                    rx.button(
                        "Search",
                        on_click=AdvisoriesState.apply_filters,
                    ),

                    rx.button(
                        "Clear filters",
                        on_click=AdvisoriesState.clear_filters,
                        variant="outline",
                    ),

                    # The user's saved searches (open / delete); the
                    # dashboard card they used to be in is now Reports.
                    saved_searches_menu(),

                    editable(
                        rx.button(
                            "Save search",
                            on_click=AdvisoriesState.open_save_dialog,
                            variant="outline",
                        ),
                        # Selection mode for the bulk status change.
                        rx.cond(
                            AdvisoriesState.selection_mode,
                            rx.button(
                                "Done",
                                on_click=AdvisoriesState.end_selection,
                                variant="soft",
                            ),
                            rx.button(
                                rx.icon("square-check", size=16),
                                "Select",
                                on_click=AdvisoriesState.start_selection,
                                variant="outline",
                            ),
                        ),
                    ),

                    rx.spacer(),

                    pagination_controls(
                        compact=True,
                    ),

                    spacing="3",
                    align="center",
                    width="100%",
                ),

                # IMPORTANT: render the dialog
                save_search_dialog(),
                delete_saved_search_dialog(),

                # Error
                rx.cond(
                    AdvisoriesState.error_message != "",
                    rx.box(
                        rx.text(
                            AdvisoriesState.error_message,
                            size="2",
                        ),
                        width="100%",
                        padding="12px 16px",
                        border="1px solid var(--red-7)",
                        border_radius="8px",
                        background="var(--red-3)",
                    ),
                    rx.fragment(),
                ),

                bulk_result_message(),
                list_status_error(AdvisoriesState),
                editable(selection_bar()),
                bulk_status_dialog(),
                list_status_dialog(AdvisoriesState),

                # Results
                rx.card(
                    rx.vstack(
                        rx.foreach(
                            AdvisoriesState.advisories,
                            advisory_list_row,
                        ),
                        align="start",
                        width="100%",
                    ),
                    width="100%",
                ),

                rx.hstack(
                    pagination_controls(
                        compact=False,
                    ),
                    justify="center",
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
