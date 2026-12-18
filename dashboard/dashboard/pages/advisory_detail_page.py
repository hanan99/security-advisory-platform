import reflex as rx

from ..components.back import back_link

from ..components.permissions import editable
from ..components.schedule_dialog import planned_info, schedule_dialog
from ..components.time_dialog import confirm_updated_dialog, time_dialog
from ..components.version_note import version_note_dialog, version_note_icon
from ..components.help import help_link
from ..components.sidebar import sidebar
from ..states.patch_schedule import CancelScheduleState, ScheduleDialogState
from ..components.unsaved import cancel_attrs, unsaved_marker
from ..constants import (
    ADVISORY_STATUS_LABELS,
    CLIENT_STATUS_LABELS,
)
from ..components.assign import assignee_select
from ..components.not_affected import affected_cell, row_opacity
from ..components.status_select import not_applicable_dialog as shared_not_applicable_dialog
from ..components.list_box import list_card_header, scroll_box, scroll_table
from ..states.account import AccountState
from ..states.advisory_detail import (
    CLIENT_IMPACT_ROWS_VISIBLE,
    HISTORY_ROWS_VISIBLE,
    DESCRIPTION_ID,
    PRODUCTS_BOX_ID,
    PRODUCT_STATUS_CHOICES,
    MANUAL_SEVERITIES,
    AdvisoryDetailState,
)

# "Potentially affected clients": a client row is about CLIENT_ROW_PX
# tall (the status dropdown), under the column headings.
CLIENT_ROW_PX = 56
CLIENT_HEADER_PX = 44
CLIENT_IMPACTS_BOX_HEIGHT = (
    f"{CLIENT_HEADER_PX + CLIENT_IMPACT_ROWS_VISIBLE * CLIENT_ROW_PX}px"
)


# Change history: rows are one line (about HISTORY_ROW_PX), under the
# column headings.
HISTORY_ROW_PX = 40
HISTORY_BOX_HEIGHT = f"{CLIENT_HEADER_PX + HISTORY_ROWS_VISIBLE * HISTORY_ROW_PX}px"


def severity_block() -> rx.Component:
    """The severity badge; CVE users set it by hand (Edit) or go back to
    the calculated / vendor one (Clear). A manual severity always wins."""
    S = AdvisoryDetailState
    return rx.vstack(
        rx.cond(
            S.editing_severity,
            rx.hstack(
                rx.select(
                    MANUAL_SEVERITIES,
                    value=S.severity_input,
                    on_change=S.set_severity_input,
                    placeholder="Severity",
                    size="1",
                ),
                rx.button("Save", size="1", on_click=S.save_manual_severity),
                rx.button("Cancel", size="1", variant="ghost", on_click=S.cancel_edit_severity),
                spacing="1",
                align="center",
            ),
            rx.hstack(
                rx.badge(S.severity, variant="soft"),
                rx.cond(
                    S.severity_is_manual,
                    rx.badge("manual", variant="outline", color_scheme="amber", size="1"),
                    rx.fragment(),
                ),
                editable(
                    rx.button("Edit", size="1", variant="ghost", on_click=S.start_edit_severity),
                ),
                spacing="1",
                align="center",
            ),
        ),
        rx.cond(
            S.severity_is_manual,
            rx.hstack(
                rx.text(
                    "set by " + S.manual_severity_set_by + " on " + S.manual_severity_set_at,
                    size="1",
                    color="var(--gray-9)",
                ),
                editable(
                    rx.button(
                        "Clear", size="1", variant="ghost", color_scheme="red",
                        on_click=S.clear_manual_severity,
                    ),
                ),
                spacing="1",
                align="center",
            ),
            rx.fragment(),
        ),
        rx.cond(
            S.severity_error != "",
            rx.text(S.severity_error, color="var(--red-9)", size="1"),
            rx.fragment(),
        ),
        align="end",
        spacing="1",
    )

def history_row(entry) -> rx.Component:
    return rx.table.row(
        rx.table.cell(entry["detected"], white_space="nowrap"),
        rx.table.cell(
            rx.badge(
                entry["type"],
                variant="outline",
                color_scheme=rx.cond(entry["type"] == "Created", "green", "blue"),
            ),
        ),
        rx.table.cell(entry["fields"]),
        rx.table.cell(
            rx.cond(
                entry["counted"],
                rx.text("Yes", size="2"),
                # Only the vendor's raw data changed.
                rx.badge(
                    "Not counted",
                    variant="soft",
                    color_scheme="gray",
                    custom_attrs={
                        "title": "Only the vendor's raw data changed: "
                        "recorded, but not shown in Today's CVEs",
                    },
                ),
            ),
            white_space="nowrap",
        ),
        color=rx.cond(entry["counted"], "inherit", "var(--gray-10)"),
    )


def change_history_card() -> rx.Component:
    """Every change our system detected on the advisory (Italian time):
    created / updated and which fields. Changes of the vendor's raw data
    only are listed but don't count in Today's CVEs."""
    return rx.card(
        rx.vstack(
            list_card_header(
                "Change history",
                AdvisoryDetailState.change_history.length(),
                AdvisoryDetailState.has_more_history,
                AdvisoryDetailState.history_expanded,
                AdvisoryDetailState.toggle_history_expanded,
            ),
            rx.text(
                "When our system detected each change. "
                "Changes of the vendor's raw data only "
                "don't count in Today's CVEs.",
                size="2",
                color="var(--gray-9)",
            ),
            rx.cond(
                AdvisoryDetailState.change_history.length() > 0,
                scroll_table(
                    ["Detected", "Type", "Changed", "Today's CVEs"],
                    rx.foreach(AdvisoryDetailState.change_history, history_row),
                    scroll=(
                        AdvisoryDetailState.has_more_history
                        & ~AdvisoryDetailState.history_expanded
                    ),
                    height=HISTORY_BOX_HEIGHT,
                    id="advisory-history",
                ),
                rx.text("No changes recorded.", size="2", color="var(--gray-9)"),
            ),
            align="start",
            width="100%",
        ),
        width="100%",
    )


def description_card() -> rx.Component:
    """The description in the same scrolling box as the products; "Show
    all" in the header only when it doesn't fit (measured in the browser:
    AdvisoryDetailState.description_overflows)."""
    return rx.card(
        rx.vstack(
            list_card_header(
                "Description",
                None,
                AdvisoryDetailState.description_overflows,
                AdvisoryDetailState.description_expanded,
                AdvisoryDetailState.toggle_description,
            ),

            scroll_box(
                rx.text(
                    AdvisoryDetailState
                    .description,
                    white_space="pre-wrap",
                    overflow_wrap="anywhere",
                ),
                expanded=AdvisoryDetailState.description_expanded,
                id=DESCRIPTION_ID,
            ),

            align="start",
            width="100%",
        ),

        width="100%",
    )


def edited_mark(edited, vendor_text) -> rx.Component:
    """An analyst changed this value: "edited", the vendor's value on
    hover."""
    return rx.cond(
        edited,
        rx.tooltip(
            rx.badge(
                "edited",
                color_scheme="amber",
                variant="soft",
                size="1",
                cursor="help",
            ),
            content=vendor_text,
        ),
        rx.fragment(),
    )


def product_field(label: str, value, edited, vendor_text) -> rx.Component:
    """One "Label: value" of a product row's field line; nothing when
    the value is empty ("—")."""
    return rx.cond(
        value != "—",
        rx.el.span(
            rx.el.span(label, color="var(--gray-10)"),
            value,
            rx.el.span(
                edited_mark(edited, vendor_text),
                margin_left="4px",
            ),
        ),
        rx.fragment(),
    )


# Between the fields that are shown: " · ".
FIELD_LINE_STYLE = {
    "& > * + *::before": {
        "content": '" · "',
        "color": "var(--gray-10)",
    },
}


def advisory_detail_product_row(
    product,
) -> rx.Component:
    is_added = product["source"] == "added"

    return rx.box(
        rx.vstack(

            rx.hstack(
                rx.text(
                    product["product"],
                    weight="medium",
                    size="2",
                ),

                rx.badge(
                    product["status_label"],
                    variant="soft",
                ),
                edited_mark(
                    product["status_edited"],
                    product["vendor_status"],
                ),

                rx.cond(
                    product["monitored"],
                    rx.badge(
                        "Monitoring",
                        color_scheme="green",
                        variant="soft",
                    ),
                    rx.fragment(),
                ),

                rx.spacer(),

                # Analysts' corrections.
                editable(
                    rx.button(
                        "Edit",
                        size="1",
                        variant="ghost",
                        on_click=AdvisoryDetailState.open_edit_product(product),
                    ),
                    rx.cond(
                        is_added,
                        rx.button(
                            "Remove",
                            size="1",
                            variant="ghost",
                            color_scheme="red",
                            on_click=AdvisoryDetailState.revert_product(
                                product["product_id"]
                            ),
                        ),
                        rx.fragment(
                            rx.cond(
                                product["has_override"],
                                rx.button(
                                    "Revert to vendor data",
                                    size="1",
                                    variant="ghost",
                                    on_click=AdvisoryDetailState.revert_product(
                                        product["product_id"]
                                    ),
                                ),
                                rx.fragment(),
                            ),
                            rx.button(
                                "Hide",
                                size="1",
                                variant="ghost",
                                color_scheme="red",
                                on_click=AdvisoryDetailState.open_hide_product(
                                    product["product_id"],
                                    product["product"],
                                ),
                            ),
                        ),
                    ),
                ),

                spacing="2",
                align="center",
                width="100%",
                wrap="wrap",
            ),

            rx.cond(
                product["change_note"] != "",
                rx.text(
                    rx.cond(
                        is_added,
                        "Not listed by the vendor · ",
                        "",
                    ),
                    product["change_note"],
                    size="1",
                    color="var(--amber-11)",
                ),
                rx.fragment(),
            ),

            # One line (wrapping to a second when long): the fields
            # that have a value, separated by " · ".
            rx.box(
                product_field(
                    "Affected: ",
                    product["affected_versions"],
                    product["affected_edited"],
                    product["vendor_affected"],
                ),
                product_field(
                    "Not affected/fixed: ",
                    product["not_affected_versions"],
                    product["not_affected_edited"],
                    product["vendor_not_affected"],
                ),
                product_field(
                    "Remediation: ",
                    product["remediation"],
                    product["remediation_edited"],
                    product["vendor_remediation"],
                ),
                font_size="var(--font-size-2)",
                line_height="var(--line-height-2)",
                overflow_wrap="anywhere",
                width="100%",
                style=FIELD_LINE_STYLE,
            ),

            align="start",
            spacing="1",
            width="100%",
        ),

        padding="8px 0",
        border_bottom=(
            "1px solid var(--gray-5)"
        ),
        width="100%",
    )


def hidden_product_row(product) -> rx.Component:
    return rx.hstack(
        rx.text(product["product"], size="2", color="var(--gray-10)"),
        rx.text(product["change_note"], size="1", color="var(--gray-9)"),
        rx.spacer(),
        editable(
            rx.button(
                "Revert to vendor data",
                size="1",
                variant="ghost",
                on_click=AdvisoryDetailState.revert_product(product["product_id"]),
            ),
        ),
        width="100%",
        align="center",
        padding="6px 0",
        wrap="wrap",
    )


def product_option_row(option) -> rx.Component:
    return rx.button(
        option["product"],
        size="1",
        variant=rx.cond(
            AdvisoryDetailState.product_dialog_id == option["product_id"],
            "solid",
            "soft",
        ),
        on_click=AdvisoryDetailState.choose_product_option(
            option["product_id"],
            option["product"],
        ),
    )


def versions_area(label: str, value, on_change) -> rx.Component:
    return rx.box(
        rx.text(label, size="2", weight="medium"),
        rx.text_area(
            value=value,
            on_change=on_change,
            placeholder="One version per line",
            width="100%",
            min_height="70px",
        ),
        width="100%",
    )


def product_dialog() -> rx.Component:
    """Add a product, or edit one: the analyst's values replace the
    vendor's (the collector keeps the vendor's underneath)."""
    adding = AdvisoryDetailState.product_dialog_mode == "add"

    return rx.dialog.root(
        rx.dialog.content(
            unsaved_marker(AdvisoryDetailState.product_dialog_dirty),
            rx.dialog.title(
                rx.cond(
                    adding,
                    "Add affected product",
                    "Edit " + AdvisoryDetailState.product_dialog_name,
                ),
            ),
            rx.vstack(
                rx.cond(
                    adding,
                    rx.vstack(
                        rx.input(
                            placeholder="Search this vendor's products...",
                            value=AdvisoryDetailState.product_search,
                            on_change=AdvisoryDetailState.set_product_search.debounce(300),
                            width="100%",
                        ),
                        rx.flex(
                            rx.foreach(
                                AdvisoryDetailState.product_options,
                                product_option_row,
                            ),
                            wrap="wrap",
                            gap="6px",
                            max_height="160px",
                            overflow_y="auto",
                            width="100%",
                        ),
                        rx.text(
                            "Selected: ",
                            rx.cond(
                                AdvisoryDetailState.product_dialog_name != "",
                                AdvisoryDetailState.product_dialog_name,
                                "none",
                            ),
                            size="2",
                            color="var(--gray-10)",
                        ),
                        width="100%",
                        spacing="2",
                    ),
                    rx.text(
                        "Your values replace the vendor's; the vendor's stay "
                        "underneath (hover \"edited\" to see them).",
                        size="2",
                        color="var(--gray-10)",
                    ),
                ),

                rx.box(
                    rx.text("Status", size="2", weight="medium"),
                    rx.select(
                        PRODUCT_STATUS_CHOICES,
                        value=AdvisoryDetailState.product_dialog_status,
                        on_change=AdvisoryDetailState.set_product_dialog_status,
                        placeholder="Unknown (vendor)",
                    ),
                    width="100%",
                ),
                versions_area(
                    "Affected versions",
                    AdvisoryDetailState.product_dialog_affected,
                    AdvisoryDetailState.set_product_dialog_affected,
                ),
                versions_area(
                    "Not affected / fixed versions",
                    AdvisoryDetailState.product_dialog_not_affected,
                    AdvisoryDetailState.set_product_dialog_not_affected,
                ),
                rx.box(
                    rx.text("Remediation", size="2", weight="medium"),
                    rx.text_area(
                        value=AdvisoryDetailState.product_dialog_remediation,
                        on_change=AdvisoryDetailState.set_product_dialog_remediation,
                        width="100%",
                        min_height="70px",
                    ),
                    width="100%",
                ),

                rx.cond(
                    AdvisoryDetailState.product_dialog_error != "",
                    rx.text(
                        AdvisoryDetailState.product_dialog_error,
                        color="var(--red-9)",
                        size="2",
                    ),
                    rx.fragment(),
                ),

                rx.hstack(
                    rx.dialog.close(
                        rx.button("Cancel", variant="outline", custom_attrs=cancel_attrs()),
                    ),
                    rx.button(
                        "Save",
                        on_click=AdvisoryDetailState.save_product,
                    ),
                    justify="end",
                    spacing="3",
                    width="100%",
                ),

                spacing="3",
                width="100%",
            ),
            max_width="520px",
        ),
        open=AdvisoryDetailState.product_dialog_open,
        on_open_change=AdvisoryDetailState.set_product_dialog_open,
    )


def hide_product_dialog() -> rx.Component:
    return rx.alert_dialog.root(
        rx.alert_dialog.content(
            rx.alert_dialog.title("Hide product"),
            rx.alert_dialog.description(
                "Hide ",
                AdvisoryDetailState.hide_product_name,
                " from this advisory? Use this when the vendor listed it "
                "wrongly. It stops counting for monitoring and the queues; "
                "\"Revert to vendor data\" shows it again.",
            ),
            rx.hstack(
                rx.alert_dialog.cancel(
                    rx.button("Cancel", variant="outline"),
                ),
                rx.button(
                    "Hide",
                    color_scheme="red",
                    on_click=AdvisoryDetailState.confirm_hide_product,
                ),
                justify="end",
                spacing="3",
                margin_top="16px",
            ),
        ),
        open=AdvisoryDetailState.hide_dialog_open,
        on_open_change=AdvisoryDetailState.set_hide_dialog_open,
    )

def client_marking_menu(impact) -> rx.Component:
    return rx.menu.root(
        rx.menu.trigger(
            rx.icon_button(
                rx.icon("ellipsis", size=14),
                variant="ghost",
                size="1",
                color_scheme="gray",
                aria_label="Mark this client's CVEs",
                title="Mark all this client's CVEs",
            ),
        ),
        rx.menu.content(
            rx.menu.item(
                "All CVEs Affected",
                on_click=AdvisoryDetailState.open_marking(
                    "affected", impact["client_id"], impact["client_name"]
                ),
            ),
            rx.menu.item(
                "All CVEs Not affected",
                on_click=AdvisoryDetailState.open_marking(
                    "not_affected", impact["client_id"], impact["client_name"]
                ),
            ),
        ),
    )


def client_marking_dialog() -> rx.Component:
    """"Mark 28 rows of <client> as Not affected? 27 are currently Affected
    (Reviewing) and will be changed. 0 Scheduled / Updated rows stay as
    they are"."""
    S = AdvisoryDetailState
    return rx.alert_dialog.root(
        rx.alert_dialog.content(
            rx.alert_dialog.title(
                rx.cond(
                    S.marking_rows == 0,
                    "Nothing to mark",
                    rx.fragment(
                        "Mark ",
                        S.marking_rows,
                        rx.cond(S.marking_rows == 1, " row", " rows"),
                        rx.cond(
                            S.marking_client_id != 0,
                            rx.fragment(" of ", S.marking_client_name),
                            rx.fragment(
                                " of ",
                                S.marking_clients,
                                rx.cond(S.marking_clients == 1, " client", " clients"),
                            ),
                        ),
                        " as ",
                        S.marking_label,
                        "?",
                    ),
                ),
            ),
            rx.alert_dialog.description(
                rx.vstack(
                    rx.cond(
                        S.marking_rows == 0,
                        rx.text("Nothing changes.", size="2"),
                        rx.text(S.marking_switched_text, size="2"),
                    ),
                    rx.cond(
                        S.marking_kept_text != "",
                        rx.text(S.marking_kept_text, size="2"),
                    ),
                    rx.cond(
                        S.marking_rows > 0,
                        rx.text("Notes and recorded times on the rows are kept; no note is asked for.",
                                size="2", color="gray"),
                    ),
                    spacing="2",
                    align="start",
                ),
            ),
            rx.hstack(
                rx.alert_dialog.cancel(
                    rx.button("Cancel", variant="soft", color_scheme="gray", on_click=S.close_marking),
                ),
                rx.button(
                    "Confirm",
                    on_click=S.confirm_marking,
                    loading=S.marking_busy,
                    disabled=S.marking_rows == 0,
                ),
                justify="end",
                spacing="3",
                width="100%",
                margin_top="20px",
            ),
            max_width="500px",
        ),
        open=AdvisoryDetailState.marking_open,
    )


def advisory_client_impact_row(
    impact,
) -> rx.Component:
    return rx.table.row(
        rx.table.cell(
            rx.text(
                impact["cve_id"],
                weight="medium",
                white_space="nowrap",
            )
        ),

        rx.table.cell(
            rx.hstack(
                rx.link(
                    impact["client_name"],
                    href=impact[
                        "client_href"
                    ],
                    color="inherit",
                    weight="medium",
                    text_decoration="none",
                ),
                # This client's not-checked CVEs at once (CVE users).
                editable(client_marking_menu(impact)),
                spacing="1",
                align="center",
                wrap="nowrap",
            )
        ),

        rx.table.cell(
            rx.badge(
                rx.cond(
                    impact[
                        "analysis_enabled"
                    ],
                    "Yes",
                    "No",
                ),
                color_scheme=rx.cond(
                    impact[
                        "analysis_enabled"
                    ],
                    "green",
                    "gray",
                ),
                variant="soft",
            )
        ),

        rx.table.cell(
            rx.badge(
                rx.cond(
                    impact[
                        "remediation_enabled"
                    ],
                    "Yes",
                    "No",
                ),
                color_scheme=rx.cond(
                    impact[
                        "remediation_enabled"
                    ],
                    "green",
                    "gray",
                ),
                variant="soft",
            )
        ),

        rx.table.cell(
            affected_cell(
                impact["is_affected"],
                impact["not_affected"],
                impact["not_affected_note"],
                on_affected=lambda value: (
                    AdvisoryDetailState
                    .update_client_affected(
                        impact[
                            "client_id"
                        ],
                        impact[
                            "cve_id"
                        ],
                        value,
                    )
                ),
                on_not_affected=lambda value: (
                    AdvisoryDetailState
                    .update_client_not_affected(
                        impact["client_id"],
                        impact["cve_id"],
                        value,
                    )
                ),
                note_icon=version_note_icon(
                    impact["version_note"],
                    impact["client_id"],
                    AdvisoryDetailState.advisory_db_id,
                    impact["cve_id"],
                    "advisory",
                ),
            )
        ),

        rx.table.cell(
            # Only an affected client has a status.
            rx.select(
                list(
                    CLIENT_STATUS_LABELS.values()
                ),

                value=impact[
                    "status"
                ],

                placeholder="No status",

                on_change=lambda value: (
                    AdvisoryDetailState
                    .update_client_cve_status(
                        impact[
                            "client_id"
                        ],
                        impact[
                            "cve_id"
                        ],
                        value,
                    )
                ),

                disabled=rx.cond(
                    impact[
                        "is_affected"
                    ],
                    AccountState.read_only,
                    True,
                ),

                width="180px",
            ),
            # Patch scheduling (trial): the client's planned date.
            planned_info(
                impact["planned_label"],
                impact["planned_overdue"],
                impact["item_scheduled"],
                on_edit=ScheduleDialogState.open_edit_item(
                    AdvisoryDetailState.advisory_db_id,
                    impact["client_id"],
                    "Planned date: " + AdvisoryDetailState.advisory_id + " · " + impact["client_name"],
                    "advisory",
                ),
                on_cancel=CancelScheduleState.open_cancel(
                    AdvisoryDetailState.advisory_db_id, impact["client_id"], "advisory",
                ),
            ),
            # Time spent on this client + CVE.
            client_time(impact),
        ),

        # Who checks the client (Review) and who installs the update
        # (Scheduled) -- per client
        # for the whole advisory: the same on each of its CVE rows).
        rx.table.cell(
            assignee_select(
                impact["review_id"],
                impact["review_note"],
                lambda value: AdvisoryDetailState.assign_client(
                    impact["client_id"], "review", value
                ),
                label="Review",
            )
        ),
        rx.table.cell(
            assignee_select(
                impact["update_id"],
                impact["update_note"],
                lambda value: AdvisoryDetailState.assign_client(
                    impact["client_id"], "update", value
                ),
                label="Scheduled",
            )
        ),
        # Not affected rows: last (the API's order) and lighter.
        opacity=row_opacity(impact["not_affected"]),
    )

def analyst_note_row(
    note,
) -> rx.Component:
    return rx.box(
        rx.cond(
            (
                AdvisoryDetailState
                .editing_note_id
                == note["id"]
            ),

            # -------------------------
            # Edit mode
            # -------------------------
            rx.vstack(
                rx.text_area(
                    value=(
                        AdvisoryDetailState
                        .editing_note_text
                    ),
                    on_change=(
                        AdvisoryDetailState
                        .set_editing_note_text
                    ),
                    width="100%",
                    min_height="90px",
                ),

                rx.hstack(
                    rx.button(
                        "Cancel",
                        variant="outline",
                        size="2",
                        on_click=(
                            AdvisoryDetailState
                            .cancel_edit_note
                        ),
                    ),

                    rx.button(
                        "Save",
                        size="2",
                        on_click=(
                            AdvisoryDetailState
                            .save_edited_note
                        ),
                    ),

                    spacing="2",
                ),

                align="start",
                spacing="3",
                width="100%",
            ),

            # -------------------------
            # Normal display mode
            # -------------------------
            rx.vstack(
                rx.hstack(
                    rx.vstack(
                        rx.text(
                            note["created_by"],
                            size="2",
                            weight="medium",
                        ),

                        rx.text(
                            note["created_at"],
                            size="2",
                            color="var(--gray-9)",
                        ),

                        align="start",
                        spacing="1",
                    ),

                    rx.spacer(),

                    editable(
                        rx.hstack(
                            rx.button(
                                "Edit",
                                size="1",
                                variant="ghost",
                                on_click=lambda: (
                                    AdvisoryDetailState
                                    .start_edit_note(
                                        note["id"],
                                        note["text"],
                                    )
                                ),
                            ),

                            rx.icon_button(
                                rx.icon(
                                    "trash-2",
                                    size=14,
                                ),
                                size="1",
                                variant="ghost",
                                color_scheme="red",
                                on_click=lambda: (
                                    AdvisoryDetailState
                                    .open_delete_note(
                                        note["id"]
                                    )
                                ),
                            ),

                            spacing="1",
                        ),
                    ),

                    width="100%",
                    align="center",
                ),

                rx.text(
                    note["text"],
                    size="3",
                    white_space="pre-wrap",
                ),

                rx.cond(
                    (
                        note["updated_at"]
                        != note["created_at"]
                    ),
                    rx.text(
                        "Edited ",
                        note["updated_at"],
                        size="1",
                        color="var(--gray-9)",
                    ),
                    rx.fragment(),
                ),

                align="start",
                spacing="2",
                width="100%",
            ),
        ),

        padding="14px 0",
        border_bottom=(
            "1px solid var(--gray-5)"
        ),
        width="100%",
    )


def delete_note_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title(
                "Delete note"
            ),

            rx.dialog.description(
                (
                    "Are you sure you want to delete "
                    "this analyst note? "
                    "This cannot be undone."
                )
            ),

            rx.hstack(
                rx.button(
                    "Cancel",
                    variant="outline",
                    on_click=(
                        AdvisoryDetailState
                        .close_delete_note_dialog
                    ),
                ),

                rx.button(
                    "Delete",
                    color_scheme="red",
                    on_click=(
                        AdvisoryDetailState
                        .delete_note
                    ),
                ),

                justify="end",
                spacing="3",
                width="100%",
                margin_top="20px",
            ),

            max_width="430px",
        ),

        open=(
            AdvisoryDetailState
            .delete_note_dialog_open
        ),

        on_open_change=(
            AdvisoryDetailState
            .set_delete_note_dialog_open
        ),
    )

def _breakdown_row(row) -> rx.Component:
    """The advisory work or a client (its sum), or, indented under the
    client, one of its CVEs with who and when."""
    return rx.hstack(
        rx.text(
            row["client_name"],
            size=rx.cond(row["is_cve"], "1", "2"),
            weight=rx.cond(row["is_cve"], "regular", "medium"),
            padding_left=rx.cond(row["is_cve"], "16px", "0"),
        ),
        rx.spacer(),
        rx.vstack(
            rx.text(
                row["label"],
                rx.cond(row["note"] != "", " · " + row["note"], ""),
                size=rx.cond(row["is_cve"], "1", "2"),
                weight=rx.cond(row["is_cve"], "regular", "medium"),
                white_space="nowrap",
            ),
            rx.cond(
                row["recorded_by"] != "",
                rx.text(row["recorded_by"], ", ", row["recorded_at"], size="1", color="var(--gray-10)",
                        white_space="nowrap"),
                rx.fragment(),
            ),
            spacing="0",
            align="end",
        ),
        width="100%",
        spacing="4",
        align="start",
    )


def time_spent_box() -> rx.Component:
    """Top bar: the sum of the clients' recorded times ("so far" until the
    advisory is Completed); hover or click for the breakdown per client."""
    state = AdvisoryDetailState
    trigger = rx.box(
        rx.text(state.time_title, size="2", color="var(--gray-9)"),
        rx.hstack(
            rx.icon("clock", size=14, color="var(--gray-10)"),
            rx.text(
                rx.cond(state.time_total_label != "", state.time_total_label, "—"),
                weight="medium",
            ),
            spacing="1",
            align="center",
        ),
        on_click=state.toggle_time_breakdown,
        cursor="pointer",
        aria_label="Time spent per client",
    )
    # The advisory's own work (not tied to one client): CVE users only.
    pencil = editable(
        rx.icon_button(
            rx.icon("pencil", size=12),
            size="1",
            variant="ghost",
            on_click=state.edit_advisory_work,
            aria_label="Advisory work time",
            title="Advisory work: time not tied to one client",
        )
    )
    return rx.hstack(
        _time_spent_card(trigger),
        pencil,
        spacing="1",
        align="end",
    )


def _time_spent_card(trigger) -> rx.Component:
    state = AdvisoryDetailState
    return rx.hover_card.root(
        rx.hover_card.trigger(trigger),
        rx.hover_card.content(
            rx.cond(
                state.time_breakdown.length() > 0,
                rx.vstack(
                    rx.text("Per client", size="1", weight="bold", color="var(--gray-10)"),
                    rx.foreach(state.time_breakdown, _breakdown_row),
                    spacing="2",
                    width="100%",
                ),
                rx.text("No time recorded yet.", size="2", color="var(--gray-10)"),
            ),
            min_width="280px",
            max_width="min(420px, calc(100vw - 32px))",
        ),
        open=state.time_breakdown_open,
        on_open_change=state.set_time_breakdown_open,
    )


def client_time(impact) -> rx.Component:
    """The client's one remediation time on this advisory (on its first CVE
    row), with the pencil for CVE users; Analysis only clients: no time,
    the pencil only for the Done on."""
    return rx.cond(
        (impact["time_label"] != "") | impact["time_editable"] | (impact["time_note"] != ""),
        rx.hstack(
            rx.icon("clock", size=12, color="var(--gray-10)"),
            rx.text(
                rx.cond(
                    impact["time_analysis_only"],
                    impact["time_note"],
                    rx.fragment(
                        rx.cond(impact["time_label"] != "", impact["time_label"], "no time recorded"),
                        rx.cond(impact["time_note"] != "", " · " + impact["time_note"], ""),
                    ),
                ),
                size="1",
                color="var(--gray-10)",
                white_space="nowrap",
            ),
            rx.cond(
                impact["time_editable"] & ~AccountState.read_only,
                rx.icon_button(
                    rx.icon("pencil", size=12),
                    size="1",
                    variant="ghost",
                    on_click=AdvisoryDetailState.edit_time(
                        impact["client_id"], impact["cve_id"], impact["client_name"], impact["time_minutes"],
                    ),
                    aria_label=rx.cond(impact["time_analysis_only"], "Change the Done on",
                                       "Correct the remediation time"),
                ),
                rx.fragment(),
            ),
            spacing="1",
            align="center",
        ),
        rx.fragment(),
    )


def not_applicable_dialog() -> rx.Component:
    """Before Not applicable: what happens to the clients (the same dialog
    as the list dropdowns, components/status_select.py)."""
    return shared_not_applicable_dialog(
        open=AdvisoryDetailState.na_confirm_open,
        rows_to_mark=AdvisoryDetailState.na_rows_to_mark,
        clients_to_mark=AdvisoryDetailState.na_clients_to_mark,
        clients_with_work=AdvisoryDetailState.na_clients_with_work,
        on_cancel=AdvisoryDetailState.cancel_not_applicable,
        on_confirm=AdvisoryDetailState.confirm_not_applicable,
    )


def advisory_detail_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(

                # Back on the left; the vendor's own page of the
                # advisory on the right, at hand from the top.
                not_applicable_dialog(),
                client_marking_dialog(),

                rx.hstack(
                    back_link(),
                    rx.spacer(),
                    help_link("advisory-page", "the advisory page"),
                    rx.link(
                        rx.button(
                            rx.icon("external-link", size=14),
                            "View on vendor site",
                            variant="outline",
                            size="2",
                        ),
                        href=AdvisoryDetailState.source_url,
                        is_external=True,
                    ),
                    width="100%",
                    align="center",
                ),

                rx.cond(
                    (
                        AdvisoryDetailState
                        .error_message
                        != ""
                    ),
                    rx.box(
                        rx.text(
                            AdvisoryDetailState
                            .error_message
                        ),
                        width="100%",
                        padding="12px 16px",
                        border=(
                            "1px solid "
                            "var(--red-7)"
                        ),
                        border_radius="8px",
                        background=(
                            "var(--red-3)"
                        ),
                    ),
                    rx.fragment(),
                ),

                rx.hstack(
                    rx.vstack(
                        rx.hstack(
                            rx.badge(
                                AdvisoryDetailState
                                .vendor,
                                variant="soft",
                            ),

                            rx.text(
                                AdvisoryDetailState
                                .advisory_id,
                                weight="medium",
                            ),

                            spacing="2",
                        ),

                        rx.heading(
                            AdvisoryDetailState
                            .title,
                            size="6",
                        ),

                        # Moved here from the top bar (where "Time
                        # spent" is now).
                        rx.cond(
                            AdvisoryDetailState.source_type != "",
                            rx.text(
                                "Source type: ",
                                AdvisoryDetailState.source_type,
                                size="1",
                                color="var(--gray-9)",
                            ),
                            rx.fragment(),
                        ),

                        align="start",
                        spacing="2",
                        # Takes the free width and wraps a long title.
                        flex="1",
                        min_width="0",
                    ),

                    rx.spacer(),

                    rx.vstack(
                        severity_block(),

                        rx.cond(
                            AdvisoryDetailState.vendor_severity != "",
                            rx.text(
                                AdvisoryDetailState.vendor_severity,
                                size="1",
                                color="var(--gray-9)",
                            ),
                            rx.fragment(),
                        ),

                        rx.cond(
                            AdvisoryDetailState
                            .editing_cvss,

                            rx.hstack(
                                rx.input(
                                    value=(
                                        AdvisoryDetailState
                                        .cvss_input
                                    ),
                                    on_change=(
                                        AdvisoryDetailState
                                        .set_cvss_input
                                    ),
                                    placeholder="0-10",
                                    width="80px",
                                    size="1",
                                    disabled=(
                                        AdvisoryDetailState
                                        .cvss_na_input
                                    ),
                                ),

                                # No score at all: "CVSS N/A".
                                rx.checkbox(
                                    "N/A (no score)",
                                    checked=(
                                        AdvisoryDetailState
                                        .cvss_na_input
                                    ),
                                    on_change=(
                                        AdvisoryDetailState
                                        .set_cvss_na_input
                                    ),
                                    size="1",
                                ),

                                rx.button(
                                    "Save",
                                    size="1",
                                    on_click=(
                                        AdvisoryDetailState
                                        .save_cvss_override
                                    ),
                                ),

                                rx.button(
                                    "Cancel",
                                    size="1",
                                    variant="ghost",
                                    on_click=(
                                        AdvisoryDetailState
                                        .cancel_edit_cvss
                                    ),
                                ),

                                spacing="1",
                                align="center",
                            ),

                            rx.hstack(
                                # One unit: never "CVSS" and the score
                                # on two lines next to a long title.
                                rx.text(
                                    "CVSS ",
                                    AdvisoryDetailState
                                    .cvss,
                                    white_space="nowrap",
                                ),

                                rx.cond(
                                    AdvisoryDetailState
                                    .cvss_base
                                    != "",

                                    rx.text(
                                        "Base ",
                                        AdvisoryDetailState
                                        .cvss_base,
                                        white_space="nowrap",
                                        size="1",
                                        color="var(--gray-9)",
                                        title=(
                                            "The vendor's CVSS base score. "
                                            "The score shown is the one on "
                                            "the vendor's page (Palo Alto: "
                                            "CVSS-BT, base + threat)."
                                        ),
                                    ),

                                    rx.fragment(),
                                ),

                                rx.cond(
                                    AdvisoryDetailState
                                    .cvss_is_manual,

                                    rx.badge(
                                        "manual",
                                        variant="outline",
                                        color_scheme="amber",
                                        size="1",
                                    ),

                                    rx.fragment(),
                                ),

                                editable(
                                    rx.button(
                                        "Edit",
                                        size="1",
                                        variant="ghost",
                                        on_click=(
                                            AdvisoryDetailState
                                            .start_edit_cvss
                                        ),
                                    ),
                                ),

                                spacing="1",
                                align="center",
                            ),
                        ),

                        rx.cond(
                            AdvisoryDetailState
                            .cvss_is_manual,

                            rx.hstack(
                                rx.text(
                                    (
                                        "set by "
                                        + AdvisoryDetailState
                                        .cvss_override_set_by
                                        + " on "
                                        + AdvisoryDetailState
                                        .cvss_override_set_at
                                    ),
                                    size="1",
                                    color="var(--gray-9)",
                                ),

                                editable(
                                    rx.button(
                                        "Clear",
                                        size="1",
                                        variant="ghost",
                                        color_scheme="red",
                                        on_click=(
                                            AdvisoryDetailState
                                            .clear_cvss_override
                                        ),
                                    ),
                                ),

                                spacing="1",
                                align="center",
                            ),

                            rx.fragment(),
                        ),

                        rx.cond(
                            AdvisoryDetailState
                            .cvss_error
                            != "",

                            rx.text(
                                AdvisoryDetailState
                                .cvss_error,
                                color="var(--red-9)",
                                size="1",
                            ),

                            rx.fragment(),
                        ),

                        align="end",
                        # Keeps its width next to a long title (the
                        # title wraps instead).
                        flex_shrink="0",
                    ),

                    width="100%",
                    align="center",
                ),

                rx.card(
                    rx.grid(
                        rx.box(
                            rx.text(
                                "Published",
                                size="2",
                                color="var(--gray-9)",
                            ),
                            rx.text(
                                AdvisoryDetailState
                                .published_at,
                                weight="medium",
                            ),
                        ),

                        rx.box(
                            rx.text(
                                "Updated",
                                size="2",
                                color="var(--gray-9)",
                            ),
                            rx.text(
                                AdvisoryDetailState
                                .updated_at,
                                weight="medium",
                            ),
                            # When our system detected the latest change
                            # (why it's in Today's CVEs).
                            rx.cond(
                                AdvisoryDetailState.last_detected != "",
                                rx.text(
                                    "Detected: ",
                                    AdvisoryDetailState.last_detected,
                                    size="1",
                                    color="var(--gray-9)",
                                ),
                            ),
                        ),

                        rx.box(
                            rx.text(
                                "Workflow",
                                size="2",
                                color="var(--gray-9)",
                            ),

                        rx.select(
                            list(
                                ADVISORY_STATUS_LABELS.values()
                            ),
                            value=(
                                AdvisoryDetailState
                                .workflow_status_label
                            ),
                            on_change=(
                                AdvisoryDetailState
                                .update_workflow_status
                            ),
                            disabled=AccountState.read_only,
                            width="190px",
                        ),

                        rx.cond(
                            AdvisoryDetailState.auto_closed,
                            rx.text(
                                "Not applicable automatically: "
                                "no client has this vendor",
                                size="1",
                                color="var(--gray-9)",
                            ),
                        ),

                        rx.cond(
                            AdvisoryDetailState.source_note != "",
                            rx.text(
                                AdvisoryDetailState.source_note,
                                size="1",
                                color="var(--gray-9)",
                            ),
                        ),
                    ),

                        time_spent_box(),

                        columns="4",
                        width="100%",
                    ),

                    width="100%",
                ),

                rx.card(
                    rx.vstack(
                        rx.heading(
                            "CVEs",
                            size="4",
                        ),

                        rx.hstack(
                            rx.foreach(
                                AdvisoryDetailState
                                .cves,
                                lambda cve: rx.badge(
                                    cve,
                                    variant="soft",
                                ),
                            ),

                            spacing="2",
                            wrap="wrap",
                        ),

                        align="start",
                        width="100%",
                    ),

                    width="100%",
                ),

                description_card(),

                rx.card(
                    rx.vstack(
                        list_card_header(
                            "Affected Products",
                            AdvisoryDetailState.product_count,
                            AdvisoryDetailState.has_more_products,
                            AdvisoryDetailState.products_expanded,
                            AdvisoryDetailState.toggle_products_expanded,
                            editable(
                                rx.button(
                                    rx.icon("plus", size=14),
                                    "Add product",
                                    size="1",
                                    variant="soft",
                                    on_click=AdvisoryDetailState.open_add_product,
                                ),
                            ),
                        ),

                        rx.cond(
                            AdvisoryDetailState.product_error != "",
                            rx.text(
                                AdvisoryDetailState.product_error,
                                color="var(--red-9)",
                                size="2",
                            ),
                            rx.fragment(),
                        ),

                        # The list scrolls inside its box, like the
                        # vendor page's; the hidden products are at its
                        # end. (The dialogs open over the page.)
                        scroll_box(
                            rx.foreach(
                                AdvisoryDetailState
                                .products,
                                advisory_detail_product_row,
                            ),

                            # Vendor products an analyst hid.
                            rx.cond(
                                AdvisoryDetailState.hidden_products.length() > 0,
                                rx.el.details(
                                    rx.el.summary(
                                        "Hidden by analysts (",
                                        AdvisoryDetailState.hidden_products.length(),
                                        ")",
                                        cursor="pointer",
                                        font_size="14px",
                                        color="var(--gray-10)",
                                    ),
                                    rx.foreach(
                                        AdvisoryDetailState.hidden_products,
                                        hidden_product_row,
                                    ),
                                    width="100%",
                                    margin_top="8px",
                                ),
                                rx.fragment(),
                            ),
                            expanded=AdvisoryDetailState.products_expanded,
                            id=PRODUCTS_BOX_ID,
                        ),

                        product_dialog(),
                        hide_product_dialog(),

                        align="start",
                        width="100%",
                    ),

                    width="100%",
                ),

                rx.card(
                    rx.vstack(
                        list_card_header(
                            "Potentially affected clients",
                            AdvisoryDetailState.client_count,
                            AdvisoryDetailState.has_more_clients,
                            AdvisoryDetailState.clients_expanded,
                            AdvisoryDetailState.toggle_clients_expanded,
                            # Every not-checked row at once (CVE users).
                            editable(
                                rx.cond(
                                    AdvisoryDetailState.client_impacts.length() > 0,
                                    rx.hstack(
                                        rx.button(
                                            "Mark all as Not affected",
                                            on_click=AdvisoryDetailState.open_marking("not_affected", 0, ""),
                                            variant="outline",
                                            size="1",
                                        ),
                                        rx.button(
                                            "Mark all as Affected",
                                            on_click=AdvisoryDetailState.open_marking("affected", 0, ""),
                                            variant="outline",
                                            size="1",
                                        ),
                                        spacing="2",
                                    ),
                                ),
                            ),
                            rx.cond(
                                AdvisoryDetailState.client_rows_note != "",
                                rx.badge(
                                    AdvisoryDetailState.client_rows_note,
                                    variant="soft",
                                ),
                                rx.fragment(),
                            ),
                        ),

                        rx.text(
                            (
                                "These clients use this vendor. "
                                "An analyst must confirm whether "
                                "each CVE actually affects them."
                            ),
                            size="2",
                            color="var(--gray-9)",
                        ),

                        rx.cond(
                            AdvisoryDetailState
                            .client_impacts
                            .length()
                            > 0,

                            # About 5 rows, then the table scrolls inside
                            # its box (the status menus open over the page).
                            scroll_table(
                                ["CVE", "Client", "Analysis", "Remediation", "Affected", "Status", "Review", "Scheduled"],
                                rx.foreach(
                                    AdvisoryDetailState
                                    .client_impacts,
                                    advisory_client_impact_row,
                                ),
                                scroll=(
                                    AdvisoryDetailState.has_more_clients
                                    & ~AdvisoryDetailState.clients_expanded
                                ),
                                height=CLIENT_IMPACTS_BOX_HEIGHT,
                                id="advisory-clients",
                            ),

                            rx.text(
                                (
                                    "No clients are assigned "
                                    "to this vendor."
                                ),
                                size="2",
                                color="var(--gray-9)",
                            ),
                        ),

                        align="start",
                        spacing="4",
                        width="100%",
                    ),

                    width="100%",
                ),

                rx.card(
                    rx.vstack(
                        rx.heading(
                            "Analyst Notes",
                            size="4",
                        ),

                        # Existing notes
                        rx.cond(
                            (
                                AdvisoryDetailState
                                .notes.length()
                                == 0
                            ),
                            rx.text(
                                "No notes yet.",
                                size="2",
                                color="var(--gray-9)",
                            ),
                            rx.vstack(
                                rx.foreach(
                                    AdvisoryDetailState
                                    .notes,
                                    analyst_note_row,
                                ),
                                width="100%",
                                align="start",
                            ),
                        ),

                        # Writing notes: not for read-only users.
                        editable(
                            # Separator
                            rx.divider(),

                            rx.text(
                                "Add note",
                                size="3",
                                weight="medium",
                            ),

                            # Note text
                            rx.text_area(
                                placeholder=(
                                    "Add analyst note..."
                                ),
                                value=(
                                    AdvisoryDetailState
                                    .new_note
                                ),
                                on_change=(
                                    AdvisoryDetailState
                                    .set_new_note
                                ),
                                width="100%",
                                min_height="100px",
                            ),

                            rx.cond(
                                (
                                    AdvisoryDetailState
                                    .note_error
                                    != ""
                                ),
                                rx.text(
                                    AdvisoryDetailState
                                    .note_error,
                                    color="var(--red-9)",
                                    size="2",
                                ),
                                rx.fragment(),
                            ),

                            rx.button(
                                "Add note",
                                on_click=(
                                    AdvisoryDetailState
                                    .add_note
                                ),
                            ),
                        ),

                        align="start",
                        spacing="3",
                        width="100%",
                    ),

                    delete_note_dialog(),

                    width="100%",
                ),

                change_history_card(),

                spacing="5",
                align="start",
                width="100%",
            ),

            class_name="app-content",
            padding="32px",
            min_height="100vh",
        ),
        schedule_dialog(),
        time_dialog(),
        confirm_updated_dialog(),
        version_note_dialog(),
        # A note being written, a note or the CVSS being edited.
        unsaved_marker(AdvisoryDetailState.page_edits_dirty),

        width="100%",
    )
