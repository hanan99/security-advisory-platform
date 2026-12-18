"""My Workspace: the items where I'm the assignee of the current stage,
newest first; the client status can be changed right here."""

import reflex as rx

from ..components.list_box import list_card_header, scroll_table
from ..components.not_affected import row_opacity
from ..components.schedule_dialog import planned_info, schedule_dialog
from ..components.help import help_link
from ..components.sidebar import sidebar
from ..components.time_dialog import confirm_updated_dialog, time_dialog
from ..components.version_note import cve_note_list, version_note_dialog
from ..states.patch_schedule import CancelScheduleState, ScheduleDialogState
from ..states.account import AccountState
from ..states.work import ITEM_STATUS_LABELS
from ..states.workflow_page import ALL, WorkspaceState
from .workflow_page import item_status_select, pager, status_badge

# One-line rows that fit the list box (LIST_BOX_HEIGHT) before it scrolls.
ROWS_VISIBLE = 7


def status_control(item) -> rx.Component:
    return item_status_select(item, WorkspaceState, disabled=~AccountState.can_set_own_item_status)


def advisory_cell(item) -> rx.Component:
    """The advisory ID (link) and its title on one line; a long title
    ends in "…" (full title on hover)."""
    return rx.table.cell(
        rx.hstack(
            rx.link(item["vendor_advisory_id"], href=item["advisory_href"], weight="medium", white_space="nowrap"),
            rx.text(
                item["title"],
                size="1",
                color="var(--gray-10)",
                max_width="320px",
                overflow="hidden",
                text_overflow="ellipsis",
                white_space="nowrap",
                title=item["title"],
            ),
            spacing="2",
            align="center",
            wrap="nowrap",
        )
    )


def workspace_row(item) -> rx.Component:
    # One line per cell: the table scrolls sideways when it's wider than
    # its card.
    return rx.table.row(
        rx.table.cell(rx.text(item["client_name"], white_space="nowrap")),
        rx.table.cell(rx.text(item["vendor"], white_space="nowrap")),
        advisory_cell(item),
        rx.table.cell(
            cve_note_list(
                item, "workspace",
                WorkspaceState.cves_open.contains(item["key"]),
                WorkspaceState.toggle_cves(item["key"]),
            )
        ),
        rx.table.cell(
            rx.hstack(
                rx.cond(
                    (item["stage"] == "") | (item["done_label"] != ""),
                    status_badge(item),
                    status_control(item),
                ),
                planned_info(
                    item["planned_label"],
                    item["planned_overdue"],
                    item["status"] == "SCHEDULED",
                    on_edit=ScheduleDialogState.open_edit_item(
                        item["advisory_id"], item["client_id"],
                        "Planned date: " + item["vendor_advisory_id"] + " · " + item["client_name"],
                        "workspace",
                    ),
                    on_cancel=CancelScheduleState.open_cancel(item["advisory_id"], item["client_id"], "workspace"),
                    one_line=True,
                ),
                spacing="2",
                align="center",
                wrap="nowrap",
            )
        ),
        rx.table.cell(
            rx.cond(
                item["done_label"] != "",
                rx.badge(item["done_label"], color_scheme="green", variant="soft", white_space="nowrap"),
                rx.cond(
                    item["stage"] == "",
                    rx.badge("done", color_scheme="green", variant="soft"),
                    rx.badge(item["stage_label"], variant="outline"),
                ),
            )
        ),
        rx.table.cell(
            rx.text(
                rx.cond(item["done_label"] != "", item["done_note"], item["assigned_note"]),
                size="1",
                color="var(--gray-10)",
                white_space="nowrap",
            )
        ),
        # Not affected items: last (the API's order) and lighter.
        opacity=row_opacity(item["status"] == "NOT_AFFECTED"),
    )


def filter_bar() -> rx.Component:
    state = WorkspaceState
    # "Not affected" only with Show done: a finished Review can end there.
    status_items = [rx.select.item("All statuses", value=ALL)] + [
        rx.select.item(label, value=code)
        for code, label in ITEM_STATUS_LABELS.items()
        if code != "NOT_AFFECTED"
    ]
    done_status_items = status_items + [rx.select.item(ITEM_STATUS_LABELS["NOT_AFFECTED"], value="NOT_AFFECTED")]
    return rx.flex(
        rx.select.root(
            rx.select.trigger(width="190px", aria_label="Client"),
            rx.select.content(
                rx.select.item("All clients", value=ALL),
                rx.foreach(state.client_options, lambda c: rx.select.item(c["name"], value=c["id"])),
            ),
            value=state.client,
            on_change=state.set_client,
        ),
        rx.select.root(
            rx.select.trigger(width="160px", aria_label="Client status"),
            rx.cond(
                state.show_done,
                rx.select.content(*done_status_items),
                rx.select.content(*status_items),
            ),
            value=state.status,
            on_change=state.set_status,
        ),
        rx.select.root(
            rx.select.trigger(width="140px", aria_label="Stage"),
            rx.select.content(
                rx.select.item("Both stages", value=ALL),
                rx.select.item("Review", value="review"),
                rx.select.item("Scheduled", value="update"),
            ),
            value=state.stage,
            on_change=state.set_stage,
        ),
        rx.hstack(
            rx.switch(checked=state.show_done, on_change=state.set_show_done),
            rx.text("Show done", size="2"),
            spacing="2",
            align="center",
        ),
        wrap="wrap",
        gap="12px",
        align="center",
        width="100%",
    )


def workspace_page() -> rx.Component:
    state = WorkspaceState
    return rx.box(
        sidebar(),
        rx.box(
            rx.vstack(
                rx.box(
                    rx.hstack(
                        rx.heading("My Workspace", size="7"),
                        help_link("my-workspace", "My Workspace"),
                        spacing="2",
                        align="center",
                    ),
                    rx.text(
                        "Your items: you're assigned to their current stage (Review while Not "
                        "checked or Reviewing, Scheduled while Scheduled). Changing the status sets it "
                        "for all the advisory's CVEs for that client. Show done adds, after them, the "
                        "items where your stage is finished, newest first.",
                        size="2",
                        color="var(--gray-9)",
                    ),
                ),
                filter_bar(),
                rx.cond(
                    state.notice != "",
                    rx.callout(state.notice, icon="info", color_scheme="blue", width="100%"),
                    rx.fragment(),
                ),
                rx.cond(
                    state.error != "",
                    rx.callout(state.error, icon="triangle_alert", color_scheme="red", width="100%"),
                    rx.fragment(),
                ),
                rx.card(
                    rx.vstack(
                        list_card_header("My items", state.total, False, False, rx.noop, pager(state)),
                        rx.cond(
                            state.loading,
                            rx.center(rx.spinner(), width="100%", padding="24px"),
                            rx.cond(
                                state.total == 0,
                                rx.text("Nothing waiting for you.", color="var(--gray-9)"),
                                scroll_table(
                                    ["Client", "Vendor", "Advisory", "CVEs", "Client status", "Stage", "Assigned"],
                                    rx.foreach(state.items, workspace_row),
                                    # Many rows scroll inside the card
                                    # (header stays), like the list boxes;
                                    # a short list stays short.
                                    scroll=state.items.length() > ROWS_VISIBLE,
                                    id="workspace-table",
                                ),
                            ),
                        ),
                        width="100%",
                        align="start",
                    ),
                    width="100%",
                ),
                # "Updated" asks for the time spent (that popup is the
                # confirmation; Cancel changes nothing).
                time_dialog(),
                confirm_updated_dialog(),
                version_note_dialog(),
                schedule_dialog(),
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
