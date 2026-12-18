"""The Workflow page: who is working on which client for which advisory."""

import reflex as rx

from ..components.list_box import list_card_header, scroll_table
from ..components.schedule_dialog import planned_info, schedule_dialog
from ..components.help import help_link
from ..components.sidebar import sidebar
from ..components.not_affected import row_opacity
from ..components.time_dialog import confirm_updated_dialog, time_dialog
from ..components.assign import assignee_select
from ..components.version_note import cve_note_list, version_note_dialog
from ..constants import VENDORS
from ..states.account import AccountState
from ..states.work import STAGE_LABELS, UsersState
from ..states.workflow_page import (
    ALL,
    EMPLOYEE_FIXED_CHOICES,
    STATUS_CHOICES,
    WorkflowState,
)

STATUS_COLORS = (
    ("Updated", "green"),
    ("Scheduled", "blue"),
    ("Reviewing", "orange"),
    ("Not affected", "gray"),
    "gray",
)


def status_badge(item) -> rx.Component:
    return rx.badge(
        item["status_label"],
        color_scheme=rx.match(item["status_label"], *STATUS_COLORS),
        variant="soft",
    )


# The statuses a client item can be given (as on the advisory page).
SETTABLE = ["Reviewing", "Scheduled", "Updated"]


def item_status_select(item, state, disabled) -> rx.Component:
    """The row's client status as a dropdown (Workflow page, My
    Workspace). Scheduled may open the scheduling dialog, Updated the
    time-spent popup."""
    return rx.select(
        SETTABLE,
        value=rx.cond(
            (item["status_label"] == "Reviewing")
            | (item["status_label"] == "Scheduled")
            | (item["status_label"] == "Updated"),
            item["status_label"],
            "",
        ),
        placeholder=item["status_label"],
        on_change=lambda label: state.change_status(item["advisory_id"], item["client_id"], label),
        disabled=disabled,
        size="1",
        width="140px",
    )


def stage_names(item, stage: str) -> rx.Component:
    """Read-only: the stage's person (or "—") and "by X, 12-10-2026"."""
    return rx.vstack(
        rx.text(
            rx.cond(item[f"{stage}_name"] != "", item[f"{stage}_name"], "—"),
            weight=rx.cond(item["stage"] == stage, "bold", "regular"),
            white_space="nowrap",
        ),
        rx.cond(
            item[f"{stage}_note"] != "",
            rx.text(item[f"{stage}_note"], size="1", color="var(--gray-9)", white_space="nowrap"),
            rx.fragment(),
        ),
        spacing="0",
        align="start",
    )


def stage_assign(item, stage: str) -> rx.Component:
    """CVE users: the advisory page's assignee dropdown (assigning users,
    "Unassigned"); saves at once. Its clicks never reach the row."""
    return rx.box(
        assignee_select(
            item[f"{stage}_id"],
            item[f"{stage}_note"],
            lambda value: WorkflowState.assign(item["advisory_id"], item["client_id"], stage, value),
            label=STAGE_LABELS[stage],
        ),
        on_click=rx.prevent_default.stop_propagation,
    )


def stage_cell(item, stage: str) -> rx.Component:
    """One stage's person: a dropdown for CVE users, the name for
    Delivery and Control room; highlighted when it's the item's current
    stage."""
    return rx.table.cell(
        rx.cond(AccountState.read_only, stage_names(item, stage), stage_assign(item, stage)),
        background=rx.cond(item["stage"] == stage, "var(--accent-2)", "transparent"),
    )


def advisory_cell(item) -> rx.Component:
    return rx.table.cell(
        rx.vstack(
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
            spacing="0",
            align="start",
        )
    )


def work_row(item) -> rx.Component:
    return rx.fragment(
        rx.cond(
            item["group_heading"] != "",
            rx.table.row(
                rx.table.cell(
                    rx.text(item["group_heading"], weight="bold"),
                    col_span=8,
                    background="var(--gray-3)",
                )
            ),
            rx.fragment(),
        ),
        rx.table.row(
            rx.table.cell(rx.text(item["client_name"], white_space="nowrap")),
            rx.table.cell(rx.text(item["vendor"], white_space="nowrap", color="var(--gray-10)")),
            advisory_cell(item),
            rx.table.cell(
                cve_note_list(
                    item, "workflow",
                    WorkflowState.cves_open.contains(item["key"]),
                    WorkflowState.toggle_cves(item["key"]),
                )
            ),
            rx.table.cell(
                rx.vstack(
                    # CVE users change it here (same rules as My
                    # Workspace); Delivery sees the status only. Done
                    # items show their status.
                    rx.cond(
                        (item["stage"] == "") | AccountState.read_only,
                        status_badge(item),
                        item_status_select(item, WorkflowState, disabled=AccountState.read_only),
                    ),
                    planned_info(item["planned_label"], item["planned_overdue"], item["status"] == "SCHEDULED"),
                    spacing="1",
                    align="start",
                )
            ),
            stage_cell(item, "review"),
            stage_cell(item, "update"),
            rx.table.cell(rx.text(item["last_change"], white_space="nowrap")),
            # Not affected items: last (the API's order) and lighter.
            opacity=row_opacity(item["status"] == "NOT_AFFECTED"),
        ),
    )


def choice_select(choices, value, on_change, width="190px") -> rx.Component:
    return rx.select.root(
        rx.select.trigger(width=width),
        rx.select.content(*[rx.select.item(label, value=code) for label, code in choices]),
        value=value,
        on_change=on_change,
    )


def pager(state) -> rx.Component:
    return rx.hstack(
        rx.icon_button(rx.icon("chevron-left", size=16), variant="soft", size="1",
                       on_click=state.go_page(state.page - 1), disabled=state.page <= 1, aria_label="Previous page"),
        rx.text("Page ", state.page, " of ", state.total_pages, size="2", color="var(--gray-10)"),
        rx.icon_button(rx.icon("chevron-right", size=16), variant="soft", size="1",
                       on_click=state.go_page(state.page + 1), disabled=state.page >= state.total_pages,
                       aria_label="Next page"),
        spacing="2",
        align="center",
    )


def filter_bar() -> rx.Component:
    state = WorkflowState
    return rx.flex(
        rx.select.root(
            rx.select.trigger(width="210px", aria_label="Employee"),
            rx.select.content(
                *[rx.select.item(label, value=code) for label, code in EMPLOYEE_FIXED_CHOICES],
                rx.select.separator(),
                rx.foreach(UsersState.users, lambda u: rx.select.item(u["name"], value=u["id"])),
            ),
            value=state.employee,
            on_change=state.set_employee,
        ),
        rx.select.root(
            rx.select.trigger(width="190px", aria_label="Client"),
            rx.select.content(
                rx.select.item("All clients", value=ALL),
                rx.foreach(state.client_options, lambda c: rx.select.item(c["name"], value=c["id"])),
            ),
            value=state.client,
            on_change=state.set_client,
        ),
        choice_select(STATUS_CHOICES, state.status, state.set_status, "170px"),
        choice_select([("All vendors", ALL)] + [(v["name"], v["name"]) for v in VENDORS],
                      state.vendor, state.set_vendor, "150px"),
        rx.hstack(
            rx.switch(checked=state.group_by_employee, on_change=state.set_group_by_employee),
            rx.text("Group by employee", size="2"),
            spacing="2",
            align="center",
        ),
        rx.button("Clear filters", variant="ghost", size="2", on_click=state.clear_filters),
        wrap="wrap",
        gap="12px",
        align="center",
        width="100%",
    )


def workflow_page() -> rx.Component:
    state = WorkflowState
    return rx.box(
        sidebar(),
        rx.box(
            rx.vstack(
                rx.box(
                    rx.hstack(
                        rx.heading("Workflow", size="7"),
                        help_link("workflow-page", "Workflow"),
                        spacing="2",
                        align="center",
                    ),
                    rx.text(
                        "Who is working on which client for which advisory. A client's status is its "
                        "least advanced over the advisory's CVEs; the highlighted person is on the "
                        "item's current stage.",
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
                time_dialog(),
                confirm_updated_dialog(),
                version_note_dialog(),
                schedule_dialog(),
                rx.card(
                    rx.vstack(
                        list_card_header(
                            "Items",
                            state.total,
                            False,
                            False,
                            rx.noop,
                            rx.badge(state.advisories, " advisories", variant="soft"),
                            pager(state),
                        ),
                        rx.cond(
                            state.loading,
                            rx.center(rx.spinner(), width="100%", padding="24px"),
                            rx.cond(
                                state.total == 0,
                                rx.text("No items for these filters.", color="var(--gray-9)"),
                                scroll_table(
                                    ["Client", "Vendor",  "Advisory", "CVEs", "Client status", "Review", "Scheduled",
                                     "Last change"],
                                    rx.foreach(state.items, work_row),
                                    scroll=False,
                                    id="workflow-table",
                                ),
                            ),
                        ),
                        width="100%",
                        align="start",
                    ),
                    width="100%",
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
