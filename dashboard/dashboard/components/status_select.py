"""The advisory workflow status dropdown in lists, and the Not applicable
confirmation shared with the advisory page (states/list_status.py has the
rules).

The dropdown sits inside the row's link: a click on it (or on its menu,
whose events still pass through the row in React) is stopped and its
default prevented, so it never opens the advisory. Read-only users
(Delivery, Control room) see the page's usual badge instead.
"""

import reflex as rx

from ..states.account import AccountState
from ..states.list_status import LIST_STATUS_LABELS

def status_dropdown(row, state) -> rx.Component:
    """New / Reviewing / Applicable / Not applicable / Completed, as on
    the advisory page."""
    return rx.box(
        rx.select.root(
            rx.select.trigger(
                aria_label="Workflow status",
                title="Workflow status",
                width="100%",
            ),
            rx.select.content(
                *[rx.select.item(label, value=label) for label in LIST_STATUS_LABELS],
            ),
            value=row["status"],
            on_change=lambda label: state.change_row_status(row["id"], row["status"], label),
            size="1",
        ),
        on_click=rx.prevent_default.stop_propagation,
        width="128px",
    )


def list_status(row, state, badge: rx.Component, hidden=False) -> rx.Component:
    """The dropdown for CVE users, else (or when hidden, e.g. selection
    mode) the page's own read-only badge."""
    return rx.cond(
        AccountState.read_only | hidden,
        badge,
        status_dropdown(row, state),
    )


def not_applicable_dialog(*, open, rows_to_mark, clients_to_mark, clients_with_work,
                          on_cancel, on_confirm) -> rx.Component:
    """Before Not applicable: what happens to the clients (advisory page and
    lists, the same text)."""
    return rx.alert_dialog.root(
        rx.alert_dialog.content(
            rx.alert_dialog.title("Set this advisory to Not applicable?"),
            rx.alert_dialog.description(
                rx.vstack(
                    rx.cond(
                        rows_to_mark > 0,
                        rx.text(
                            clients_to_mark,
                            rx.cond(clients_to_mark == 1, " client", " clients"),
                            " (",
                            rows_to_mark,
                            " client + CVE rows not checked yet) will be marked Not affected.",
                            size="2",
                        ),
                        rx.text("No client CVE is marked Not affected.", size="2"),
                    ),
                    rx.cond(
                        clients_with_work > 0,
                        rx.text(
                            clients_with_work,
                            rx.cond(clients_with_work == 1, " client has", " clients have"),
                            " work on this advisory; they keep their status.",
                            size="2",
                        ),
                    ),
                    rx.text(
                        "Setting it back to another status undoes these marks.",
                        size="1",
                        color="var(--gray-9)",
                    ),
                    spacing="2",
                    align="start",
                ),
            ),
            rx.hstack(
                rx.alert_dialog.cancel(
                    rx.button("Cancel", variant="soft", color_scheme="gray", on_click=on_cancel),
                ),
                rx.button("Confirm", on_click=on_confirm),
                justify="end",
                spacing="3",
                width="100%",
                margin_top="20px",
            ),
            max_width="480px",
        ),
        open=open,
    )


def list_status_dialog(state) -> rx.Component:
    return not_applicable_dialog(
        open=state.row_na_open,
        rows_to_mark=state.row_na_rows_to_mark,
        clients_to_mark=state.row_na_clients_to_mark,
        clients_with_work=state.row_na_clients_with_work,
        on_cancel=state.cancel_row_not_applicable,
        on_confirm=state.confirm_row_not_applicable,
    )


def list_status_error(state) -> rx.Component:
    return rx.cond(
        state.status_error != "",
        rx.callout(state.status_error, icon="triangle_alert", color_scheme="red", width="100%"),
    )
