"""The assignee dropdown of a client work item's stage ("Review" /
"Scheduled"): "Unassigned" or a user, and "by Hanna, 12-10-2026" under it."""

import reflex as rx

from ..states.account import AccountState
from ..states.work import UNASSIGNED, UsersState


def assignee_select(value, note, on_change, *, label: str) -> rx.Component:
    return rx.vstack(
        rx.select.root(
            rx.select.trigger(
                placeholder="Unassigned",
                width="150px",
                aria_label=label,
            ),
            rx.select.content(
                rx.select.item("Unassigned", value=UNASSIGNED),
                rx.foreach(
                    UsersState.users,
                    lambda user: rx.select.item(user["name"], value=user["id"]),
                ),
            ),
            value=value,
            on_change=on_change,
            # Delivery users see who is assigned but can't change it.
            disabled=AccountState.read_only,
            size="1",
        ),
        rx.cond(
            note != "",
            rx.text(note, size="1", color="var(--gray-9)", white_space="nowrap"),
            rx.fragment(),
        ),
        spacing="1",
        align="start",
    )
