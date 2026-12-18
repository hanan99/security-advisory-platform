"""The Affected cell of a client + CVE row (advisory page "Potentially
affected clients", client page "Recent related CVEs"): two labelled
choices side by side, "Affected [ ]   Not affected [ ]".

Two real checkboxes; at most one is ticked. While one is ticked the
other is disabled (greyed out); unticking the ticked one puts the row
back to Not checked and enables both. Under Not affected: "by <name>,
<date>" (utils.not_affected_note). Read-only users (Delivery, Control
room) see both, disabled.
"""

import reflex as rx

from ..states.account import AccountState


def row_opacity(not_affected) -> rx.Var:
    """Not affected rows are lighter."""
    return rx.cond(not_affected, "0.55", "1")


def _choice(label: str, checked, on_change, title: str, blocked) -> rx.Component:
    """blocked: the other choice is ticked."""
    disabled = AccountState.read_only | blocked
    return rx.text(
        rx.hstack(
            label,
            rx.checkbox(
                checked=checked,
                disabled=disabled,
                on_change=on_change,
            ),
            spacing="1",
            align="center",
        ),
        as_="label",
        size="2",
        title=rx.cond(blocked, "Untick the other choice first", title),
        color=rx.cond(blocked, "var(--gray-8)", "inherit"),
        cursor=rx.cond(disabled, "default", "pointer"),
        white_space="nowrap",
    )


def affected_cell(
    is_affected,
    not_affected,
    note,
    on_affected,
    on_not_affected,
    note_icon: rx.Component | None = None,
) -> rx.Component:
    """on_affected(value: bool): True makes the row Affected, False back to
    Not checked; on_not_affected(value: bool): True makes it Not affected,
    False back to Not checked. Each is disabled while the other is ticked.
    note_icon: the note's icon, shown while Affected."""
    return rx.hstack(
        rx.hstack(
            _choice("Affected", is_affected, on_affected, "Affected: this client uses an affected version",
                    blocked=not_affected),
            rx.cond(is_affected, note_icon, rx.fragment()) if note_icon is not None else rx.fragment(),
            spacing="1",
            align="center",
        ),
        rx.vstack(
            _choice("Not affected", not_affected, on_not_affected, "Checked: this client is not affected",
                    blocked=is_affected),
            rx.cond(
                not_affected & (note != ""),
                rx.text(note, size="1", color_scheme="gray", white_space="nowrap"),
                rx.fragment(),
            ),
            spacing="0",
            align="start",
        ),
        align="start",
        spacing="4",
        # The choices never wrap, so the column is sized for them and they
        # can't spill onto the next cell.
        white_space="nowrap",
    )
