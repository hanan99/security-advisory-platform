"""The time-spent popup (states/item_time.py): one "Remediation time"
(hours and minutes) per client + advisory, asked for when its CVEs
become Updated (never for an Analysis only client); also the advisory
page's pencil (Analysis only: just the Done on). Put once on every page
that can make an item Updated.

Under the times, for an item without a planned date: the optional "Done
on" (a day, today or earlier, and optionally a time slot or the whole
day)."""

import reflex as rx

from ..states.item_time import DONE_SLOTS, TimeSpentDialogState as T
from .date_field import date_field


def _row(row, index) -> rx.Component:
    return rx.vstack(
        rx.text(row["question"], size="2", weight="medium"),
        rx.hstack(
            rx.input(
                value=row["hours"],
                on_change=lambda value: T.set_hours(index, value),
                type="number",
                min="0",
                max="99",
                placeholder="0",
                width="80px",
                aria_label="Hours",
            ),
            rx.text("h", size="2"),
            rx.input(
                value=row["minutes"],
                on_change=lambda value: T.set_minutes(index, value),
                type="number",
                min="0",
                max="59",
                placeholder="0",
                width="80px",
                aria_label="Minutes",
            ),
            rx.text("min", size="2"),
            spacing="2",
            align="center",
        ),
        spacing="2",
        align="start",
        width="100%",
    )


def done_on_field() -> rx.Component:
    """Optional: when the update was really done, if not now."""
    return rx.vstack(
        rx.text("Done on (optional)", size="2", weight="medium"),
        rx.text("When the update was really done, if it wasn't now: today or earlier. Left empty, "
                "the moment you save counts.", size="1", color="var(--gray-10)"),
        rx.hstack(
            date_field(T.done_date, T.set_done_date, "Done on", width="150px"),
            rx.select.root(
                rx.select.trigger(aria_label="Time slot", width="230px"),
                rx.select.content(*[rx.select.item(label, value=value) for value, label in DONE_SLOTS]),
                value=T.done_slot,
                on_change=T.set_done_slot,
                disabled=T.done_date == "",
            ),
            rx.cond(
                T.done_date != "",
                rx.button("Clear", size="1", variant="ghost", on_click=T.clear_done),
                rx.fragment(),
            ),
            spacing="2",
            align="center",
            wrap="wrap",
        ),
        spacing="1",
        align="start",
        width="100%",
        padding_top="12px",
        border_top="1px solid var(--gray-5)",
    )


def time_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title(
                rx.cond(
                    (T.kind == "edit") & (T.rows.length() == 0),
                    "Done on",
                    rx.match(T.kind, ("edit", "Correct remediation time"), ("advisory", "Advisory work"),
                             "Remediation time"),
                )
            ),
            rx.dialog.description(T.explanation, size="2", color="var(--gray-10)"),
            rx.cond(
                T.time_optional,
                rx.badge("Assigned to Delivery: time optional", color_scheme="blue", variant="soft",
                         margin_top="8px"),
                rx.fragment(),
            ),
            rx.vstack(
                rx.foreach(T.rows, _row),
                spacing="4",
                margin_top="12px",
                width="100%",
            ),
            # 0h 0m and a time is required: Save stays off, this says why.
            rx.cond(T.time_hint != "", rx.text(T.time_hint, size="1", color="var(--amber-11)", margin_top="6px"),
                    rx.fragment()),
            rx.cond(T.done_allowed, rx.box(done_on_field(), margin_top="16px", width="100%"), rx.fragment()),
            rx.cond(
                T.error != "",
                rx.callout(T.error, icon="triangle_alert", color_scheme="red", size="1", margin_top="12px"),
                rx.fragment(),
            ),
            rx.hstack(
                rx.button("Cancel", variant="outline", on_click=T.cancel),
                rx.button(
                    rx.cond((T.kind == "change") | (T.rows.length() == 0), "Save", "Save time"),
                    color_scheme=rx.cond(T.kind == "change", "green", "accent"),
                    on_click=T.save,
                    disabled=~T.can_save,
                    loading=T.saving,
                ),
                justify="end",
                spacing="3",
                margin_top="16px",
            ),
            max_width="min(480px, calc(100vw - 32px))",
        ),
        open=T.open,
        on_open_change=T.set_open,
    )


def confirm_updated_dialog() -> rx.Component:
    """"Mark as Updated?" for an Analysis only client (no time popup for
    them): the same small confirmation on every page."""
    from ..states.item_time import ConfirmUpdatedState as C

    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title("Mark as Updated?"),
            rx.dialog.description(C.question, size="2", color="var(--gray-11)"),
            rx.cond(
                C.error != "",
                rx.callout(C.error, icon="triangle_alert", color_scheme="red", size="1", margin_top="12px"),
                rx.fragment(),
            ),
            rx.hstack(
                rx.button("Cancel", variant="outline", on_click=C.cancel),
                rx.button("Mark as Updated", color_scheme="green", on_click=C.confirm, loading=C.saving),
                justify="end",
                spacing="3",
                margin_top="16px",
            ),
            max_width="min(420px, calc(100vw - 32px))",
        ),
        open=C.open,
        on_open_change=C.set_open,
    )
