"""The scheduling dialog (patch scheduling TRIAL,
states/patch_schedule.py): a month calendar with the patches already
planned on the left, the selected day's slots (four 2-hour ones and the
12:30-14:00 Lunch break) and "Whole day" (the four 2-hour ones) on the
right as large tiles (one click selects, another unselects;
calendar on top, slots below on narrow screens). Also the "Cancel
schedule" confirmation."""

import reflex as rx

from ..states.patch_schedule import WEEKDAYS, WHOLE_DAY_LABEL, CancelScheduleState as K, ScheduleDialogState as S


def _day_cell(day) -> rx.Component:
    cell = rx.box(
        rx.text(day["day"], size="2", weight=rx.cond(day["today"], "bold", "regular")),
        rx.cond(
            day["count"] > 0,
            rx.badge(day["count"], size="1", variant="solid", radius="full"),
            rx.box(height="18px"),
        ),
        on_click=S.select_day(day["iso"]),
        text_align="center",
        padding="4px 0",
        border_radius="6px",
        cursor=rx.cond(day["past"], "not-allowed", "pointer"),
        opacity=rx.cond(day["past"], "0.35", rx.cond(day["in_month"], "1", "0.55")),
        background=rx.cond(day["selected"], "var(--accent-4)", "transparent"),
        border=rx.cond(day["today"], "1px solid var(--accent-9)", "1px solid transparent"),
        _hover={"background": rx.cond(day["past"], "transparent", "var(--accent-3)")},
    )
    return rx.cond(
        day["count"] > 0,
        rx.hover_card.root(
            rx.hover_card.trigger(cell),
            rx.hover_card.content(
                rx.vstack(
                    rx.foreach(day["lines"], lambda line: rx.text(line, size="1")),
                    spacing="1",
                    align="start",
                ),
                max_width="360px",
            ),
        ),
        cell,
    )


def month_calendar() -> rx.Component:
    return rx.vstack(
        rx.hstack(
            rx.icon_button(rx.icon("chevron-left"), variant="ghost", on_click=S.prev_month,
                           aria_label="Previous month"),
            rx.text(S.month_label, weight="medium", text_align="center", flex="1"),
            rx.icon_button(rx.icon("chevron-right"), variant="ghost", on_click=S.next_month,
                           aria_label="Next month"),
            width="100%",
            align="center",
        ),
        rx.grid(
            *[rx.text(name, size="1", color="var(--gray-10)", text_align="center") for name in WEEKDAYS],
            rx.foreach(S.days, _day_cell),
            columns="7",
            spacing="1",
            width="100%",
        ),
        rx.text("Numbers: patches already planned that day (hover to see them).", size="1",
                color="var(--gray-10)"),
        width="100%",
        spacing="2",
    )


def _tile(label, selected, past, on_click, warning=None, lines=None, aria_label=None) -> rx.Component:
    """A large slot tile (a real button: keyboard too): highlighted
    while selected; a slot already over (today) is greyed out and
    disabled."""
    return rx.button(
        rx.hstack(
            rx.text(label, size="3", weight=rx.cond(selected, "bold", "medium"), white_space="nowrap"),
            rx.cond(selected, rx.icon("check", size=16), rx.fragment()),
            justify="between",
            align="center",
            width="100%",
        ),
        rx.cond(
            past,
            rx.text("Already over", size="1", color="var(--gray-10)"),
            rx.cond(
                warning != "",
                rx.text(warning, size="1", color="var(--amber-11)", weight="medium"),
                rx.box(height="var(--line-height-1)"),
            ) if warning is not None else rx.fragment(),
        ),
        on_click=on_click,
        disabled=past,
        aria_pressed=rx.cond(selected, "true", "false"),
        aria_label=aria_label if aria_label is not None else label,
        title=lines if lines is not None else "",
        variant=rx.cond(selected, "soft", "outline"),
        color_scheme=rx.cond(selected, "blue", "gray"),
        high_contrast=~selected,
        size="3",
        height="auto",
        padding="12px",
        flex_direction="column",
        align_items="stretch",
        gap="4px",
        text_align="left",
        border=rx.cond(selected, "2px solid var(--accent-9)", "2px solid transparent"),
        cursor=rx.cond(past, "not-allowed", "pointer"),
        width="100%",
    )


def _slot_tile(slot) -> rx.Component:
    """The Lunch break tile spans the row, between the morning and the
    afternoon slots."""
    return rx.box(
        _tile(
            rx.cond(
                slot["lunch"],
                rx.text(slot["name"], " ", rx.text.span(slot["label"], weight="regular", color="var(--gray-11)")),
                slot["label"],
            ),
            slot["selected"], slot["past"], S.toggle_slot(slot["start"]),
            warning=slot["warning"], lines=slot["lines"],
            aria_label=rx.cond(slot["lunch"], slot["name"] + " " + slot["label"], slot["label"]),
        ),
        grid_column=rx.cond(slot["lunch"], "1 / -1", "auto"),
        min_width="0",
    )


def time_slots() -> rx.Component:
    return rx.vstack(
        rx.text(S.selected_day_label, weight="medium"),
        rx.cond(
            S.selected_day == "",
            rx.text("Pick a day on the calendar.", size="2", color="var(--gray-10)"),
            rx.vstack(
                rx.grid(
                    rx.foreach(S.slots, _slot_tile),
                    columns="2",
                    spacing="2",
                    width="100%",
                    id="schedule-slots",
                ),
                _tile(
                    rx.text("Whole day ", rx.text.span(WHOLE_DAY_LABEL, weight="regular", color="var(--gray-11)")),
                    S.whole_day,
                    S.whole_day_past,
                    S.toggle_whole_day,
                    aria_label="Whole day " + WHOLE_DAY_LABEL,
                ),
                rx.text("Click a slot to select it, again to unselect it. One or more.", size="1",
                        color="var(--gray-10)"),
                spacing="2",
                width="100%",
            ),
        ),
        rx.input(
            placeholder="Short note (optional)",
            value=S.note,
            on_change=S.set_note,
            max_length=200,
            width="100%",
        ),
        width="100%",
        spacing="3",
        align="start",
    )


def cancel_schedule_dialog() -> rx.Component:
    return rx.alert_dialog.root(
        rx.alert_dialog.content(
            rx.alert_dialog.title("Cancel schedule"),
            rx.alert_dialog.description(K.question, size="2"),
            rx.text(
                "The planned date is removed and the client goes back to Reviewing. "
                "The item's notes stay.",
                size="2",
                color="var(--gray-10)",
                margin_top="8px",
            ),
            rx.text_area(
                placeholder="Reason (optional, added as a note)",
                value=K.reason,
                on_change=K.set_reason,
                max_length=2000,
                width="100%",
                margin_top="12px",
            ),
            rx.cond(
                K.error != "",
                rx.callout(K.error, icon="triangle_alert", color_scheme="red", size="1", margin_top="12px"),
                rx.fragment(),
            ),
            rx.hstack(
                rx.button("Keep it", variant="outline", on_click=K.keep, disabled=K.saving),
                rx.button("Cancel schedule", color_scheme="red", on_click=K.confirm, loading=K.saving),
                justify="end",
                spacing="3",
                margin_top="16px",
            ),
            max_width="min(480px, calc(100vw - 32px))",
        ),
        open=K.open,
        on_open_change=K.set_open,
    )


def schedule_dialog() -> rx.Component:
    """Put once on every page that can change a client status or a
    planned date (with the "Cancel schedule" confirmation)."""
    return rx.fragment(_schedule_dialog(), cancel_schedule_dialog())


def _schedule_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title(S.heading),
            rx.dialog.description(S.explanation, size="2", color="var(--gray-10)"),
            rx.flex(
                rx.box(month_calendar(), flex="1 1 300px", min_width="260px"),
                rx.box(time_slots(), flex="1 1 320px", min_width="260px"),
                gap="24px",
                wrap="wrap",
                margin_top="12px",
                width="100%",
            ),
            rx.cond(
                S.error != "",
                rx.callout(S.error, icon="triangle_alert", color_scheme="red", size="1", margin_top="12px"),
                rx.fragment(),
            ),
            rx.flex(
                rx.cond(
                    (S.kind == "edit") & S.had_date,
                    rx.button("Cancel schedule", variant="soft", color_scheme="red",
                              on_click=K.open_cancel(S.item_advisory_id, S.item_client_id, S.origin)),
                    rx.box(),
                ),
                rx.hstack(
                    rx.button("Cancel", variant="outline", on_click=S.cancel),
                    rx.button(
                        rx.cond(S.kind == "edit", "Save date", "Schedule"),
                        on_click=S.save,
                        disabled=~S.can_save,
                        loading=S.saving,
                    ),
                    spacing="3",
                ),
                justify="between",
                align="center",
                wrap="wrap",
                gap="12px",
                margin_top="16px",
            ),
            max_width="min(920px, calc(100vw - 32px))",
        ),
        open=S.open,
        on_open_change=S.set_open,
    )


def planned_info(label, overdue, scheduled, on_edit=None, on_cancel=None, *, one_line: bool = False) -> rx.Component:
    """A row's planned date under its status: "Planned 15-10-2026 09:30"
    (red when overdue), or "No date" for a Scheduled item without one.
    on_edit: "Set date" / "Change date" for CVE users (Scheduled items);
    on_cancel: "Cancel schedule" for CVE users (Scheduled items with a
    date). Nothing while the trial is off. one_line (My Workspace): never
    wraps, links included."""
    from ..states.account import AccountState
    from ..states.patch_schedule import PatchFeatureState

    edit = rx.fragment()
    if on_edit is not None:
        edit = rx.cond(
            scheduled & ~AccountState.read_only,
            rx.link(rx.cond(label != "", "Change", "Set date"), size="1", on_click=on_edit, cursor="pointer"),
            rx.fragment(),
        )
    cancel = rx.fragment()
    if on_cancel is not None:
        cancel = rx.cond(
            scheduled & (label != "") & ~AccountState.read_only,
            rx.link("Cancel schedule", size="1", color_scheme="red", on_click=on_cancel, cursor="pointer"),
            rx.fragment(),
        )
    return rx.cond(
        PatchFeatureState.enabled & ((label != "") | scheduled),
        rx.hstack(
            rx.icon("calendar", size=12, color=rx.cond(overdue, "var(--red-11)", "var(--gray-10)")),
            rx.text(
                rx.cond(label != "", label, "No date"),
                size="1",
                color=rx.cond(overdue, "var(--red-11)", "var(--gray-10)"),
                weight=rx.cond(overdue, "bold", "regular"),
                white_space="nowrap",
            ),
            rx.cond(overdue, rx.text("overdue", size="1", color="var(--red-11)"), rx.fragment()),
            edit,
            cancel,
            spacing="1",
            align="center",
            **({"wrap": "nowrap", "white_space": "nowrap"} if one_line else {"wrap": "wrap"}),
        ),
        rx.fragment(),
    )
