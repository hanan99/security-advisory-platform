"""Calendar (patch scheduling TRIAL, states/patch_schedule.py): planned
patches by month, week or day, coloured by status with an icon and a
legend (components/patch_status.py): Scheduled blue, Updated green with
a check mark, Overdue red. Clicking one opens its details with notes.
Everyone can look; only CVE users add notes, change the date or cancel
the schedule.

Week and day views are a time grid like Outlook's: the hours on the
left, each slot's event at its real time and height, "whole day" events
in a row above the hours. Overlapping events sit side by side, sharing
the width equally; more than 4: the first 3 and "+N more" (the list of
all of them). The page scrolls sideways on small screens."""

import reflex as rx

from ..components.patch_status import background, bar, border, legend, status_icon, status_tag, text_color
from ..components.permissions import editable
from ..components.schedule_dialog import schedule_dialog
from ..components.time_dialog import confirm_updated_dialog, time_dialog
from ..components.version_note import version_note_dialog
from ..components.sidebar import sidebar
from ..constants import VENDORS
from ..states.patch_schedule import (
    ALL, WEEKDAYS, CalendarState as C, CancelScheduleState as K, PatchFeatureState,
)
from ..states.work import UsersState


def _chip(event) -> rx.Component:
    """Month view: icon + time, client, advisory, in the status colour;
    the hover text starts with the status."""
    return rx.flex(
        status_icon(event["kind"]),
        rx.text(event["chip"], size="1", overflow="hidden", text_overflow="ellipsis", white_space="nowrap"),
        on_click=C.open_detail(event["advisory_id"], event["client_id"]),
        title=event["line"],
        aria_label=event["line"],
        align="center",
        gap="4px",
        padding="1px 6px",
        border_radius="4px",
        cursor="pointer",
        background=background(event["kind"]),
        border=border(event["kind"]),
        color=text_color(event["kind"]),
        width="100%",
        min_width="0",
    )


def _event_card(event, on_click=None) -> rx.Component:
    return rx.box(
        rx.flex(
            rx.text(event["time_label"], size="1", weight="bold"),
            status_tag(event["kind"]),
            justify="between",
            align="center",
            gap="4px",
            wrap="wrap",
        ),
        rx.text(event["client"], size="2", weight="medium"),
        rx.text(event["advisory"], " · ", event["cves"], size="1", overflow_wrap="anywhere"),
        rx.text(rx.cond(event["assignee"] != "", event["assignee"], "Scheduled not assigned"),
                size="1", color="var(--gray-11)"),
        on_click=on_click if on_click is not None else C.open_detail(event["advisory_id"], event["client_id"]),
        padding="6px 8px",
        border_radius="6px",
        cursor="pointer",
        border_left=bar(event["kind"]),
        background=background(event["kind"]),
        width="100%",
    )


def month_view() -> rx.Component:
    def cell(day):
        return rx.vstack(
            rx.text(day["label"], size="1", weight=rx.cond(day["today"], "bold", "regular"),
                    color=rx.cond(day["today"], "var(--accent-11)", "inherit"),
                    on_click=C.open_day(day["iso"]), cursor="pointer"),
            rx.foreach(day["events"], _chip),
            rx.cond(
                day["more"] > 0,
                rx.link(f"+", day["more"].to_string(), " more", size="1", on_click=C.open_day(day["iso"]),
                        cursor="pointer"),
                rx.fragment(),
            ),
            spacing="1",
            align="start",
            min_height="96px",
            padding="4px",
            border="1px solid var(--gray-4)",
            border_radius="4px",
            background=rx.cond(day["today"], "var(--accent-2)", "transparent"),
            opacity=rx.cond(day["in_month"], "1", "0.5"),
            min_width="0",
        )

    return rx.box(
        rx.grid(
            *[rx.text(name, size="1", color="var(--gray-10)", text_align="center") for name in WEEKDAYS],
            rx.foreach(C.month_days, cell),
            columns="7",
            spacing="1",
            min_width="700px",
        ),
        overflow_x="auto",
        width="100%",
    )


# Time grid (week and day views) -----------------------------------------

TIME_COL = "56px"
ALL_DAY_PX = "30px"


def _more_button(block, iso) -> rx.Component:
    """"+N more": opens the list of every event in that time block."""
    return rx.button(
        "+", block["more"].to_string(), " more",
        on_click=C.open_more(iso, block["more_start"], block["more_end"]),
        aria_label=block["line"],
        title="Show all of them",
        variant="soft",
        color_scheme="gray",
        high_contrast=True,
        size="1",
        position="absolute",
        top=block["top"],
        height=rx.cond(block["more_start"] < 0, "26px", block["height"]),
        left=block["left"],
        width=block["width"],
        padding="2px",
        white_space="normal",
        cursor="pointer",
    )


def _grid_event(block, all_day: bool = False) -> rx.Component:
    """An event in the grid: icon + time, client, advisory (fewer lines
    when narrow); the hover text says everything, status first."""
    one_line = dict(size="1", overflow="hidden", text_overflow="ellipsis", white_space="nowrap", min_width="0")
    if all_day:
        content = [rx.flex(status_icon(block["kind"]), rx.text(block["client"], " · ", block["advisory"], **one_line),
                           align="center", gap="4px", min_width="0")]
    else:
        content = [
            rx.flex(status_icon(block["kind"]),
                    rx.text(rx.cond(block["compact"], block["client"], block["time"]),
                            weight=rx.cond(block["compact"], "medium", "bold"), **one_line),
                    align="center", gap="4px", min_width="0"),
            rx.cond(
                block["compact"],
                rx.text(block["advisory"], **one_line),
                rx.fragment(rx.text(block["client"], weight="medium", **one_line), rx.text(block["advisory"], **one_line)),
            ),
        ]
    return rx.box(
        *content,
        on_click=C.open_detail(block["advisory_id"], block["client_id"]),
        title=block["line"],
        aria_label=block["line"],
        position="absolute",
        top=block["top"],
        height="26px" if all_day else block["height"],
        left=block["left"],
        width=block["width"],
        overflow="hidden",
        padding="2px 6px",
        border_radius="4px",
        border_left=bar(block["kind"]),
        background=background(block["kind"]),
        color=text_color(block["kind"]),
        box_shadow="0 0 0 1px var(--color-background)",
        cursor="pointer",
    )


def _block(block, iso, all_day: bool = False) -> rx.Component:
    return rx.cond(block["more"] > 0, _more_button(block, iso), _grid_event(block, all_day))


def _hour_lines() -> rx.Component:
    return rx.foreach(
        C.grid_hours,
        lambda h: rx.box(position="absolute", top=h["top"], left="0", right="0",
                         border_top="1px solid var(--gray-4)", pointer_events="none"),
    )


def time_grid(columns: str, min_width: str) -> rx.Component:
    """columns: the CSS grid columns (the time column, then the days)."""
    def header(day):
        return rx.text(day["label"], size="2", weight=rx.cond(day["today"], "bold", "medium"),
                       color=rx.cond(day["today"], "var(--accent-11)", "inherit"),
                       on_click=C.open_day(day["iso"]), cursor="pointer", text_align="center",
                       padding="4px", min_width="0")

    def all_day(day):
        return rx.box(rx.foreach(day["all_day"], lambda b: _block(b, day["iso"], all_day=True)),
                      position="relative", height=ALL_DAY_PX, min_width="0",
                      border_left="1px solid var(--gray-4)")

    def column(day):
        return rx.box(
            _hour_lines(),
            rx.foreach(day["blocks"], lambda b: _block(b, day["iso"])),
            position="relative",
            height=C.grid_height,
            min_width="0",
            border_left="1px solid var(--gray-4)",
            background=rx.cond(day["today"], "var(--accent-2)", "transparent"),
        )

    hours = rx.box(
        rx.foreach(
            C.grid_hours,
            lambda h: rx.text(h["label"], size="1", color="var(--gray-10)", position="absolute", top=h["top"],
                              right="6px", transform="translateY(-50%)", line_height="1"),
        ),
        position="relative",
        height=C.grid_height,
    )
    grid = dict(grid_template_columns=columns, display="grid", width="100%")
    return rx.box(
        rx.box(
            rx.box(rx.box(), rx.foreach(C.grid_days, header), **grid,
                   border_bottom="1px solid var(--gray-5)"),
            rx.cond(
                C.has_all_day,
                rx.box(rx.text("Whole day", size="1", color="var(--gray-10)", align_self="center",
                               text_align="right", padding_right="6px", line_height="1.1"),
                       rx.foreach(C.grid_days, all_day), **grid, padding_y="2px",
                       border_bottom="1px solid var(--gray-5)"),
                rx.fragment(),
            ),
            rx.box(hours, rx.foreach(C.grid_days, column), **grid, padding_y="10px"),
            min_width=min_width,
            border="1px solid var(--gray-4)",
            border_radius="4px",
        ),
        overflow_x="auto",
        width="100%",
    )


def week_view() -> rx.Component:
    return time_grid(f"{TIME_COL} repeat(7, minmax(130px, 1fr))", "966px")


def day_view() -> rx.Component:
    return rx.vstack(
        rx.cond(
            C.day_events.length() == 0,
            rx.text("No patches planned this day.", color="var(--gray-10)"),
            rx.fragment(),
        ),
        time_grid(f"{TIME_COL} minmax(240px, 1fr)", "300px"),
        spacing="2",
        width="100%",
        max_width="900px",
    )


def more_dialog() -> rx.Component:
    """The "+N more" list: every event in that time block."""
    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title(C.more_title),
            rx.vstack(
                rx.foreach(C.more_events,
                           lambda e: _event_card(e, on_click=C.open_from_more(e["advisory_id"], e["client_id"]))),
                spacing="2",
                width="100%",
                max_height="60vh",
                overflow_y="auto",
            ),
            rx.hstack(rx.dialog.close(rx.button("Close", variant="outline")), justify="end", margin_top="16px"),
            max_width="min(520px, calc(100vw - 32px))",
        ),
        open=C.more_open,
        on_open_change=C.set_more_open,
    )


def filter_bar() -> rx.Component:
    return rx.flex(
        rx.select.root(
            rx.select.trigger(width="190px", aria_label="Person"),
            rx.select.content(
                rx.select.item("Everyone", value=ALL),
                rx.select.item("Only mine", value="mine"),
                rx.select.item("Scheduled not assigned", value="unassigned"),
                rx.foreach(UsersState.users, lambda u: rx.select.item(u["name"], value=u["id"])),
            ),
            value=C.employee,
            on_change=C.set_employee,
        ),
        rx.select.root(
            rx.select.trigger(width="190px", aria_label="Client"),
            rx.select.content(
                rx.select.item("All clients", value=ALL),
                rx.foreach(C.client_options, lambda c: rx.select.item(c["name"], value=c["id"])),
            ),
            value=C.client,
            on_change=C.set_client,
        ),
        rx.select.root(
            rx.select.trigger(width="160px", aria_label="Vendor"),
            rx.select.content(
                rx.select.item("All vendors", value=ALL),
                *[rx.select.item(v["name"], value=v["api_vendor"]) for v in VENDORS],
            ),
            value=C.vendor,
            on_change=C.set_vendor,
        ),
        rx.select.root(
            rx.select.trigger(width="160px", aria_label="Client status"),
            rx.select.content(
                rx.select.item("All statuses", value=ALL),
                rx.select.item("Scheduled", value="SCHEDULED"),
                rx.select.item("Updated", value="UPDATED"),
                rx.select.item("Overdue", value="OVERDUE"),
            ),
            value=C.status,
            on_change=C.set_status,
        ),
        rx.button("Clear filters", variant="ghost", on_click=C.clear_filters),
        wrap="wrap",
        gap="12px",
        align="center",
        width="100%",
    )


def toolbar() -> rx.Component:
    return rx.flex(
        rx.hstack(
            rx.icon_button(rx.icon("chevron-left"), variant="outline", on_click=C.previous, aria_label="Previous"),
            rx.button("Today", variant="outline", on_click=C.today),
            rx.icon_button(rx.icon("chevron-right"), variant="outline", on_click=C.next, aria_label="Next"),
            rx.heading(C.title, size="5", margin_left="8px"),
            align="center",
        ),
        rx.segmented_control.root(
            rx.segmented_control.item("Month", value="month"),
            rx.segmented_control.item("Week", value="week"),
            rx.segmented_control.item("Day", value="day"),
            value=C.view,
            on_change=C.set_view,
        ),
        justify="between",
        align="center",
        wrap="wrap",
        gap="12px",
        width="100%",
    )


def _field(label: str, value) -> rx.Component:
    return rx.vstack(
        rx.text(label, size="1", color="var(--gray-10)"),
        rx.text(value, size="2", overflow_wrap="anywhere"),
        spacing="0",
        align="start",
    )


def details_panel() -> rx.Component:
    d = C.detail
    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title(d["heading"]),
            rx.vstack(
                status_tag(C.detail_kind, size="2"),
                rx.grid(
                    _field("Client", d["client"]),
                    _field("Advisory", d["advisory"]),
                    _field(d["when_title"], d["when"]),
                    _field("Scheduled for", d["assignee"]),
                    _field("CVEs", d["cves"]),
                    _field("Client status", d["status"]),
                    rx.cond(d["marked_updated"] != "", _field("Marked Updated", d["marked_updated"]),
                            rx.fragment()),
                    rx.cond(d["time_spent"] != "", _field("Time spent", d["time_spent"]), rx.fragment()),
                    columns=rx.breakpoints(initial="1", sm="2"),
                    spacing="3",
                    width="100%",
                ),
                rx.text(d["title"], size="2", color="var(--gray-11)"),
                rx.cond(d["note"] != "", _field("Note", d["note"]), rx.fragment()),
                rx.hstack(
                    rx.link("Open the advisory", href=d["href"]),
                    editable(
                        rx.cond(
                            C.detail_can_change,
                            rx.button("Change date", size="1", variant="outline", on_click=C.change_date),
                            rx.fragment(),
                        )
                    ),
                    # A Scheduled item done: asks for the time spent.
                    editable(
                        rx.cond(
                            C.detail_can_change,
                            rx.button("Mark as Updated", size="1", color_scheme="green", variant="soft",
                                      on_click=C.mark_updated),
                            rx.fragment(),
                        )
                    ),
                    editable(
                        rx.cond(
                            C.detail_can_cancel,
                            rx.button("Cancel schedule", size="1", variant="soft", color_scheme="red",
                                      on_click=K.open_cancel(d["advisory_id"], d["client_id"], "calendar")),
                            rx.fragment(),
                        )
                    ),
                    spacing="4",
                    align="center",
                    wrap="wrap",
                ),
                rx.cond(
                    C.mark_error != "",
                    rx.callout(C.mark_error, icon="triangle_alert", color_scheme="red", size="1"),
                    rx.fragment(),
                ),
                rx.divider(),
                rx.text("Notes", weight="medium"),
                rx.cond(
                    C.detail_notes.length() == 0,
                    rx.text("No notes yet.", size="2", color="var(--gray-10)"),
                    rx.vstack(
                        rx.foreach(
                            C.detail_notes,
                            lambda n: rx.box(
                                rx.text(n["text"], size="2", white_space="pre-wrap"),
                                rx.text(n["author"], " · ", n["when"], size="1", color="var(--gray-10)"),
                                padding="6px 8px",
                                background="var(--gray-2)",
                                border_radius="6px",
                                width="100%",
                            ),
                        ),
                        spacing="2",
                        width="100%",
                    ),
                ),
                editable(
                    rx.vstack(
                        rx.text_area(placeholder="Add a note", value=C.new_note, on_change=C.set_new_note,
                                     width="100%", max_length=2000),
                        rx.cond(C.note_error != "", rx.text(C.note_error, size="1", color="var(--red-11)"),
                                rx.fragment()),
                        rx.button("Add note", size="1", on_click=C.add_note, disabled=C.new_note.strip() == ""),
                        width="100%",
                        align="end",
                        spacing="2",
                    )
                ),
                spacing="3",
                width="100%",
                align="start",
            ),
            rx.hstack(
                rx.dialog.close(rx.button("Close", variant="outline")),
                justify="end",
                margin_top="16px",
            ),
            max_width="min(600px, calc(100vw - 32px))",
        ),
        open=C.detail_open,
        on_open_change=C.set_detail_open,
    )


def calendar_page() -> rx.Component:
    return rx.box(
        sidebar(),
        rx.box(
            rx.cond(
                PatchFeatureState.enabled & C.enabled,
                rx.vstack(
                    rx.box(
                        rx.heading("Calendar", size="7"),
                        rx.text(
                            "Planned patches: the client, the advisory and its CVEs, when, and who it's "
                            "scheduled for. Times are Italian time.",
                            size="2",
                            color="var(--gray-11)",
                        ),
                    ),
                    filter_bar(),
                    toolbar(),
                    legend(),
                    rx.cond(
                        C.error != "",
                        rx.callout(C.error, icon="triangle_alert", color_scheme="red", width="100%"),
                        rx.fragment(),
                    ),
                    rx.cond(
                        C.overdue_count > 0,
                        rx.text(C.overdue_count, " overdue shown", size="2", color="var(--red-11)"),
                        rx.fragment(),
                    ),
                    rx.cond(
                        C.loading,
                        rx.center(rx.spinner(), width="100%", padding="24px"),
                        rx.match(
                            C.view,
                            ("week", week_view()),
                            ("day", day_view()),
                            month_view(),
                        ),
                    ),
                    details_panel(),
                    more_dialog(),
                    schedule_dialog(),
                    time_dialog(),
                    confirm_updated_dialog(),
                    version_note_dialog(),
                    spacing="4",
                    align="start",
                    width="100%",
                ),
                rx.vstack(
                    rx.heading("Not found", size="6"),
                    rx.text("This page doesn't exist.", color="var(--gray-10)"),
                ),
            ),
            class_name="app-content",
            padding="32px",
            box_sizing="border-box",
            min_height="100vh",
        ),
        width="100%",
    )
