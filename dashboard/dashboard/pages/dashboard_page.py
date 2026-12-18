import reflex as rx

from ..components.list_box import scroll_box
from ..components.patch_status import (
    bar as patch_bar,
    status_tag as patch_status_tag,
    text_color as patch_text_color,
)
from ..components.sidebar import sidebar
from ..components.status_select import list_status, list_status_dialog, list_status_error, status_dropdown
from ..states.account import AccountState
from ..states.dashboard_state import DashboardState, RECENT_DAYS, RECENT_DETECTED_DAYS, TO_CHECK_ROWS
from ..states.patch_schedule import PatchFeatureState, PatchWeekState


def metric_card(
    title: str,
    value,
    subtitle: str,
    href: str | None = None,
) -> rx.Component:
    """A number with a title. With href the whole card is a link to the
    advisories it counts, and looks clickable (pointer, hover)."""
    card = rx.card(
        rx.vstack(
            rx.hstack(
                rx.text(
                    title,
                    size="2",
                    color="var(--gray-10)",
                ),
                rx.spacer(),
                (
                    rx.icon(
                        "arrow-right",
                        size=16,
                        color="var(--gray-10)",
                    )
                    if href is not None
                    else rx.fragment()
                ),
                width="100%",
                align="center",
            ),
            rx.heading(
                value,
                size="7",
            ),
            rx.text(
                subtitle,
                size="2",
                color="var(--gray-9)",
            ),
            align="start",
            spacing="2",
        ),
        width="100%",
        height="100%",
        **(
            {
                "cursor": "pointer",
                "_hover": {
                    "background": "var(--gray-3)",
                    "box_shadow": "0 0 0 1px var(--accent-8)",
                },
            }
            if href is not None
            else {}
        ),
    )

    if href is None:
        return card

    return rx.link(
        card,
        href=href,
        color="inherit",
        text_decoration="none",
        width="100%",
        aria_label=title,
    )


# The Advisories page filtered to exactly a card's advisories, so its
# total is the card's count: "Detected today" + "Monitoring products",
# and the "Priority queue" filter.
TODAY_HREF = "/advisories?detected=today&monitored=1"
# "Last 7 days": the Advisories page with "Detected in the last 7 days"
# + "Monitoring products", so its total is the card's.
WEEK_HREF = f"/advisories?detected_days={RECENT_DETECTED_DAYS}&monitored=1"
# The Workflow page filtered to exactly a card's items, so its count is
# the card's number.
IN_REVIEW_HREF = "/workflow?status=REVIEWING"
SCHEDULED_HREF = "/workflow?status=SCHEDULED"
# The Products page showing the monitored products (as many as the card).
MONITORED_HREF = "/products?show=monitoring"
# "To check": New, with at least one potentially affected client,
# monitoring off (the page's switch is off unless the URL sets it), newest
# detected first -- the card's own query (dashboard_state.TO_CHECK_PARAMS).
TO_CHECK_HREF = "/advisories?potential_clients=1&status=NEW&sort=detected_at"
# Work in progress, all employees: open items someone is on.
WORK_HREF = "/workflow?employee=assigned&status=open"
# The Advisories page with the "Last 30 days" preset: published OR updated
# in the last RECENT_DAYS days, counted by the API the same way as the card.
RECENT_HREF = f"/advisories?last_days={RECENT_DAYS}"

# Patch scheduling (trial): the Calendar's week view.
CALENDAR_HREF = "/calendar?view=week"
# Patches this week: shown only while the Calendar trial is on.
PATCHES_SHOWN = PatchFeatureState.enabled & PatchWeekState.shown

# Labels on the right of a card row: one column, the same width in both
# cards, so they line up.
LABEL_COLUMN_WIDTH = "128px"


def card_row(
    advisory,
) -> rx.Component:
    """One advisory in Today's CVEs or the Priority Queue -- the same
    layout in both: vendor + advisory ID / title (at most 2 lines) /
    CVEs + CVSS on the left, the labels in one column on the right.
    Opens the advisory's detail page."""
    return rx.link(
        rx.hstack(
            rx.vstack(
                rx.hstack(
                    rx.badge(
                        advisory["vendor"],
                        variant="soft",
                    ),
                    rx.text(
                        advisory["advisory_id"],
                        size="2",
                        weight="medium",
                        white_space="nowrap",
                        overflow="hidden",
                        text_overflow="ellipsis",
                    ),
                    spacing="2",
                    align="center",
                    width="100%",
                    min_width="0",
                ),

                # Long titles: 2 lines, then "…"; the full title on hover.
                rx.text(
                    advisory["title"],
                    size="3",
                    weight="medium",
                    custom_attrs={"title": advisory["title"]},
                    style={
                        "display": "-webkit-box",
                        "WebkitLineClamp": "2",
                        "WebkitBoxOrient": "vertical",
                        "overflow": "hidden",
                    },
                ),

                rx.text(
                    advisory["details"],
                    size="2",
                    color="var(--gray-9)",
                    white_space="nowrap",
                    overflow="hidden",
                    text_overflow="ellipsis",
                    max_width="100%",
                ),

                align="start",
                spacing="1",
                flex="1",
                min_width="0",
            ),

            rx.vstack(
                rx.cond(
                    advisory["label"] != "",
                    rx.badge(
                        advisory["label"],
                        variant="outline",
                        color_scheme=rx.cond(
                            advisory["label"] == "New",
                            "green",
                            "blue",
                        ),
                    ),
                ),
                # Today's CVEs: when our system detected the change.
                rx.cond(
                    advisory["detected"] != "",
                    rx.text(
                        "Detected: ",
                        advisory["detected"],
                        size="1",
                        color="var(--gray-9)",
                        white_space="nowrap",
                    ),
                ),
                rx.badge(
                    advisory["severity"],
                    variant="soft",
                ),
                # The advisory's workflow status, prefixed so it isn't read
                # as the New / Updated detection label above it; CVE users
                # change it here (components/status_select.py).
                list_status(
                    advisory,
                    DashboardState,
                    rx.badge(
                        "Status: ",
                        advisory["status"],
                        variant="surface",
                        color_scheme="gray",
                    ),
                ),
                align="end",
                spacing="1",
                width=LABEL_COLUMN_WIDTH,
                flex_shrink="0",
            ),

            rx.icon(
                "chevron-right",
                size=16,
                color="var(--gray-9)",
                flex_shrink="0",
            ),

            width="100%",
            align="center",
            spacing="3",
            padding="12px",
            border_radius="8px",
            _hover={
                "background": "var(--gray-3)",
            },
        ),

        href=advisory["href"],
        color="inherit",
        text_decoration="none",
        width="100%",
    )


def advisory_card(
    title: str,
    total,
    subtitle: str,
    rows,
    href: str,
    empty_text: str,
) -> rx.Component:
    """Today's CVEs / Priority Queue: the count in the title, at most 3
    rows, and "Show all" in the same place and style in both."""
    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.vstack(
                    rx.heading(
                        title,
                        " (",
                        total,
                        ")",
                        size="5",
                    ),
                    rx.text(
                        subtitle,
                        size="2",
                        color="var(--gray-9)",
                    ),
                    align="start",
                    spacing="1",
                ),
                rx.spacer(),
                rx.link(
                    rx.hstack(
                        rx.text("Show all", size="2", weight="medium"),
                        rx.icon("arrow-right", size=14),
                        spacing="1",
                        align="center",
                    ),
                    href=href,
                    white_space="nowrap",
                ),
                width="100%",
                align="start",
            ),

            rx.cond(
                total == 0,
                rx.text(
                    empty_text,
                    size="2",
                    color="var(--gray-9)",
                    padding="12px",
                ),
                rx.vstack(
                    rx.foreach(rows, card_row),
                    spacing="1",
                    width="100%",
                ),
            ),

            align="start",
            spacing="3",
            width="100%",
        ),

        width="100%",
        height="100%",
    )


def reports_card() -> rx.Component:
    """Reports (right column, last row; where Saved Searches was, which
    stay on the Advisories page): two big buttons open the Reports page
    with that base already chosen."""

    def big_button(label: str, hint: str, icon: str, href: str) -> rx.Component:
        return rx.link(
            rx.button(
                rx.icon(icon, size=22, aria_hidden="true"),
                rx.vstack(
                    rx.text(label, size="3", weight="bold"),
                    rx.text(hint, size="1", weight="regular", color="var(--gray-11)", white_space="normal"),
                    spacing="1",
                    align="start",
                ),
                variant="surface",
                size="4",
                height="auto",
                min_height="96px",
                width="100%",
                justify_content="start",
                gap="12px",
                padding="16px",
                text_align="left",
                cursor="pointer",
            ),
            href=href,
            underline="none",
            width="100%",
        )

    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.heading("Reports", size="5"),
                rx.spacer(),
                rx.text("Tables, charts, PDF and Excel", size="2", color="var(--gray-9)"),
                width="100%",
                align="center",
            ),
            rx.grid(
                big_button("Client based report", "One, several or all clients", "users",
                           "/reports?base=client"),
                big_button("Vendor based report", "One, several or all vendors", "building-2",
                           "/reports?base=vendor"),
                columns=rx.breakpoints(initial="1", sm="2"),
                spacing="3",
                width="100%",
            ),
            align="start",
            spacing="3",
            width="100%",
        ),
        width="100%",
        # As tall as the card beside it.
        height="100%",
    )


def dashboard_content() -> rx.Component:
    return rx.box(
        rx.vstack(

            # Header
            rx.hstack(
                rx.box(
                    rx.heading(
                        "Security Dashboard",
                        size="7",
                    ),
                    rx.text(
                        (
                            "Monitor security advisories, "
                            "CVEs and affected products."
                        ),
                        color="var(--gray-9)",
                        size="3",
                    ),
                ),

                rx.spacer(),

                # The user guide, for every role.
                rx.link(
                    rx.button(
                        rx.icon("circle-help", size=16),
                        "Guide",
                        variant="outline",
                        size="2",
                    ),
                    href="/guide",
                    title="Open the user guide",
                    aria_label="Open the user guide",
                ),

                width="100%",
                align="center",
            ),

            list_status_error(DashboardState),

            # Metrics
            rx.grid(
                metric_card(
                    f"Advisories (last {RECENT_DAYS} days)",
                    DashboardState.recent_advisories,
                    "Published or updated",
                    href=RECENT_HREF,
                ),
                metric_card(
                    "In review",
                    DashboardState.in_review,
                    "Client items being reviewed",
                    href=IN_REVIEW_HREF,
                ),
                metric_card(
                    "Scheduled",
                    DashboardState.scheduled,
                    "Client updates scheduled",
                    href=SCHEDULED_HREF,
                ),
                metric_card(
                    "Applicable",
                    DashboardState.applicable_advisories,
                    "Waiting for client updates",
                ),
                metric_card(
                    "Monitoring Products",
                    DashboardState.monitored_products,
                    "Across all vendors",
                    href=MONITORED_HREF,
                ),
                # Five cards; fewer per row on narrow screens.
                columns=rx.breakpoints(initial="2", md="3", lg="5"),
                spacing="4",
                width="100%",
            ),


            # Main content area. Wide, in rows of two as tall as each
            # other: Today's CVEs | Work in progress, Last 7 days | To
            # check, Patches this week | Reports. Patches this week
            # only while the Calendar trial is on; otherwise Reports
            # takes its place on the left. Narrow: one column, in that
            # order (left before right).
            rx.grid(
                rx.box(
                    advisory_card(
                        "Today's CVEs",
                        DashboardState.today_total,
                        "Monitoring products · new or updated today",
                        DashboardState.today_cves,
                        TODAY_HREF,
                        "No new or updated CVEs for monitored products today.",
                    ),
                    grid_area="today",
                    height="100%",
                ),
                rx.box(work_card(), grid_area="work", height="100%"),
                rx.box(
                    advisory_card(
                        f"Last {RECENT_DETECTED_DAYS} days",
                        DashboardState.week_total,
                        "Monitoring products · new or updated, today included",
                        DashboardState.week_cves,
                        WEEK_HREF,
                        f"No new or updated CVEs for monitored products in the last {RECENT_DETECTED_DAYS} days.",
                    ),
                    grid_area="week",
                    height="100%",
                ),
                rx.box(to_check_card(), grid_area="check", height="100%"),
                rx.cond(
                    PATCHES_SHOWN,
                    rx.box(patches_week_card(), grid_area="patches", height="100%"),
                ),
                rx.box(
                    reports_card(),
                    grid_area=rx.cond(PATCHES_SHOWN, "reports", "patches"),
                    height="100%",
                ),

                # minmax(0, ...): a long row can't widen its column past
                # the page (the rows cut their text with "…" instead).
                grid_template_columns=rx.breakpoints(
                    initial="minmax(0, 1fr)",
                    lg="minmax(0, 1fr) minmax(0, 1fr)",
                ),
                grid_template_areas=rx.breakpoints(
                    initial='"today" "work" "week" "check" "patches" "reports"',
                    lg='"today work" "week check" "patches reports"',
                ),
                spacing="4",
                width="100%",
                # Both cards of a row as tall as the taller one.
                align_items="stretch",
            ),
            list_status_dialog(DashboardState),

            spacing="6",
            align="start",
            width="100%",
        ),

        class_name="app-content",
        padding="32px",
        box_sizing="border-box",
        min_height="100vh",
    )



def work_row(item) -> rx.Component:
    """One item someone is on: who, advisory, client and its status
    (Reviewing / Scheduled -- which also tells the stage; the Workflow page
    and My Workspace show the stage); opens the advisory."""
    return rx.link(
        rx.hstack(
            rx.vstack(
                rx.text(item["current_name"], size="1", weight="medium", color="var(--accent-11)"),
                rx.text(item["vendor_advisory_id"], " · ", item["client_name"],
                        weight="medium", size="2"),
                rx.text(item["title"], size="1", color="var(--gray-10)",
                        overflow="hidden", text_overflow="ellipsis", white_space="nowrap",
                        max_width="420px"),
                spacing="0",
                align="start",
                min_width="0",
            ),
            rx.spacer(),
            rx.badge(item["status_label"], variant="soft",
                     color_scheme=rx.match(item["status_label"], ("Scheduled", "blue"),
                                           ("Reviewing", "violet"), "gray")),
            align="center",
            width="100%",
            padding="8px 10px",
            border_radius="6px",
            _hover={"background": "var(--gray-3)"},
        ),
        href=item["advisory_href"],
        color="inherit",
        text_decoration="none",
        width="100%",
    )


def to_check_row(item) -> rx.Component:
    """One advisory waiting for a decision: vendor + ID, title, CVSS /
    severity, how many clients could be affected (a count, no names) and
    when it was detected. Opens the advisory."""
    return rx.link(
        rx.hstack(
            rx.vstack(
                rx.hstack(
                    rx.badge(item["vendor"], variant="soft"),
                    rx.text(item["advisory_id"], size="2", weight="medium", white_space="nowrap",
                            overflow="hidden", text_overflow="ellipsis"),
                    spacing="2",
                    align="center",
                    width="100%",
                    min_width="0",
                ),
                rx.text(item["title"], size="2", custom_attrs={"title": item["title"]},
                        overflow="hidden", text_overflow="ellipsis", white_space="nowrap", max_width="100%"),
                rx.text(item["cvss"], " · ", item["severity"], " · Detected: ", item["detected"],
                        size="1", color="var(--gray-9)", white_space="nowrap", overflow="hidden",
                        text_overflow="ellipsis", max_width="100%"),
                spacing="1",
                align="start",
                flex="1",
                min_width="0",
            ),
            rx.vstack(
                rx.badge(item["clients"], variant="soft", color_scheme="orange"),
                # CVE users: decide here; a row no longer New leaves the card.
                rx.cond(
                    AccountState.read_only,
                    rx.fragment(),
                    status_dropdown(item, DashboardState),
                ),
                align="end",
                spacing="1",
                flex_shrink="0",
            ),
            align="center",
            width="100%",
            spacing="3",
            padding="8px 10px",
            border_radius="6px",
            _hover={"background": "var(--gray-3)"},
        ),
        href=item["href"],
        color="inherit",
        text_decoration="none",
        width="100%",
    )


TO_CHECK_ROW_PX = 72
# About TO_CHECK_ROWS rows, then the box scrolls.
TO_CHECK_BOX_HEIGHT = f"{TO_CHECK_ROWS * TO_CHECK_ROW_PX}px"


def to_check_card() -> rx.Component:
    """To check: New advisories that at least one client could be
    affected by (a client has the vendor; monitoring not needed), newest
    detected first, in a box that scrolls; "Show all" opens the
    Advisories page with exactly these."""
    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.vstack(
                    rx.heading("To check (", DashboardState.to_check_total, ")", size="5"),
                    rx.text("New · at least one potentially affected client", size="2", color="var(--gray-9)"),
                    align="start",
                    spacing="1",
                ),
                rx.spacer(),
                rx.link(
                    rx.hstack(
                        rx.text("Show all", size="2", weight="medium"),
                        rx.icon("arrow-right", size=14),
                        spacing="1",
                        align="center",
                    ),
                    href=TO_CHECK_HREF,
                    white_space="nowrap",
                ),
                width="100%",
                align="start",
            ),
            rx.cond(
                DashboardState.to_check_total == 0,
                rx.text("Nothing waiting for a decision.", size="2", color="var(--gray-9)", padding="12px"),
                scroll_box(
                    rx.vstack(rx.foreach(DashboardState.to_check_items, to_check_row), spacing="1", width="100%"),
                    expanded=False,
                    height=TO_CHECK_BOX_HEIGHT,
                ),
            ),
            align="start",
            spacing="3",
            width="100%",
        ),
        width="100%",
        height="100%",
    )


# Work in progress: about this many rows (WORK_ROW_PX each), then the box
# scrolls; fewer rows, a shorter box.
WORK_ROWS_VISIBLE = 5
WORK_ROW_PX = 64
WORK_BOX_HEIGHT = f"{WORK_ROWS_VISIBLE * WORK_ROW_PX}px"


def work_card() -> rx.Component:
    """Work in progress, all employees: the open items someone is on
    (current stage), newest assignments first, in a box that scrolls;
    "Show all" opens the Workflow page with exactly these (All employees
    (assigned), Open)."""
    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.vstack(
                    rx.heading("Work in progress (", DashboardState.work_total, ")", size="5"),
                    rx.text("All employees · open items someone is on", size="2", color="var(--gray-9)"),
                    align="start",
                    spacing="1",
                ),
                rx.spacer(),
                rx.link(
                    rx.hstack(
                        rx.text("Show all", size="2", weight="medium"),
                        rx.icon("arrow-right", size=14),
                        spacing="1",
                        align="center",
                    ),
                    href=WORK_HREF,
                    white_space="nowrap",
                ),
                width="100%",
                align="start",
            ),
            rx.cond(
                DashboardState.work_total == 0,
                rx.text("Nobody is assigned to open work right now.", size="2", color="var(--gray-9)", padding="12px"),
                # About WORK_ROWS_VISIBLE rows, then it scrolls inside its box.
                scroll_box(
                    rx.vstack(rx.foreach(DashboardState.work_items, work_row), spacing="1", width="100%"),
                    expanded=False,
                    height=WORK_BOX_HEIGHT,
                ),
            ),
            align="start",
            spacing="3",
            width="100%",
        ),
        width="100%",
        height="100%",
    )


def patch_row(item) -> rx.Component:
    """One planned patch: when, client, advisory, who installs it, and
    its status in the Calendar's colours (Scheduled blue, Updated green
    with a check mark, Overdue red; icon + label too). Opens the
    advisory."""
    return rx.link(
        rx.hstack(
            rx.vstack(
                rx.text(item["when"], size="2", weight="medium", color=patch_text_color(item["kind"])),
                rx.text(item["client"], " · ", item["advisory_ref"], size="2",
                        overflow="hidden", text_overflow="ellipsis", white_space="nowrap", max_width="100%"),
                spacing="0",
                align="start",
                flex="1",
                min_width="0",
            ),
            patch_status_tag(item["kind"]),
            rx.text(item["assignee"], size="1", color="var(--gray-11)", white_space="nowrap", flex_shrink="0"),
            align="center",
            width="100%",
            spacing="3",
            padding="8px 10px",
            border_radius="6px",
            border_left=patch_bar(item["kind"]),
            _hover={"background": "var(--gray-3)"},
        ),
        href=item["href"],
        color="inherit",
        text_decoration="none",
        width="100%",
    )


def patches_week_card() -> rx.Component:
    """Patch scheduling (trial): planned patches this week (Monday to
    Sunday), with every overdue one counted under the title; about
    WORK_ROWS_VISIBLE rows in a box that scrolls; "Show all" opens the
    Calendar. Shown only while the trial is on (see dashboard_content)."""
    return rx.card(
        rx.vstack(
            rx.hstack(
                rx.vstack(
                    rx.heading("Patches this week (", PatchWeekState.count, ")", size="5"),
                    rx.cond(
                        PatchWeekState.overdue > 0,
                        rx.text(PatchWeekState.overdue, " overdue", size="2", weight="bold",
                                color="var(--red-11)"),
                        rx.text("Monday to Sunday · none overdue", size="2", color="var(--gray-9)"),
                    ),
                    align="start",
                    spacing="1",
                ),
                rx.spacer(),
                rx.link(
                    rx.hstack(
                        rx.text("Show all", size="2", weight="medium"),
                        rx.icon("arrow-right", size=14),
                        spacing="1",
                        align="center",
                    ),
                    href=CALENDAR_HREF,
                    white_space="nowrap",
                ),
                width="100%",
                align="start",
            ),
            rx.cond(
                PatchWeekState.count == 0,
                rx.text("No patches planned this week.", size="2", color="var(--gray-9)", padding="12px"),
                scroll_box(
                    rx.vstack(rx.foreach(PatchWeekState.items, patch_row), spacing="1", width="100%"),
                    expanded=False,
                    height=WORK_BOX_HEIGHT,
                ),
            ),
            align="start",
            spacing="3",
            width="100%",
        ),
        width="100%",
        height="100%",
    )


def index() -> rx.Component:
    return rx.box(
        sidebar(),
        dashboard_content(),
        width="100%",
    )
