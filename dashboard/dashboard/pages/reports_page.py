"""Reports (states/reports.py; the counting is app/services/reports.py):
choose the base (client / vendor), who, the date range and what it
filters on, the factors and the charts; then the tables (they scroll
sideways, columns never squeezed), the charts (pie for shares, bar for
comparisons), and PDF / Excel exports. Every role can use it; nothing
here changes data.

The components take the state (S): the Reports page's (ReportsState,
the default) or the client page's "Report" section's (ClientReportState,
components/client_report.py), one set of components for both."""

import reflex as rx

from ..components.date_field import date_field
from ..components.sidebar import sidebar
from ..states.reports import ADVISORY_STATUSES, CLIENT_STATUSES, PALETTE, PRESETS, ReportsState as R

CHART_HEIGHT = 300
# Chart text and lines in theme tokens (light and dark mode); the marks
# keep their palette colours.
CHART_STYLE = {
    "& .recharts-text": {"fill": "var(--gray-11)"},
    "& .recharts-cartesian-grid line": {"stroke": "var(--gray-5)"},
    "& .recharts-cartesian-axis-line, & .recharts-cartesian-axis-tick-line": {"stroke": "var(--gray-7)"},
    "& .recharts-legend-item-text": {"color": "var(--gray-12) !important"},
}
TOOLTIP_STYLE = {"background": "var(--color-panel-solid)", "border": "1px solid var(--gray-6)",
                 "borderRadius": "6px", "color": "var(--gray-12)", "fontSize": "12px"}


def _section(title: str, *children, **props) -> rx.Component:
    return rx.card(
        rx.vstack(rx.heading(title, size="3"), *children, spacing="3", width="100%", align="start"),
        width="100%",
        **props,
    )


# Choosing -------------------------------------------------------------

def choose_who(S=R) -> rx.Component:
    def row(choice):
        return rx.el.label(
            rx.checkbox(checked=S.selected.contains(choice["id"]), on_change=S.toggle_choice(choice["id"])),
            rx.text(choice["name"], size="2"),
            display="flex",
            align_items="center",
            gap="8px",
            padding="3px 4px",
            cursor="pointer",
        )

    return rx.vstack(
        rx.hstack(
            rx.text(S.selection_label, weight="medium", size="2"),
            rx.spacer(),
            # All: tick every one shown (the search's, if typed); again: untick them.
            rx.button("All", size="1", variant=rx.cond(S.all_shown_ticked, "solid", "outline"),
                      on_click=S.select_all),
            rx.button("None", size="1", variant="outline", on_click=S.select_none),
            width="100%",
            align="center",
        ),
        rx.input(
            rx.input.slot(rx.icon("search", size=14)),
            placeholder=rx.cond(S.base == "client", "Search clients", "Search vendors"),
            value=S.search,
            on_change=S.set_search,
            width="100%",
        ),
        rx.box(
            rx.foreach(S.shown_choices, row),
            max_height="220px",
            overflow_y="auto",
            width="100%",
            border="1px solid var(--gray-5)",
            border_radius="6px",
            padding="4px",
        ),
        rx.text("The report uses exactly the ticked ones. With a search typed, All and None act on the "
                "ones shown.", size="1", color="var(--gray-10)"),
        spacing="2",
        width="100%",
    )


def choose_dates(S=R) -> rx.Component:
    return rx.vstack(
        rx.text("Date range", weight="medium", size="2"),
        rx.select.root(
            rx.select.trigger(aria_label="Date range", width="100%"),
            rx.select.content(*[rx.select.item(label, value=key) for key, label in PRESETS]),
            value=S.preset,
            on_change=S.set_preset,
        ),
        rx.hstack(
            date_field(S.date_from, S.set_date_from, "From", width="150px"),
            rx.text("–"),
            date_field(S.date_to, S.set_date_to, "To", width="150px"),
            align="center",
            wrap="wrap",
        ),
        rx.cond(S.date_error != "", rx.text(S.date_error, size="1", color="var(--red-11)"), rx.fragment()),
        rx.text("Filter on", weight="medium", size="2", margin_top="8px"),
        rx.radio_group.root(
            rx.vstack(
                rx.el.label(rx.radio_group.item(value="published"),
                            rx.text("Advisory published date", size="2"),
                            display="flex", gap="8px", align_items="center", cursor="pointer"),
                rx.text("Advisories published in the range, with all their work, whenever it was done.",
                        size="1", color="var(--gray-10)", padding_left="24px"),
                rx.el.label(rx.radio_group.item(value="work"),
                            rx.text("Date of the work", size="2"),
                            display="flex", gap="8px", align_items="center", cursor="pointer"),
                rx.text("Work done in the range (status changes, times, planned dates), whatever the "
                        "advisory's date.", size="1", color="var(--gray-10)", padding_left="24px"),
                spacing="1",
            ),
            value=S.basis,
            on_change=S.set_basis,
        ),
        spacing="2",
        width="100%",
    )


def factors(S=R) -> rx.Component:
    def group(g):
        return rx.vstack(
            rx.text(g["name"], size="1", weight="bold", color="var(--gray-11)", text_transform="uppercase"),
            rx.foreach(
                g["items"],
                lambda f: rx.el.label(
                    rx.checkbox(checked=S.factors.contains(f["key"]), on_change=S.toggle_factor(f["key"])),
                    rx.text(f["label"], size="2"),
                    display="flex", gap="8px", align_items="center", cursor="pointer",
                ),
            ),
            spacing="1",
            align="start",
            min_width="0",
        )

    return _section(
        "Factors",
        rx.grid(rx.foreach(S.factor_groups, group), columns=rx.breakpoints(initial="1", sm="2", lg="4"),
                spacing="4", width="100%"),
        rx.hstack(
            rx.button("Select all", size="1", variant="ghost", on_click=S.all_factors),
            rx.button("Clear", size="1", variant="ghost", on_click=S.no_factors),
            rx.text("Analysis time: ", S.analysis_label, " per client + advisory with at least one Affected CVE "
                    "(Not affected and Not checked don't count). Remediation time: time spent per client + the "
                    "advisory work time (client based: split equally between the clients Affected for the "
                    "advisory).", size="1", color="var(--gray-10)"),
            align="center",
            wrap="wrap",
        ),
    )


def chart_choices(S=R) -> rx.Component:
    return _section(
        "Charts",
        rx.flex(
            rx.foreach(
                S.chart_options,
                lambda c: rx.el.label(
                    rx.checkbox(checked=S.charts.contains(c["key"]), on_change=S.toggle_chart(c["key"])),
                    rx.match(c["group"],
                             ("pie", rx.icon("chart-pie", size=14, color="var(--gray-10)", aria_hidden="true")),
                             ("combo", rx.icon("chart-column-big", size=14, color="var(--gray-10)",
                                               aria_hidden="true")),
                             rx.icon("chart-column", size=14, color="var(--gray-10)", aria_hidden="true")),
                    rx.text(c["label"], size="2"),
                    display="flex", gap="6px", align_items="center", cursor="pointer",
                ),
            ),
            wrap="wrap",
            gap="10px 20px",
        ),
        rx.text("Pie: shares. Bar: side by side. CVE trend: per vendor one bar per month and a line with the "
                "vendor's total.", size="1", color="var(--gray-10)"),
    )


def status_filters(S=R) -> rx.Component:
    """Nothing ticked in a group = all statuses (no filter)."""
    def group(title: str, hint: str, statuses, chosen, toggle) -> rx.Component:
        return rx.vstack(
            rx.text(title, size="1", weight="bold", color="var(--gray-11)", text_transform="uppercase"),
            rx.flex(
                *[rx.el.label(
                    rx.checkbox(checked=chosen.contains(key), on_change=toggle(key)),
                    rx.text(label, size="2"),
                    display="flex", gap="8px", align_items="center", cursor="pointer",
                ) for key, label in statuses],
                wrap="wrap",
                gap="8px 20px",
            ),
            rx.text(hint, size="1", color="var(--gray-10)"),
            spacing="2",
            align="start",
        )

    return _section(
        "Filter by status",
        rx.grid(
            group("Advisory status", "Only advisories with this workflow status.", ADVISORY_STATUSES,
                  S.advisory_statuses, S.toggle_advisory_status),
            group("Client status (per client CVE)", "Only client CVEs with this status (Not affected: by hand or "
                  "automatic).", CLIENT_STATUSES, S.client_statuses, S.toggle_client_status),
            columns=rx.breakpoints(initial="1", md="2"),
            spacing="5",
            width="100%",
        ),
        rx.hstack(
            rx.text(S.status_summary, size="1", color="var(--gray-11)"),
            rx.button("Clear", size="1", variant="ghost", on_click=S.clear_statuses),
            rx.button("Reset to default", size="1", variant="ghost", on_click=S.reset_statuses),
            align="center",
            wrap="wrap",
        ),
        rx.text("Default: Completed advisories and Updated client CVEs. Nothing ticked in a group = all "
                "statuses. Both groups can be used together.", size="1", color="var(--gray-10)"),
    )


def actions(S=R) -> rx.Component:
    return rx.flex(
        rx.button(rx.icon("play", size=16), "Run report", size="3", on_click=S.run, loading=S.loading,
                  disabled=~S.can_run),
        rx.button(rx.icon("file-text", size=16), "Export PDF", size="3", variant="outline", on_click=S.export_pdf,
                  loading=S.exporting == "pdf", disabled=~S.can_run | (S.exporting != "")),
        rx.button(rx.icon("sheet", size=16), "Export Excel", size="3", variant="outline", on_click=S.export_xlsx,
                  loading=S.exporting == "xlsx", disabled=~S.can_run | (S.exporting != "")),
        rx.cond(S.run_hint == "Select at least one",
                rx.text("Select at least one", size="2", color="var(--amber-11)", weight="medium"),
                rx.fragment()),
        rx.text("Exports are built now and downloaded; nothing is kept on the server.", size="1",
                color="var(--gray-10)"),
        gap="12px",
        align="center",
        wrap="wrap",
    )


# Result ---------------------------------------------------------------

def columns_menu(table, S=R) -> rx.Component:
    """"Columns": a checkbox per column (all but the first, which is always
    shown), in the table's order. Hides at once; exports follow; kept in
    this browser per base."""
    key = table["key"]
    return rx.popover.root(
        rx.popover.trigger(
            rx.button(rx.icon("columns-3", size=14), table["columns_label"], rx.icon("chevron-down", size=14),
                      size="1", variant="surface", color_scheme="gray", aria_label="Columns"),
        ),
        rx.popover.content(
            rx.vstack(
                rx.hstack(
                    rx.text("Columns", weight="medium", size="2"),
                    rx.spacer(),
                    rx.button("Select all", size="1", variant="ghost", on_click=S.show_all_columns(key)),
                    rx.button("Select none", size="1", variant="ghost", on_click=S.hide_all_columns(key)),
                    width="100%",
                    align="center",
                    spacing="3",
                ),
                rx.text(rx.cond(S.base == "client", "Client", "Vendor"), " is always shown.", size="1",
                        color="var(--gray-10)"),
                rx.vstack(
                    rx.foreach(
                        table["choices"],
                        lambda c: rx.el.label(
                            rx.checkbox(checked=c["shown"], on_change=S.toggle_column(key, c["label"])),
                            rx.text(c["label"], size="2"),
                            display="flex", gap="8px", align_items="center", cursor="pointer",
                        ),
                    ),
                    spacing="1",
                    align="start",
                    max_height="min(360px, 55vh)",
                    overflow_y="auto",
                    width="100%",
                ),
                rx.link("Reset to default", size="1", href="#", on_click=S.reset_columns(key).prevent_default),
                spacing="2",
                align="start",
            ),
            min_width="240px",
        ),
    )


def vendor_header(table, label, S=R) -> rx.Component:
    """The detail list's Vendor header (client based): a dropdown with a
    checkbox per vendor in the list, Select all / Unselect all. Unticking
    hides that vendor's rows at once; a filter icon shows while some are
    hidden. Exports follow."""
    return rx.popover.root(
        rx.popover.trigger(
            rx.button(
                label,
                rx.cond(table["filtered"], rx.icon("filter", size=12, aria_label="Some vendors hidden"),
                        rx.fragment()),
                rx.icon("chevron-down", size=12, aria_hidden="true"),
                variant="ghost", color_scheme=rx.cond(table["filtered"], "blue", "gray"), size="1",
                aria_label="Filter vendors", title="Filter vendors",
                style={"fontWeight": "bold", "padding": "0 2px"},
            ),
        ),
        rx.popover.content(
            rx.vstack(
                rx.hstack(
                    rx.text("Vendors", weight="medium", size="2"),
                    rx.spacer(),
                    rx.button("Select all", size="1", variant="ghost", on_click=S.show_all_vendors),
                    rx.button("Unselect all", size="1", variant="ghost", on_click=S.hide_all_vendors),
                    width="100%",
                    align="center",
                    spacing="3",
                ),
                rx.vstack(
                    rx.foreach(
                        table["vendors"],
                        lambda v: rx.el.label(
                            rx.checkbox(checked=v["shown"], on_change=S.toggle_vendor(v["label"])),
                            rx.text(v["label"], size="2"),
                            display="flex", gap="8px", align_items="center", cursor="pointer",
                        ),
                    ),
                    spacing="1",
                    align="start",
                    max_height="min(360px, 55vh)",
                    overflow_y="auto",
                    width="100%",
                ),
                rx.text("Only the detail list (and its PDF / Excel) is filtered.", size="1",
                        color="var(--gray-10)"),
                spacing="2",
                align="start",
            ),
            min_width="240px",
        ),
    )


def result_table(table, S=R) -> rx.Component:
    def cell(value, i):
        return rx.table.cell(
            value,
            text_align=rx.cond(table["numeric"][i], "right", "left"),
            white_space="nowrap",
            max_width="380px",
            overflow="hidden",
            text_overflow="ellipsis",
            title=value,
        )

    return _section(
        table["title"],
        rx.cond(table["note"] != "", rx.text(table["note"], size="1", color="var(--gray-10)"), rx.fragment()),
        rx.cond(table["choosable"], columns_menu(table, S), rx.fragment()),
        rx.cond(
            # Every vendor unticked: the header stays (to tick them again).
            (table["rows"].length() == 0) & ~table["filtered"],
            rx.text("No data in this range.", size="2", color="var(--gray-10)"),
            rx.box(
                rx.table.root(
                    rx.table.header(rx.table.row(rx.foreach(
                        table["columns"],
                        lambda c, i: rx.table.column_header_cell(
                            rx.cond(table["vendor_filter"] & (i == table["vendor_col"]), vendor_header(table, c, S),
                                    c),
                            white_space="nowrap", text_align=rx.cond(table["numeric"][i], "right", "left")),
                    ))),
                    rx.table.body(rx.foreach(table["rows"], lambda row: rx.table.row(rx.foreach(row, cell)))),
                    size="1",
                    variant="ghost",
                    width="max-content",
                    min_width="100%",
                ),
                overflow_x="auto",
                width="100%",
                max_height="70vh",
                overflow_y="auto",
            ),
        ),
    )


def _bars(chart, count: int) -> rx.Component:
    return rx.recharts.bar_chart(
        rx.recharts.cartesian_grid(vertical=False, stroke_dasharray="3 3"),
        rx.recharts.x_axis(data_key="name", interval=0, angle=-30, text_anchor="end", height=70,
                           tick={"fontSize": 11}),
        # Counts: whole-number steps only; hours keep decimals.
        rx.recharts.y_axis(allow_decimals=~chart["integer"], tick={"fontSize": 11}, width=48),
        rx.recharts.graphing_tooltip(content_style=TOOLTIP_STYLE, cursor={"fill": "var(--gray-a3)"}),
        rx.recharts.legend(vertical_align="top", height=28),
        *[rx.recharts.bar(data_key=f"s{i}", name=chart["series"][i], fill=PALETTE[i], radius=[4, 4, 0, 0],
                          max_bar_size=36, is_animation_active=False) for i in range(count)],
        data=chart["data"],
        bar_gap=2,
        width="100%",
        height=CHART_HEIGHT,
    )


def _pie(chart, slice_labels: bool) -> rx.Component:
    """slice_labels: "Fortinet 29%" beside each slice (Total CVEs reported
    per vendor); otherwise the value, as before."""
    labels = (rx.recharts.label_list(data_key="slice", position="outside", offset=12,
                                     style={"fontSize": "11px"}),) if slice_labels else ()
    return rx.recharts.pie_chart(
        rx.recharts.pie(*labels, data=chart["data"], data_key="value", name_key="name", inner_radius="45%",
                        outer_radius="72%" if slice_labels else "80%", stroke="var(--color-panel-solid)",
                        stroke_width=2, is_animation_active=False, label=not slice_labels,
                        label_line=slice_labels or None),
        rx.recharts.graphing_tooltip(content_style=TOOLTIP_STYLE),
        rx.recharts.legend(layout="vertical", align="right", vertical_align="middle"),
        width="100%",
        height=CHART_HEIGHT,
    )


def _combo(chart) -> rx.Component:
    """CVE trend: per vendor one bar per month (each month its colour, the
    legend names them) and a line with the vendor's total."""
    return rx.recharts.composed_chart(
        rx.recharts.cartesian_grid(vertical=False, stroke_dasharray="3 3"),
        rx.recharts.x_axis(data_key="name", interval=0, angle=-30, text_anchor="end", height=70,
                           tick={"fontSize": 11}),
        rx.recharts.y_axis(allow_decimals=False, tick={"fontSize": 11}, width=48),
        rx.recharts.graphing_tooltip(content_style=TOOLTIP_STYLE, cursor={"fill": "var(--gray-a3)"}),
        rx.recharts.legend(vertical_align="top", wrapper_style={"paddingBottom": "8px", "fontSize": "12px"}),
        rx.foreach(chart["bars"], lambda b: rx.recharts.bar(data_key=b["key"], name=b["name"], fill=b["color"],
                                                           radius=[3, 3, 0, 0], max_bar_size=18,
                                                           is_animation_active=False)),
        rx.recharts.line(data_key="total", name=chart["line_name"], type_="linear", stroke="var(--gray-12)",
                         stroke_width=2, dot={"r": 3, "fill": "var(--gray-12)"}, is_animation_active=False),
        data=chart["data"],
        bar_gap=1,
        width="100%",
        height=CHART_HEIGHT + 40,
    )


def result_chart(chart) -> rx.Component:
    pie = rx.cond(chart["slice_labels"], _pie(chart, True), _pie(chart, False))
    bars = rx.match(chart["n"], (1, _bars(chart, 1)), (2, _bars(chart, 2)), _bars(chart, 3))
    graph = rx.match(chart["type"], ("pie", pie), ("combo", _combo(chart)), bars)
    return _section(
        chart["title"],
        rx.cond(
            chart["data"].length() == 0,
            rx.text("No data in this range.", size="2", color="var(--gray-10)"),
            rx.box(
                rx.box(graph,
                       min_width=rx.cond(chart["type"] == "pie", "320px", chart["min_width"]), width="100%"),
                overflow_x="auto",
                width="100%",
                style=CHART_STYLE,
            ),
        ),
    )


def result(S=R) -> rx.Component:
    return rx.vstack(
        rx.card(
            rx.grid(
                rx.foreach(S.meta, lambda m: rx.fragment(
                    rx.text(m["label"], size="2", weight="medium", color="var(--gray-11)"),
                    rx.text(m["value"], size="2", overflow_wrap="anywhere"),
                )),
                grid_template_columns="max-content minmax(0, 1fr)",
                gap="4px 16px",
                width="100%",
            ),
            width="100%",
        ),
        rx.foreach(S.tables, lambda t: result_table(t, S)),
        rx.cond(
            S.chart_views.length() > 0,
            rx.grid(rx.foreach(S.chart_views, result_chart), columns=rx.breakpoints(initial="1", xl="2"),
                    spacing="4", width="100%"),
            rx.fragment(),
        ),
        spacing="4",
        width="100%",
    )


def reports_page() -> rx.Component:
    return rx.box(
        sidebar(),
        rx.box(
            rx.vstack(
                rx.box(
                    rx.heading("Reports", size="7"),
                    rx.text("Summaries of the advisories and the client work, as tables and charts, exported as "
                            "PDF or Excel. Reports only read data.", size="2", color="var(--gray-11)"),
                ),
                rx.segmented_control.root(
                    rx.segmented_control.item(rx.hstack(rx.icon("users", size=16), "Client based",
                                                        align="center"), value="client"),
                    rx.segmented_control.item(rx.hstack(rx.icon("building-2", size=16), "Vendor based",
                                                        align="center"), value="vendor"),
                    value=R.base,
                    on_change=R.set_base,
                    size="3",
                ),
                rx.card(
                    rx.vstack(
                        rx.heading(rx.cond(R.base == "client", "Clients and dates", "Vendors and dates"),
                                   size="3"),
                        rx.grid(choose_who(), choose_dates(), columns=rx.breakpoints(initial="1", md="2"),
                                spacing="5", width="100%"),
                        spacing="3",
                        width="100%",
                    ),
                    width="100%",
                ),
                factors(),
                chart_choices(),
                status_filters(),
                actions(),
                rx.cond(R.error != "", rx.callout(R.error, icon="triangle_alert", color_scheme="red", width="100%"),
                        rx.fragment()),
                rx.cond(R.has_report, result(), rx.fragment()),
                spacing="4",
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
