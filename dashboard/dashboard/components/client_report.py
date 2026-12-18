"""The client page's "Report" section (before "Recent related CVEs"):
the Reports page's client based report for this one client. The same
components (pages/reports_page.py, given ClientReportState) and the same
API: dates and presets, "Filter on", status filters, factors, charts,
the Columns chooser, Run report, Export PDF / Excel. Collapsed by
default; every role can use it, read-only. "Open in Reports" opens the
Reports page with this client ticked."""

import reflex as rx

from ..pages.reports_page import actions, chart_choices, choose_dates, factors, result, status_filters
from ..states.client_detail import ClientDetailState as C
from ..states.reports import ClientReportState as S


def client_report_section() -> rx.Component:
    header = rx.hstack(
        rx.button(
            rx.icon(rx.cond(S.expanded, "chevron-down", "chevron-right"), size=18),
            rx.heading("Report", size="4"),
            variant="ghost",
            color_scheme="gray",
            on_click=S.toggle(C.client_number, C.name),
            aria_expanded=S.expanded,
            aria_label="Report for this client",
            padding_left="0",
        ),
        rx.spacer(),
        rx.link(
            rx.hstack(rx.icon("external-link", size=14), rx.text("Open in Reports", size="2"), spacing="1",
                      align="center"),
            href="/reports?base=client&client=" + C.client_number.to(str),
        ),
        width="100%",
        align="center",
    )
    body = rx.vstack(
        rx.text("The Reports page's client based report, for ", rx.text.span(C.name, weight="medium"),
                " only: the same numbers, PDF and Excel. Reports only read data.", size="2",
                color="var(--gray-11)"),
        rx.card(choose_dates(S), width="100%"),
        factors(S),
        chart_choices(S),
        status_filters(S),
        actions(S),
        rx.cond(S.error != "", rx.callout(S.error, icon="triangle_alert", color_scheme="red", width="100%"),
                rx.fragment()),
        rx.cond(S.has_report, result(S), rx.fragment()),
        spacing="4",
        width="100%",
        align="start",
    )
    return rx.card(
        rx.vstack(header, rx.cond(S.expanded, body, rx.fragment()), spacing="3", width="100%"),
        width="100%",
    )
