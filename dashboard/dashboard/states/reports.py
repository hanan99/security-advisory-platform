"""Reports page (app/services/reports.py does the counting; this only
asks and shows). Every role can run and export a report; nothing here
changes data. An export is built by the API on request and handed to the
browser; nothing is stored.

The base comes from the URL (/reports?base=client|vendor, the
dashboard's two buttons). Dates are kept ISO (the date field shows
dd-mm-yyyy); a preset fills them, typing a date makes it "Custom".

Columns: the summary and detail tables have a "Columns" chooser. The
report comes with every column; unticked ones are hidden here at once
(no new run) and sent with an export (hide_summary / hide_detail), so the
files hold only the ticked columns. The choice is kept in this browser
per base (localStorage "report_hidden_columns", the hidden labels: a
column a later report adds starts ticked); the first column (client /
vendor) is always shown.

Status filter: every form opens with Advisory status Completed and
Client status Updated ticked ("Reset to default" ticks them again,
"Clear" unticks all = every status).

Detail list, client based: the Vendor header opens a checkbox per vendor
in the list (Select all / Unselect all). Unticked vendors' rows are
hidden here at once and sent with an export (hide_vendor), whose detail
list then holds only the ticked vendors. Every vendor ticked again for
each new report; hiding the Vendor column (Columns) sets the filter
aside."""

import json
from datetime import date, datetime, timedelta
from typing import Any, TypedDict
from zoneinfo import ZoneInfo

import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..utils import api_client, iso_date

LOCAL_TZ = ZoneInfo("Europe/Rome")
PRESETS = (("last_30", "Last 30 days"), ("this_month", "This month"), ("last_month", "Last month"),
           ("this_quarter", "This quarter"), ("this_year", "This year"), ("custom", "Custom"))
# Categorical colours in fixed order (the dataviz reference palette,
# validated; the same as the PDF and Excel). A series keeps its slot.
PALETTE = ("#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948")
# CVE trend: one colour per month (as report_export.MONTH_PALETTE).
MONTH_PALETTE = PALETTE + ("#0b8fa3", "#a0612b", "#8a8986", "#b0368f")
# "Filter by status" (app/services/reports.py): API value, label. None
# ticked in a group = all.
ADVISORY_STATUSES = (("NEW", "New"), ("REVIEWING", "Reviewing"), ("APPLICABLE", "Applicable"),
                     ("NOT_APPLICABLE", "Not applicable"), ("COMPLETED", "Completed"))
CLIENT_STATUSES = (("NOT_CHECKED", "Not checked"), ("REVIEWING", "Reviewing"), ("SCHEDULED", "Scheduled"),
                   ("UPDATED", "Updated"), ("NOT_AFFECTED", "Not affected"))
# Ticked when a report form opens (Reports page, the dashboard buttons, the
# client page's Report section) and by "Reset to default"; "Clear" unticks
# all (= every status).
DEFAULT_ADVISORY_STATUSES = ["COMPLETED"]
DEFAULT_CLIENT_STATUSES = ["UPDATED"]
DEFAULT_FACTORS = {
    "client": ["concerned", "statuses", "open_done", "remediation", "analysis", "total"],
    "vendor": ["counts", "severity", "clients", "affected_clients", "not_affected_clients", "updated_clients",
               "remediation", "analysis", "total"],
}
DEFAULT_CHARTS = {
    "client": ["advisories_per_vendor", "time_per_client", "remediation_per_vendor"],
    # Removed charts are never replaced by another default. Of the
    # per-vendor charts (2026-11-19) only Remediation (hours) per vendor.
    "vendor": ["advisories_per_vendor", "remediation_per_vendor"],
}


def preset_range(preset: str, today: date) -> tuple[date, date]:
    """A preset's first and last day (Europe/Rome), today included."""
    if preset == "this_month":
        return today.replace(day=1), today
    if preset == "last_month":
        last = today.replace(day=1) - timedelta(days=1)
        return last.replace(day=1), last
    if preset == "this_quarter":
        return date(today.year, (today.month - 1) // 3 * 3 + 1, 1), today
    if preset == "this_year":
        return date(today.year, 1, 1), today
    return today - timedelta(days=29), today


def hours_label(minutes) -> str:
    # A share of the advisory work time can be a fraction: nearest minute.
    minutes = int(round(minutes or 0))
    hours, rest = divmod(minutes, 60)
    if hours and rest:
        return f"{hours}h {rest}m"
    return f"{hours}h" if hours or not rest else f"{rest}m"


def cell_text(value, kind: str) -> str:
    """As report_export.cell_text (the PDF shows the same)."""
    if kind == "minutes":
        return "" if value is None else hours_label(value)
    if kind == "days":
        return "–" if value is None else f"{value:.1f}"
    if kind == "cvss":
        return "N/A" if value is None else f"{float(value):.1f}"
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value:,}"
    return "" if value is None else str(value)


class Choice(TypedDict):
    id: str
    name: str


class Option(TypedDict):
    key: str
    label: str
    group: str


class OptionGroup(TypedDict):
    name: str
    items: list[Option]


class MetaLine(TypedDict):
    label: str
    value: str


class ColumnChoice(TypedDict):
    label: str
    shown: bool


class ViewTable(TypedDict):
    key: str
    title: str
    note: str
    columns: list[str]
    numeric: list[bool]
    rows: list[list[str]]
    # "Columns" chooser (summary and detail tables only): every column but
    # the first, in the table's order, ticked or not.
    choosable: bool
    choices: list[ColumnChoice]
    columns_label: str
    # Client based detail list: every vendor in it (the API's "vendors").
    vendor_names: list[str]
    # Its Vendor header filter (shown_table): on, the Vendor column's index
    # among the shown columns, a checkbox per vendor, some vendors hidden.
    vendor_filter: bool
    vendor_col: int
    vendors: list[ColumnChoice]
    filtered: bool


# Tables with a "Columns" chooser (as reports.CHOOSABLE_TABLES).
CHOOSABLE = ("summary", "detail")
VENDOR_COLUMN = "Vendor"


def parse_hidden(raw: str) -> dict[str, dict[str, list[str]]]:
    """The stored choice: {base: {table key: [hidden labels]}}; anything
    unreadable counts as nothing hidden."""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, dict[str, list[str]]] = {}
    for base, tables in data.items():
        if base in ("client", "vendor") and isinstance(tables, dict):
            out[base] = {key: [label for label in labels if isinstance(label, str)]
                         for key, labels in tables.items()
                         if key in CHOOSABLE and isinstance(labels, list)}
    return out


def vendor_filter_on(table: ViewTable, hidden: list[str]) -> bool:
    """The detail list's Vendor filter applies: client based (the table has
    its vendors) and the Vendor column isn't hidden by Columns (hiding the
    column sets the filter aside: all vendors again)."""
    return (table["key"] == "detail" and bool(table["vendor_names"]) and VENDOR_COLUMN in table["columns"]
            and VENDOR_COLUMN not in hidden)


def shown_table(table: ViewTable, hidden: list[str], hidden_vendors: list[str] | None = None) -> ViewTable:
    """The table without the hidden columns (the first always stays), with
    its column choices; the detail list (client based) also without the
    hidden vendors' rows (its Vendor header filter)."""
    if table["key"] not in CHOOSABLE:
        return table
    hidden_set = set(hidden)
    keep = [i for i, label in enumerate(table["columns"]) if i == 0 or label not in hidden_set]
    choices = [{"label": label, "shown": label not in hidden_set} for label in table["columns"][1:]]
    rows = table["rows"]
    extra: dict = {}
    if vendor_filter_on(table, hidden):
        column = table["columns"].index(VENDOR_COLUMN)
        hide = set(hidden_vendors or ()) & set(table["vendor_names"])
        rows = [row for row in rows if row[column] not in hide]
        extra = {"vendor_filter": True, "vendor_col": keep.index(column), "filtered": bool(hide),
                 "vendors": [{"label": v, "shown": v not in hide} for v in table["vendor_names"]]}
    return {
        **table,
        "columns": [table["columns"][i] for i in keep],
        "numeric": [table["numeric"][i] for i in keep],
        "rows": [[row[i] for i in keep] for row in rows],
        "choosable": True,
        "choices": choices,
        "columns_label": f"Columns ({sum(c['shown'] for c in choices)} of {len(choices)})",
        **extra,
    }


class BarSeries(TypedDict):
    key: str
    name: str
    color: str


class ChartView(TypedDict):
    key: str
    title: str
    type: str
    # recharts rows: name, value + fill + slice (pie), s0..s2 (bar), or
    # m0..mN + total (combo: the CVE trend).
    data: list[dict[str, Any]]
    series: list[str]
    n: int
    min_width: str
    # Counts: whole-number axis steps (hours: decimals).
    integer: bool
    # Pie: "Fortinet 29%" on each slice (the data's "slice").
    slice_labels: bool
    # Combo: one bar per month (key, name, colour) and the total line's name.
    bars: list[BarSeries]
    line_name: str


def table_view(table: dict) -> ViewTable:
    kinds = [c["kind"] for c in table["columns"]]
    return {
        "key": table["key"],
        "title": table["title"],
        "note": " ".join(n for n in (table.get("note") or "",
                                     f"Showing {len(table['rows']):,} of {table['total_rows']:,} rows."
                                     if table.get("total_rows", 0) > len(table["rows"]) else "") if n),
        "columns": [c["label"] for c in table["columns"]],
        "numeric": [k != "text" for k in kinds],
        "rows": [[cell_text(v, k) for v, k in zip(row, kinds)] for row in table["rows"]],
        "choosable": False,
        "choices": [],
        "columns_label": "",
        "vendor_names": [str(v) for v in table.get("vendors") or []],
        "vendor_filter": False,
        "vendor_col": -1,
        "vendors": [],
        "filtered": False,
    }


def slice_text(labels: list[str], values: list[float]) -> list[str]:
    """As reports.slice_labels: "Fortinet 29%"."""
    total = sum(values) or 1
    return [f"{label} {round(value * 100 / total)}%" for label, value in zip(labels, values)]


def chart_view(chart: dict) -> ChartView:
    labels = chart["labels"]
    bars: list[BarSeries] = []
    line_name = ""
    if chart["type"] == "pie":
        values = chart["series"][0]["values"]
        data = [{"name": label, "value": value, "fill": PALETTE[i % len(PALETTE)], "slice": text}
                for i, (label, value, text) in enumerate(zip(labels, values, slice_text(labels, values)))]
        width = 320
    elif chart["type"] == "combo":
        # CVE trend: every month a bar (its own colour), the total a line.
        series, line = chart["series"], chart.get("line") or {"name": "Total", "values": [0] * len(labels)}
        data = [{"name": label, **{f"m{j}": s["values"][i] for j, s in enumerate(series)},
                 "total": line["values"][i]} for i, label in enumerate(labels)]
        bars = [{"key": f"m{j}", "name": s["name"], "color": MONTH_PALETTE[j % len(MONTH_PALETTE)]}
                for j, s in enumerate(series)]
        line_name = line["name"]
        width = max(320, len(labels) * (10 * max(1, len(series)) + 24))
    else:
        data = [{"name": label, **{f"s{j}": s["values"][i] for j, s in enumerate(chart["series"][:3])}}
                for i, label in enumerate(labels)]
        width = max(320, len(labels) * 26 * max(1, min(len(chart["series"]), 3)))
    return {
        "key": chart["key"], "title": chart["title"], "type": chart["type"], "data": data,
        "series": [s["name"] for s in chart["series"][:3]], "n": min(len(chart["series"]), 3),
        "integer": bool(chart.get("integer", True)),
        # Many bars: the chart widens and scrolls sideways.
        "min_width": f"{width}px",
        "slice_labels": bool(chart.get("slice_labels")),
        "bars": bars,
        "line_name": line_name,
    }


class ReportsBase(rx.State, mixin=True):
    """Everything a report form has: choosing, dates, factors, charts,
    status filters, columns, running and exporting. A mixin: the Reports
    page (ReportsState) and the client page's "Report" section
    (ClientReportState) each get their own copy of these vars, with the
    same events and the same API calls (app/services/reports.py does the
    counting). The column choice (hidden_columns) is one localStorage
    entry for both."""

    base: str = "client"
    choices: list[Choice] = []
    # The ticked ids: the report uses exactly these (every one ticked when
    # the page opens; none ticked = Run report and exports disabled).
    selected: list[str] = []
    search: str = ""
    preset: str = "last_30"
    date_from: str = ""
    date_to: str = ""
    basis: str = "work"
    factor_options: list[Option] = []
    factors: list[str] = []
    chart_options: list[Option] = []
    charts: list[str] = []
    analysis_minutes: int = 120
    # Status filters ([] = all statuses).
    advisory_statuses: list[str] = []
    client_statuses: list[str] = []

    loading: bool = False
    error: str = ""
    exporting: str = ""
    has_report: bool = False
    meta: list[MetaLine] = []
    # The report's tables with every column; `tables` is what is shown.
    report_tables: list[ViewTable] = []
    # Hidden columns per base and table, kept in this browser (JSON, see
    # parse_hidden). Empty = the default: every column ticked.
    hidden_columns: str = rx.LocalStorage("{}", name="report_hidden_columns")
    # Detail list (client based): vendors unticked in its Vendor header.
    # Every vendor ticked for each new report; sent only with exports.
    hidden_vendors: list[str] = []
    chart_views: list[ChartView] = []

    async def _load_base(self, base: str):
        self.base = base
        self.selected, self.search, self.error = [], "", ""
        # Every form opens (the dashboard buttons too) with the default
        # status filter: Completed advisories, Updated client CVEs.
        self._default_statuses()
        self.hidden_vendors = []
        self.has_report, self.meta, self.report_tables, self.chart_views = False, [], [], []
        if not self.date_from:
            self._apply_preset("last_30")
        try:
            async with api_client(state=self, timeout=20.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/reports/options", params={"base": base})
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            self.error = f"Couldn't load the report options: {exc}"
            self.choices, self.factor_options, self.chart_options = [], [], []
            return
        self.choices = [{"id": str(c["id"]), "name": str(c["name"])} for c in data["choices"]]
        # The dashboard buttons (and every page open) start with all ticked.
        self.selected = [c["id"] for c in self.choices]
        self.factor_options = [{"key": f["key"], "label": f["label"], "group": f["group"]} for f in data["factors"]]
        self.chart_options = [{"key": c["key"], "label": c["label"], "group": c["type"]} for c in data["charts"]]
        known = {f["key"] for f in self.factor_options}
        self.factors = [f for f in DEFAULT_FACTORS[base] if f in known]
        self.charts = list(DEFAULT_CHARTS[base])
        self.basis = data.get("default_basis") or "published"
        self.analysis_minutes = int(data.get("analysis_minutes") or 0)

    # Choosing -----------------------------------------------------

    @rx.var
    def shown_choices(self) -> list[Choice]:
        text = self.search.strip().lower()
        return [c for c in self.choices if text in c["name"].lower()] if text else self.choices

    @rx.var
    def choice_noun(self) -> str:
        return "clients" if self.base == "client" else "vendors"

    @rx.var
    def selection_label(self) -> str:
        """"26 of 27 selected"."""
        return f"{len(self.selected)} of {len(self.choices)} selected"

    @rx.var
    def all_shown_ticked(self) -> bool:
        """Every client / vendor the list shows (the search's) is ticked:
        "All" then unticks them."""
        chosen = set(self.selected)
        shown = self.shown_choices
        return bool(shown) and all(c["id"] in chosen for c in shown)

    @rx.event
    def set_search(self, value: str):
        self.search = value

    @rx.event
    def toggle_choice(self, choice_id: str):
        self.selected = ([s for s in self.selected if s != choice_id] if choice_id in self.selected
                         else self.selected + [choice_id])

    @rx.event
    def select_all(self, _value=None):
        """All: tick every one the list shows (only the search's, if one is
        typed); when they are all ticked already, untick them."""
        if self.all_shown_ticked:
            self._untick_shown()
            return
        chosen = set(self.selected) | {c["id"] for c in self.shown_choices}
        self.selected = [c["id"] for c in self.choices if c["id"] in chosen]

    @rx.event
    def select_none(self, _value=None):
        """None: untick every one the list shows (only the search's, if one
        is typed)."""
        self._untick_shown()

    def _untick_shown(self):
        shown = {c["id"] for c in self.shown_choices}
        self.selected = [s for s in self.selected if s not in shown]

    # Dates ----------------------------------------------------------

    def _apply_preset(self, preset: str):
        start, end = preset_range(preset, datetime.now(LOCAL_TZ).date())
        self.preset, self.date_from, self.date_to = preset, start.isoformat(), end.isoformat()

    @rx.event
    def set_preset(self, value: str):
        if value == "custom":
            self.preset = "custom"
        else:
            self._apply_preset(value)

    @rx.event
    def set_date_from(self, value: str):
        self.date_from, self.preset = value, "custom"

    @rx.event
    def set_date_to(self, value: str):
        self.date_to, self.preset = value, "custom"

    @rx.event
    def set_basis(self, value: str):
        if value in ("published", "work"):
            self.basis = value

    @rx.var
    def date_error(self) -> str:
        if not iso_date(self.date_from) or not iso_date(self.date_to):
            return "Enter both dates as dd-mm-yyyy, e.g. 21-10-2026."
        if self.date_to < self.date_from:
            return "The end date is before the start date."
        return ""

    # Factors and charts ---------------------------------------------

    @rx.var
    def factor_groups(self) -> list[OptionGroup]:
        groups: dict[str, list[Option]] = {}
        for option in self.factor_options:
            groups.setdefault(option["group"], []).append(option)
        return [{"name": name, "items": items} for name, items in groups.items()]

    @rx.event
    def toggle_factor(self, key: str):
        self.factors = [f for f in self.factors if f != key] if key in self.factors else self.factors + [key]

    @rx.event
    def all_factors(self):
        self.factors = [f["key"] for f in self.factor_options]

    @rx.event
    def no_factors(self):
        self.factors = []

    @rx.event
    def toggle_advisory_status(self, key: str):
        self.advisory_statuses = ([s for s in self.advisory_statuses if s != key] if key in self.advisory_statuses
                                  else self.advisory_statuses + [key])

    @rx.event
    def toggle_client_status(self, key: str):
        self.client_statuses = ([s for s in self.client_statuses if s != key] if key in self.client_statuses
                                else self.client_statuses + [key])

    @rx.event
    def clear_statuses(self):
        """Clear: nothing ticked (= every status)."""
        self.advisory_statuses, self.client_statuses = [], []

    def _default_statuses(self):
        self.advisory_statuses = list(DEFAULT_ADVISORY_STATUSES)
        self.client_statuses = list(DEFAULT_CLIENT_STATUSES)

    @rx.event
    def reset_statuses(self):
        """Reset to default: Completed + Updated ticked again."""
        self._default_statuses()

    @rx.var
    def status_summary(self) -> str:
        parts = []
        if self.advisory_statuses:
            parts.append("Advisory status: " + ", ".join(l for k, l in ADVISORY_STATUSES if k in self.advisory_statuses))
        if self.client_statuses:
            parts.append("Client status: " + ", ".join(l for k, l in CLIENT_STATUSES if k in self.client_statuses))
        return " · ".join(parts) or "All statuses (nothing ticked)"

    @rx.event
    def toggle_chart(self, key: str):
        self.charts = [c for c in self.charts if c != key] if key in self.charts else self.charts + [key]

    @rx.var
    def analysis_label(self) -> str:
        return hours_label(self.analysis_minutes)

    @rx.var
    def can_run(self) -> bool:
        return bool(self.selected) and bool(self.factors) and not self.date_error and not self.loading

    @rx.var
    def run_hint(self) -> str:
        """Why Run report and the exports are off ("" when they aren't)."""
        if not self.selected:
            return "Select at least one"
        return self.date_error or ("" if self.factors else "Choose at least one factor.")

    # Columns (summary and detail tables) ----------------------------

    @rx.var
    def tables(self) -> list[ViewTable]:
        hidden = parse_hidden(self.hidden_columns).get(self.base, {})
        return [shown_table(t, hidden.get(t["key"], []), self.hidden_vendors) for t in self.report_tables]

    # Detail list: the Vendor header filter (client based) ----------

    def _vendor_names(self) -> list[str]:
        table = next((t for t in self.report_tables if t["key"] == "detail"), None)
        return list(table["vendor_names"]) if table else []

    @rx.event
    def toggle_vendor(self, name: str):
        """Untick: that vendor's rows hidden at once (no new run)."""
        if name in self._vendor_names():
            self.hidden_vendors = ([v for v in self.hidden_vendors if v != name] if name in self.hidden_vendors
                                   else self.hidden_vendors + [name])

    @rx.event
    def show_all_vendors(self):
        """Select all."""
        self.hidden_vendors = []

    @rx.event
    def hide_all_vendors(self):
        """Unselect all: no rows left (the header stays, to tick them again)."""
        self.hidden_vendors = self._vendor_names()

    def _vendor_params(self, hidden_columns: dict[str, list[str]]) -> list[tuple[str, str]]:
        """Exports: the unticked vendors, while the filter applies (client
        based, Vendor column shown)."""
        table = next((t for t in self.report_tables if t["key"] == "detail"), None)
        if self.base != "client" or table is None or not vendor_filter_on(table, hidden_columns.get("detail", [])):
            return []
        known = set(table["vendor_names"])
        return [("hide_vendor", v) for v in self.hidden_vendors if v in known]

    def _hidden_for(self, key: str) -> list[str]:
        return parse_hidden(self.hidden_columns).get(self.base, {}).get(key, [])

    def _set_hidden(self, key: str, labels: list[str] | None):
        """Keep this base's hidden labels for one table (None or none: the
        default, every column, nothing remembered)."""
        data = parse_hidden(self.hidden_columns)
        tables = data.setdefault(self.base, {})
        if labels:
            tables[key] = list(dict.fromkeys(labels))
        else:
            tables.pop(key, None)
        self.hidden_columns = json.dumps({b: t for b, t in data.items() if t}, separators=(",", ":"))

    def _labels(self, key: str) -> list[str]:
        """This report's choosable columns of one table (all but the first)."""
        table = next((t for t in self.report_tables if t["key"] == key), None)
        return list(table["columns"][1:]) if table else []

    @rx.event
    def toggle_column(self, key: str, label: str):
        if key in CHOOSABLE and label in self._labels(key):
            hidden = self._hidden_for(key)
            self._set_hidden(key, [h for h in hidden if h != label] if label in hidden else hidden + [label])

    @rx.event
    def show_all_columns(self, key: str):
        """Select all: this report's columns ticked."""
        if key in CHOOSABLE:
            labels = set(self._labels(key))
            self._set_hidden(key, [h for h in self._hidden_for(key) if h not in labels])

    @rx.event
    def hide_all_columns(self, key: str):
        """Select none: only the first (client / vendor) column left."""
        if key in CHOOSABLE:
            self._set_hidden(key, self._hidden_for(key) + self._labels(key))

    @rx.event
    def reset_columns(self, key: str):
        """Reset to default: every column, nothing remembered for this table."""
        if key in CHOOSABLE:
            self._set_hidden(key, None)

    # Running and exporting ------------------------------------------

    def _params(self, export: bool = False) -> list[tuple[str, str]]:
        order = {f["key"]: i for i, f in enumerate(self.factor_options)}
        hidden = parse_hidden(self.hidden_columns).get(self.base, {}) if export else {}
        chart_order = {c["key"]: i for i, c in enumerate(self.chart_options)}
        return [
            ("base", self.base), ("basis", self.basis), ("date_from", self.date_from), ("date_to", self.date_to),
            *self._id_params(),
            *[("factor", f) for f in sorted(self.factors, key=lambda f: order.get(f, 99))],
            *[("chart", c) for c in sorted(self.charts, key=lambda c: chart_order.get(c, 99))],
            *[("advisory_status", k) for k, _ in ADVISORY_STATUSES if k in self.advisory_statuses],
            *[("client_status", k) for k, _ in CLIENT_STATUSES if k in self.client_statuses],
            # Exports hold only the ticked columns (the screen hides them itself).
            *[("hide_summary", label) for label in hidden.get("summary", [])],
            *[("hide_detail", label) for label in hidden.get("detail", [])],
            # ...and only the ticked vendors' detail rows.
            *(self._vendor_params(hidden) if export else []),
        ]

    def _id_params(self) -> list[tuple[str, str]]:
        """Exactly the ticked ones; all ticked = no id (the API's "all")."""
        if set(self.selected) >= {c["id"] for c in self.choices}:
            return []
        return [("id", c["id"]) for c in self.choices if c["id"] in self.selected]

    @staticmethod
    def _detail(response: httpx.Response) -> str:
        try:
            detail = response.json().get("detail")
        except ValueError:
            detail = None
        return str(detail or f"HTTP {response.status_code}")

    @rx.event
    async def run(self):
        if not self.can_run:
            self.error = self.run_hint
            return
        self.loading, self.error = True, ""
        yield
        try:
            async with api_client(state=self, timeout=180.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/reports/run", params=self._params())
            if response.status_code != 200:
                self.error = self._detail(response)
                return
            report = response.json()
            meta = report["meta"]
            self.meta = [
                {"label": "Base", "value": meta["title"]},
                {"label": "Clients" if meta["base"] == "client" else "Vendors", "value": meta["selection"]},
                {"label": "Date range", "value": f"{meta['date_from']} – {meta['date_to']} ({meta['basis_label']})"},
                {"label": "Status filter", "value": meta["status_filter"]},
                {"label": "Analysis time", "value": f"{hours_label(meta['analysis_minutes'])} per client + "
                                                     "advisory with an Affected CVE"},
                {"label": "Remediation time", "value": str(meta.get("remediation_note") or "")},
                {"label": "Generated", "value": f"{meta['generated_at']} by {meta['generated_by']}"},
            ]
            self.report_tables = [table_view(t) for t in report["tables"]]
            self.chart_views = [chart_view(c) for c in report["charts"]]
            # A new report: every vendor ticked again in the detail list.
            self.hidden_vendors = []
            self.has_report = True
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            self.error = f"Couldn't build the report: {exc}"
        finally:
            self.loading = False

    async def _export(self, kind: str):
        if not self.can_run:
            self.error = self.run_hint
            return
        self.exporting, self.error = kind, ""
        yield
        try:
            async with api_client(state=self, timeout=300.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/reports/export.{kind}",
                                            params=self._params(export=True))
            if response.status_code != 200:
                self.error = self._detail(response)
                return
            filename = (response.headers.get("content-disposition", "").partition('filename="')[2].rstrip('"')
                        or f"report.{kind}")
            yield rx.download(data=response.content, filename=filename,
                              mime_type=response.headers.get("content-type", "application/octet-stream"))
        except httpx.HTTPError as exc:
            self.error = f"Couldn't export the report: {exc}"
        finally:
            self.exporting = ""

    @rx.event
    async def export_pdf(self):
        async for update in self._export("pdf"):
            yield update

    @rx.event
    async def export_xlsx(self):
        async for update in self._export("xlsx"):
            yield update


def _query_value(params, key: str) -> str:
    value = params.get(key)
    return str((value[0] if isinstance(value, list) else value) or "")


class ReportsState(ReportsBase, rx.State):
    """The Reports page (/reports)."""

    @rx.event
    async def load_page(self):
        """The base from the URL (/reports?base=client|vendor, the
        dashboard's buttons); ?client=<id>: only that client ticked (the
        client page's "Open in Reports")."""
        params = self.router.url.query_parameters
        base = _query_value(params, "base")
        await self._load_base(base if base in ("client", "vendor") else self.base)
        client_id = _query_value(params, "client")
        if self.base == "client" and client_id and client_id in {c["id"] for c in self.choices}:
            self.selected = [client_id]

    @rx.event
    async def set_base(self, value: str | list[str]):
        value = value[0] if isinstance(value, list) else value
        if value in ("client", "vendor") and value != self.base:
            await self._load_base(value)
            return rx.redirect(f"/reports?base={value}", replace=True)


class ClientReportState(ReportsBase, rx.State):
    """The client page's "Report" section: the Reports page's client based
    report for this one client (the same code, its own copy of the
    choices). Collapsed by default; the options load when it's opened."""

    expanded: bool = False
    # The client the section is for (the page's), and its name.
    for_client: str = ""
    client_name: str = ""

    @rx.event
    def reset_section(self):
        """A client page opens: collapsed, nothing from another client."""
        self.expanded, self.for_client, self.client_name = False, "", ""
        self.has_report, self.meta, self.report_tables, self.chart_views = False, [], [], []
        self.hidden_vendors = []
        self.error = ""

    @rx.event
    async def toggle(self, client_id: str | int, client_name: str):
        """The header's arrow: open (loading this client's options the
        first time) or close."""
        self.expanded = not self.expanded
        client_id = str(client_id)
        if self.expanded and self.for_client != client_id:
            await self._load_base("client")
            # Only this client: no list to choose from.
            self.choices = [{"id": client_id, "name": str(client_name or f"Client {client_id}")}]
            self.selected = [client_id]
            self.for_client, self.client_name = client_id, str(client_name or "")

    def _id_params(self) -> list[tuple[str, str]]:
        """Always this client (one id, never "all")."""
        return [("id", self.for_client)] if self.for_client else []

    @rx.var
    def reports_href(self) -> str:
        """"Open in Reports": the Reports page with this client ticked."""
        return f"/reports?base=client&client={self.for_client}"
