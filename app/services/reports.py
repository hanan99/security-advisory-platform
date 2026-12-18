"""
Reports (the Reports page, GET /api/reports/*): flexible summaries of the
data we already have, per client or per vendor, as tables and charts,
exported as PDF or Excel (app/services/report_export.py).

Read-only: nothing here writes, exports included (no audit entry).
Exports are built on request and never stored.

Base
- client: the chosen clients (or all). An advisory "concerned" a client
  when its vendor is one of the client's vendors (as the client page's
  related CVEs); one row per client + advisory + CVE.
- vendor: the chosen vendors (or all); the client rows are those of every
  client that has the vendor.

Date range (Europe/Rome days, both ends included) and what it filters on
- published: advisories published in the range (collected date when the
  vendor gives none), with all their work, whenever it was done.
- work: client + advisory pairs with work in the range: a change in the
  permanent workflow history (status, time, assignment, planned date,
  note) or a report date (first decision, Scheduled, Updated, Not
  affected, a time recorded) in it. Each time factor then counts only
  what happened in the range: analysis by the pair's first decision,
  remediation by when the time was recorded, published -> Updated by
  when it became Updated. Vendor base: advisories also count with an
  advisory status change or advisory work time in the range.
  Never the audit log (Recent Changes keeps 7 days).

"Done on" (app/services/item_done_on.py): an item (client + advisory)
with a Done on date was updated then, not when it was recorded: its
Updated CVEs' Updated date is the Done on (Published -> Updated, per
month, the detail list), and with the date of the work its update, its
recorded times and the Done on entry count on that date (the recording's
own history rows don't).

Client status of one CVE row: Not checked (no decision; also no row),
Not affected by hand, Not affected automatic (the advisory was set Not
applicable), or Affected: Reviewing / Scheduled / Updated. An item is a
client + advisory pair; it is affected when at least one of its CVEs is,
done when all its affected CVEs are Updated, open otherwise.

Times
- Remediation: the one remediation time per client + advisory, entered
  when its CVEs become Updated (client_item_times client rows; per CVE
  before migration e6b2d9f4a8c1, which added them up). "Analysis only"
  clients (contract type Analisi, app/services/contracts.py): always 0
  (old times stay stored, never counted) and no share of the advisory
  work. Client status filter on: an item's time counts when one of its
  kept CVEs is Updated. Plus the advisory work time (the time
  entered on the advisory itself, client_item_times row without a
  client; always remediation, 2026-11-19). Vendor base: each advisory's
  work time counts for its vendor. Client base: it isn't tied to a
  client, so it is split equally between the clients with remediation
  Affected for that advisory (every client, not only the chosen ones:
  3h, 3 affected clients = 1h each; Analysis only clients left out); none
  = not in client reports (vendor reports still count it). The
  share counts for a chosen client whose item is Affected (after the
  status filters). Date of the work: by when the advisory work time was
  recorded (client base: that item is then in the report). Stored data
  is unchanged; the old "advisory_work" factor is ignored.
- Analysis: ANALYSIS_MINUTES (REPORT_ANALYSIS_MINUTES in backend.env,
  default 120, the one place to change it) per client + advisory pair
  with at least one CVE Affected (Reviewing, Scheduled or Updated). Not
  affected (by hand or automatic) and Not checked never count.
- Total: remediation + analysis.

Per-vendor charts (both bases): Remediation (hours) per vendor; Total
CVEs reported per vendor (pie, "Fortinet 29%" on each slice; the CVEs in
the report, after the status filters); CVE trend (per vendor one bar per
month of the range + a line with the vendor's total). A CVE counts in
one month: published date = the advisory's published month; date of the
work = its first work in the range (first decision, Updated, time
recorded), else the advisory's first work in the range (any client's,
an advisory status / severity / CVSS change, its advisory work time).
Pies leave out zero slices (the tables keep every vendor).

Status filters (none ticked in a group = all): advisory status keeps
only advisories with that current workflow status (no row = New);
client status keeps only the client CVE rows with that status (Not
affected: by hand or automatic), so counts, times (analysis needs an
Affected row left), charts and the detail list use only those; pairs
and advisories left without a row drop out.

Columns: the summary and detail tables can leave out columns (by label;
hide_columns); the first, client / vendor, column always stays. The
Reports page hides them on screen itself and sends them for exports.

Vendor filter (client based detail list only; hidden_vendors): the
Vendor header's dropdown. The detail table carries "vendors" (every
vendor in the list); the page hides the unticked ones' rows itself and
sends them for exports, whose detail list then leaves their rows out
(with a "Vendors shown" note). Summary tables and charts never change.

Who worked on it (per person): time is credited to the assigned person,
not to whoever clicked. Remediation time -> the person on the Scheduled
stage of that client + advisory when the CVE was set Updated; analysis
time -> the person on the Review stage at the item's first decision;
both from the permanent workflow history's assignment rows. Nobody
assigned then: the current assignee of that stage; none either: the
user who recorded the time (analysis: who made the first decision).
"Items handled" counts the items credited to the person. Status changes
stay with who really made them.

Severity: the advisory's as shown in the app (manual first,
app/services/advisory_tracking.effective_severity); a CVE row: the
manual severity, else the CVE's own, else the advisory's.
"""

import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.db.models import (
    CVE,
    Advisory,
    AdvisoryCVE,
    Client,
    ClientAssignment,
    ClientCVETracking,
    ClientItemDoneOn,
    ClientItemTime,
    ClientVendor,
    PatchSchedule,
    User,
    Vendor,
    WorkflowHistory,
)
from app.services import patch_schedule
from app.services.advisory_events import LOCAL_TZ
from app.services.advisory_tracking import effective_cvss, effective_severity
from app.services.contracts import analysis_only_clients, is_analysis_only

ANALYSIS_ENV = "REPORT_ANALYSIS_MINUTES"
DEFAULT_ANALYSIS_MINUTES = 120

BASES = ("client", "vendor")
BASIS = ("published", "work")
BASIS_LABELS = {"published": "Advisory published date", "work": "Date of the work"}
SEVERITIES = ("Critical", "High", "Medium", "Low", "None", "Unknown")
WORKFLOW = (("NEW", "New"), ("REVIEWING", "Reviewing"), ("APPLICABLE", "Applicable"),
            ("NOT_APPLICABLE", "Not applicable"), ("COMPLETED", "Completed"))
# Status filters (Reports page "Filter by status"): API value -> label.
# Nothing chosen in a group = no filter. Advisory status: the advisory's
# current workflow status (no tracking row = New). Client status: each
# client CVE row's own (Not affected = by hand or automatic).
ADVISORY_STATUS_FILTER = dict(WORKFLOW)
CLIENT_STATUS_FILTER = {"NOT_CHECKED": "Not checked", "REVIEWING": "Reviewing", "SCHEDULED": "Scheduled",
                        "UPDATED": "Updated", "NOT_AFFECTED": "Not affected"}
CLIENT_STATUS_STATES = {"NOT_CHECKED": {"not_checked"}, "REVIEWING": {"REVIEWING"}, "SCHEDULED": {"SCHEDULED"},
                        "UPDATED": {"UPDATED"}, "NOT_AFFECTED": {"na_hand", "na_auto"}}
STATUS_LABELS = {
    "not_checked": "Not checked", "na_hand": "Not affected", "na_auto": "Not affected (automatic)",
    "REVIEWING": "Reviewing", "SCHEDULED": "Scheduled", "UPDATED": "Updated",
}
AFFECTED = ("REVIEWING", "SCHEDULED", "UPDATED")

# Screen and export limits for the detail list (the summary tables are
# one row per client / vendor and never cut).
SCREEN_DETAIL_ROWS = 500
PDF_DETAIL_ROWS = 5000
XLSX_DETAIL_ROWS = 100000
# A pie chart shows at most this many slices; the rest is "Other".
PIE_SLICES = 8

# Factors per base: key, label, group. The Reports page shows them as
# checkboxes in these groups.
FACTORS: dict[str, list[tuple[str, str, str]]] = {
    "client": [
        ("concerned", "Advisories and CVEs (per vendor)", "Advisories"),
        ("severity", "Per severity", "Advisories"),
        ("critical_open", "Critical / High still open", "Advisories"),
        ("statuses", "Client status counts", "Status"),
        ("open_done", "Open vs done", "Status"),
        ("planned", "Planned dates and overdue (Calendar)", "Status"),
        ("unassigned", "Unassigned open items", "Status"),
        ("remediation", "Remediation time", "Time"),
        ("analysis", "Analysis time", "Time"),
        ("total", "Total time", "Time"),
        ("reaction", "Published → first decision (average)", "Speed"),
        ("published_to_updated", "Published → Updated (average)", "Speed"),
        ("scheduled_to_updated", "Scheduled → Updated (average)", "Speed"),
        ("people", "Who worked on it", "People"),
        ("trend", "Per month", "Trend"),
        ("detail", "Detail list", "Detail"),
    ],
    "vendor": [
        ("counts", "Advisories and CVEs", "Advisories"),
        ("severity", "Per severity", "Advisories"),
        ("workflow", "Workflow status counts", "Advisories"),
        ("manual", "Manual severity / CVSS", "Advisories"),
        ("critical_open", "Critical / High still open", "Advisories"),
        ("clients", "Clients that have the vendor", "Clients"),
        ("affected_clients", "Affected clients", "Clients"),
        ("not_affected_clients", "Not affected clients", "Clients"),
        ("updated_clients", "Updated clients", "Clients"),
        ("remediation", "Remediation time", "Time"),
        ("analysis", "Analysis time", "Time"),
        ("total", "Total time", "Time"),
        ("reaction", "Published → first decision (average)", "Speed"),
        ("published_to_updated", "Published → Updated (average)", "Speed"),
        ("people", "Who worked on it", "People"),
        ("trend", "Per month", "Trend"),
        ("detail", "Detail list", "Detail"),
    ],
}

# Vendor base, Clients group: one factor per client count (Measures.outcome
# order). "client_outcome" (all three, before 2026-11-19) is still taken.
OUTCOME_FACTORS = ("affected_clients", "not_affected_clients", "updated_clients")
OUTCOME_LABELS = ("Affected", "Not affected", "Updated")
# "advisory_work" (vendor base, its own column before 2026-11-19): the
# advisory work time is now part of Remediation; a request naming it
# simply leaves it out.
OLD_FACTORS = {"client_outcome": OUTCOME_FACTORS, "advisory_work": ()}

# Charts no longer offered, removed 2026-11-19: no chart only counts
# advisories and CVEs per client or per vendor ("Advisories and CVEs per
# vendor", vendor base; "... per client", client base). Their numbers stay
# in the summary table's columns. A request naming them leaves them out.
REMOVED_CHARTS = frozenset({"advisories_cves_per_vendor", "advisories_per_client"})

# Per-vendor charts, both bases (added 2026-11-19): client based, the
# vendors of the chosen clients. "combo": bars per month + a total line.
PER_VENDOR_CHARTS = (
    ("remediation_per_vendor", "Remediation (hours) per vendor", "bar"),
    ("cves_per_vendor", "Total CVEs reported per vendor", "pie"),
    ("cve_trend", "CVE trend", "combo"),
)
MONTH_NAMES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# Charts per base: key, label, "pie" (shares), "bar" (comparisons) or
# "combo" (bars + a line).
CHARTS: dict[str, list[tuple[str, str, str]]] = {
    "client": [
        ("advisories_per_vendor", "Advisories per vendor", "pie"),
        ("cves_per_severity", "CVEs per severity", "pie"),
        ("client_statuses", "Client statuses", "pie"),
        ("time_per_client", "Time per client (hours)", "bar"),
        ("open_done_per_client", "Open vs done per client", "bar"),
        ("per_month", "Per month", "bar"),
        *PER_VENDOR_CHARTS,
    ],
    "vendor": [
        ("advisories_per_vendor", "Advisories per vendor", "pie"),
        ("advisories_per_severity", "Advisories per severity", "pie"),
        ("workflow_status", "Workflow status", "pie"),
        ("time_per_vendor", "Time per vendor (hours)", "bar"),
        ("clients_per_vendor", "Clients per vendor", "bar"),
        ("per_month", "Advisories per month (in this report)", "bar"),
        *PER_VENDOR_CHARTS,
    ],
}


# What Remediation time holds (the result, PDF and Excel header).
REMEDIATION_NOTE = ("one time per client + advisory + the advisory work time (client based: split equally between "
                    "the clients Affected for the advisory); 0 for Analysis only clients")


def analysis_minutes() -> int:
    """The fixed analysis time per affected client + advisory pair: the
    one setting (REPORT_ANALYSIS_MINUTES, whole minutes, default 120)."""
    raw = os.environ.get(ANALYSIS_ENV, "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_ANALYSIS_MINUTES
    return value if 0 <= value <= 24 * 60 else DEFAULT_ANALYSIS_MINUTES


class ReportError(ValueError):
    """A report request that isn't valid (400)."""


@dataclass
class ReportRequest:
    base: str
    # None: all clients / vendors.
    ids: list[int] | None
    date_from: date
    date_to: date
    basis: str
    factors: list[str]
    charts: list[str] = field(default_factory=list)
    # Status filters (API values, in their fixed order); [] = all.
    advisory_statuses: list[str] = field(default_factory=list)
    client_statuses: list[str] = field(default_factory=list)
    # Columns left out ("Columns" on the Reports page): table key ->
    # column labels. Only the summary and detail tables; never their
    # first (client / vendor) column; labels this report hasn't are ignored.
    hidden_columns: dict[str, list[str]] = field(default_factory=dict)
    # Client based detail list: vendors left out (its Vendor header filter;
    # by name). Only the detail list; vendor based ignores it.
    hidden_vendors: list[str] = field(default_factory=list)


def _statuses(values: Iterable[str] | None, known: dict[str, str], label: str) -> list[str]:
    chosen = {str(v).strip().upper() for v in values or [] if str(v).strip()}
    unknown = sorted(chosen - set(known))
    if unknown:
        raise ReportError(f"Unknown {label}: {unknown[0]}")
    return [key for key in known if key in chosen]


def status_filter_label(request: "ReportRequest") -> str:
    """"Advisory status: Completed · Client status: Updated, Not affected",
    or "All statuses"."""
    parts = []
    if request.advisory_statuses:
        parts.append("Advisory status: " + ", ".join(ADVISORY_STATUS_FILTER[s] for s in request.advisory_statuses))
    if request.client_statuses:
        parts.append("Client status: " + ", ".join(CLIENT_STATUS_FILTER[s] for s in request.client_statuses))
    return " · ".join(parts) or "All statuses"


# Tables whose columns can be chosen, and limits on the hidden lists.
CHOOSABLE_TABLES = ("summary", "detail")
MAX_HIDDEN = 100
MAX_LABEL = 100


MAX_HIDDEN_VENDORS = 1000


def _hidden(values: Iterable[str] | None, limit: int = MAX_HIDDEN, what: str = "columns") -> list[str]:
    labels = list(dict.fromkeys(str(v).strip() for v in values or [] if str(v).strip()))
    if len(labels) > limit or any(len(label) > MAX_LABEL for label in labels):
        raise ReportError(f"Too many or too long hidden {what}")
    return labels


def hide_columns(table: dict, hidden: Iterable[str]) -> dict:
    """The table without the hidden columns (by label), in the same order;
    the first (client / vendor) column always stays."""
    hidden = set(hidden)
    keep = [i for i, c in enumerate(table["columns"]) if i == 0 or c["label"] not in hidden]
    if len(keep) == len(table["columns"]):
        return table
    return {**table, "columns": [table["columns"][i] for i in keep],
            "rows": [[row[i] for i in keep] for row in table["rows"]]}


def parse_request(base: str, ids: Iterable[Any] | None, date_from: str, date_to: str, basis: str | None,
                  factors: Iterable[str] | None, charts: Iterable[str] | None,
                  advisory_statuses: Iterable[str] | None = None,
                  client_statuses: Iterable[str] | None = None,
                  hide_summary: Iterable[str] | None = None,
                  hide_detail: Iterable[str] | None = None,
                  hide_vendor: Iterable[str] | None = None) -> ReportRequest:
    base = (base or "").strip().lower()
    if base not in BASES:
        raise ReportError("Base must be client or vendor")
    try:
        chosen = sorted({int(i) for i in ids or []}) or None
    except (TypeError, ValueError):
        raise ReportError("Ids must be numbers") from None
    try:
        start, end = date.fromisoformat(str(date_from).strip()), date.fromisoformat(str(date_to).strip())
    except ValueError:
        raise ReportError("Dates must be YYYY-MM-DD") from None
    if end < start:
        raise ReportError("The end date is before the start date")
    if (end - start).days > 366 * 10:
        raise ReportError("The date range can be at most 10 years")
    basis = (basis or ("work" if base == "client" else "published")).strip().lower()
    if basis not in BASIS:
        raise ReportError("Date filter must be published or work")
    known = {key for key, _, _ in FACTORS[base]}
    expanded = []
    for f in factors or []:
        expanded += OLD_FACTORS[f] if base == "vendor" and f in OLD_FACTORS else [f]
    factors = [f for f in dict.fromkeys(expanded) if f]
    if not factors:
        raise ReportError("Choose at least one factor")
    unknown = [f for f in factors if f not in known]
    if unknown:
        raise ReportError(f"Unknown factor: {unknown[0]}")
    chart_keys = {key for key, _, _ in CHARTS[base]}
    # Charts that were removed: ignored (a page opened before still sends them).
    charts = [c for c in dict.fromkeys(charts or []) if c and c not in REMOVED_CHARTS]
    bad = [c for c in charts if c not in chart_keys]
    if bad:
        raise ReportError(f"Unknown chart: {bad[0]}")
    hidden = {key: labels for key, labels in (("summary", _hidden(hide_summary)),
                                              ("detail", _hidden(hide_detail))) if labels}
    return ReportRequest(base, chosen, start, end, basis, factors, charts,
                         _statuses(advisory_statuses, ADVISORY_STATUS_FILTER, "advisory status"),
                         _statuses(client_statuses, CLIENT_STATUS_FILTER, "client status"),
                         hidden, _hidden(hide_vendor, MAX_HIDDEN_VENDORS, "vendors") if base == "client" else [])


# ------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------

def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _day(value: datetime | None) -> date | None:
    value = _utc(value)
    return value.astimezone(LOCAL_TZ).date() if value is not None else None


def dmy(value: datetime | date | None) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        value = _day(value)
    return value.strftime("%d-%m-%Y")


def hours_label(minutes: int | None) -> str:
    """"12h 30m", "2h", "45m", "0h". A share of the advisory work time can
    be a fraction of a minute: rounded to the nearest minute."""
    minutes = int(round(minutes or 0))
    hours, rest = divmod(minutes, 60)
    if hours and rest:
        return f"{hours}h {rest}m"
    return f"{hours}h" if hours or not rest else f"{rest}m"


def _minutes(value: float) -> int | float:
    """Minutes as a whole number when they are one (shares of the advisory
    work time can have a fraction: kept to 2 decimals)."""
    value = round(value, 2)
    return int(value) if value == int(value) else value


def _norm_severity(value: str | None) -> str:
    text = (value or "").strip().capitalize()
    return text if text in SEVERITIES else "Unknown"


def _avg_days(pairs: list[tuple[datetime | None, datetime | None]]) -> float | None:
    spans = [(_utc(b) - _utc(a)).total_seconds() / 86400 for a, b in pairs if a and b and _utc(b) >= _utc(a)]
    return round(sum(spans) / len(spans), 1) if spans else None


def _months(start: date, end: date) -> list[tuple[int, int]]:
    months, y, m = [], start.year, start.month
    while (y, m) <= (end.year, end.month):
        months.append((y, m))
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return months


# ------------------------------------------------------------------
# Loading
# ------------------------------------------------------------------

@dataclass
class Row:
    """One client + advisory + CVE."""
    client_id: int
    advisory_id: int
    cve_id: int
    state: str
    first_decision: datetime | None = None
    scheduled_at: datetime | None = None
    updated_at: datetime | None = None
    # When it was set Updated (the tracking's own date; updated_at may be
    # the item's Done on).
    marked_at: datetime | None = None


@dataclass
class Item:
    """One client + advisory pair (its rows)."""
    client_id: int
    advisory_id: int
    rows: list[Row] = field(default_factory=list)

    @property
    def affected(self) -> list[Row]:
        return [r for r in self.rows if r.state in AFFECTED]

    @property
    def is_affected(self) -> bool:
        return bool(self.affected)

    @property
    def done(self) -> bool:
        return self.is_affected and all(r.state == "UPDATED" for r in self.affected)

    @property
    def first_decision(self) -> datetime | None:
        """The first decision on one of its Affected CVEs (analysis)."""
        dates = [_utc(r.first_decision) for r in self.affected if r.first_decision]
        return min(dates) if dates else None

    @property
    def any_first_decision(self) -> datetime | None:
        dates = [_utc(r.first_decision) for r in self.rows if r.first_decision]
        return min(dates) if dates else None

    @property
    def done_at(self) -> datetime | None:
        if not self.done:
            return None
        dates = [_utc(r.updated_at) for r in self.affected if r.updated_at]
        return max(dates) if dates else None

    @property
    def scheduled_at(self) -> datetime | None:
        dates = [_utc(r.scheduled_at) for r in self.affected if r.scheduled_at]
        return min(dates) if dates else None


@dataclass
class Data:
    request: ReportRequest
    start: datetime
    end: datetime
    clients: dict[int, str]
    vendors: dict[int, str]
    # client id -> vendor ids it has
    links: dict[int, set[int]]
    advisories: dict[int, Advisory]
    # advisory id -> [(cve db id, CVE-…, cvss, severity)]
    cves: dict[int, list[tuple[int, str, float | None, str | None]]]
    items: dict[tuple[int, int], Item]
    # (client, advisory) -> (minutes, recorded_at, recorded_by): the item's
    # one remediation time. Never an "Analysis only" client's (their old
    # times stay stored but count 0).
    times: dict[tuple[int, int], tuple[int, datetime, str]]
    # advisory id -> (minutes, recorded_at, recorded_by): the advisory work time.
    advisory_work: dict[int, tuple[int, datetime, str]]
    # (advisory, client) -> {"review": name, "update": name}
    assignees: dict[tuple[int, int], dict[str, str]]
    # client_cve_status history in the range: (client, advisory, actor)
    status_changes: list[tuple[int, int, str]]
    schedules: dict[tuple[int, int], datetime]
    calendar: bool
    # Client status filter on: only these client + advisory + CVE rows
    # count (their CVEs, times, detail).
    kept: set[tuple[int, int, int]] | None = None
    # (client, advisory) -> its "Done on" (UTC): the item's update moment.
    done_on: dict[tuple[int, int], datetime] = field(default_factory=dict)
    # Assignment history: (advisory, client, stage) -> [(changed_at, new
    # assignee id)] oldest first; user id -> name; (client, advisory) ->
    # who made the item's first Affected decision.
    assign_history: dict[tuple[int, int, str], list[tuple[datetime, int | None]]] = field(default_factory=dict)
    user_names: dict[int, str] = field(default_factory=dict)
    decided_by: dict[tuple[int, int], str] = field(default_factory=dict)
    # Advisory with work time -> how many clients with remediation are
    # Affected for it (every client that has the vendor, not only the
    # chosen ones; "Analysis only" clients don't share it).
    affected_clients: dict[int, int] = field(default_factory=dict)
    # Vendor base, date of the work: advisory -> its first advisory status /
    # severity / CVSS change in the range.
    advisory_moments: dict[int, datetime] = field(default_factory=dict)
    # The report's "Analysis only" clients (contract type Analisi):
    # remediation always 0.
    analysis_only: set[int] = field(default_factory=set)

    def item_time(self, item: "Item") -> tuple[int, datetime, str] | None:
        """The item's remediation time (minutes, recorded_at, who) when it
        counts: not an Analysis only client; a client status filter on: one
        of its kept CVEs is Updated; date of the work: done (Done on, else
        recorded) in the range."""
        entry = self.times.get((item.client_id, item.advisory_id))
        if entry is None or item.client_id in self.analysis_only:
            return None
        if self.kept is not None and not any(r.state == "UPDATED" for r in item.rows):
            return None
        if self.request.basis == "work" and not self.in_range(
                self.work_moment(item.client_id, item.advisory_id, entry[1])):
            return None
        return entry

    def advisory_work_in(self, advisory_id: int) -> tuple[int, str] | None:
        """The advisory's work time (minutes, who entered it) when it counts
        in this report: any time (published date), recorded in the range
        (date of the work)."""
        entry = self.advisory_work.get(advisory_id)
        if not entry or not entry[0]:
            return None
        minutes, recorded_at, by = entry
        if self.request.basis == "work" and not self.in_range(recorded_at):
            return None
        return minutes, by or "Unknown"

    def advisory_share(self, item: "Item") -> tuple[float, str] | None:
        """Client base: the item's equal share of its advisory's work time
        (minutes, who entered it): only an Affected item; split between the
        clients with remediation Affected for the advisory (never an
        Analysis only client)."""
        if not item.is_affected or item.client_id in self.analysis_only:
            return None
        work = self.advisory_work_in(item.advisory_id)
        if work is None:
            return None
        return work[0] / max(1, self.affected_clients.get(item.advisory_id, 0)), work[1]

    def credited(self, advisory_id: int, client_id: int, stage: str, moment: datetime | None,
                 fallback: str | None) -> str:
        """Who a time is credited to: the person on the stage at that
        moment, else the stage's current assignee, else the fallback (who
        recorded it)."""
        then = [new for when, new in self.assign_history.get((advisory_id, client_id, stage), ())
                if moment is not None and _utc(when) <= _utc(moment)]
        if then and then[-1] is not None:
            return self.user_names.get(then[-1]) or f"User {then[-1]}"
        return self.assignees.get((advisory_id, client_id), {}).get(stage) or fallback or "Unknown"

    def work_moment(self, client_id: int, advisory_id: int, recorded_at: datetime | None) -> datetime | None:
        """When a client time counts as work: the item's Done on, else
        when it was recorded."""
        return self.done_on.get((client_id, advisory_id), recorded_at)

    def row_severity(self, advisory_id: int, cve_id: int) -> str:
        cache = self.__dict__.setdefault("_severity", {})
        if not cache:
            for a, rows in self.cves.items():
                if a not in self.advisories:  # left out by a status filter
                    continue
                for cve_db_id, _, _, severity in rows:
                    cache[(a, cve_db_id)] = row_severity(self.advisories[a], severity)
        return cache.get((advisory_id, cve_id), "Unknown")

    def in_range(self, value: datetime | None) -> bool:
        value = _utc(value)
        return value is not None and self.start <= value < self.end

    def published(self, advisory_id: int) -> datetime | None:
        advisory = self.advisories[advisory_id]
        return _utc(advisory.published_at or advisory.collected_at)


def _state(tracking) -> str:
    if tracking is None:
        return "not_checked"
    if tracking.is_affected and tracking.status in AFFECTED:
        return tracking.status
    if tracking.not_affected_at is not None:
        return "na_auto" if tracking.auto_not_affected else "na_hand"
    return "not_checked"


def _chunks(values: list[int], size: int = 5000):
    for i in range(0, len(values), size):
        yield values[i:i + size]


def load(db: Session, request: ReportRequest, now: datetime | None = None) -> Data:
    start = datetime.combine(request.date_from, time(0), tzinfo=LOCAL_TZ).astimezone(timezone.utc)
    end = datetime.combine(request.date_to + timedelta(days=1), time(0), tzinfo=LOCAL_TZ).astimezone(timezone.utc)
    ids = request.ids

    # Clients and vendors in play.
    link_query = select(ClientVendor.client_id, ClientVendor.vendor_id)
    if request.base == "client" and ids:
        link_query = link_query.where(ClientVendor.client_id.in_(ids))
    if request.base == "vendor" and ids:
        link_query = link_query.where(ClientVendor.vendor_id.in_(ids))
    links: dict[int, set[int]] = defaultdict(set)
    for client_id, vendor_id in db.execute(link_query):
        links[client_id].add(vendor_id)

    vendor_query = select(Vendor.id, Vendor.name)
    if request.base == "vendor":
        if ids:
            vendor_query = vendor_query.where(Vendor.id.in_(ids))
    else:
        vendor_query = vendor_query.where(Vendor.id.in_({v for vs in links.values() for v in vs} or {0}))
    vendors = {vid: name for vid, name in db.execute(vendor_query)}
    if request.base == "vendor" and ids and len(vendors) != len(ids):
        raise ReportError("Unknown vendor")

    client_query = select(Client)
    if request.base == "client" and ids:
        client_query = client_query.where(Client.id.in_(ids))
    elif request.base == "vendor":
        client_query = client_query.where(Client.id.in_(set(links) or {0}))
    clients: dict[int, str] = {}
    # "Analysis only" (contract type Analisi): no remediation time counts.
    analysis_only: set[int] = set()
    for c in db.scalars(client_query):
        clients[c.id] = c.name or f"Client {c.id}"
        if is_analysis_only(c.contract_type):
            analysis_only.add(c.id)
    if request.base == "client" and ids and len(clients) != len(ids):
        raise ReportError("Unknown client")
    links = {c: {v for v in vs if v in vendors} for c, vs in links.items() if c in clients}

    # Advisories of those vendors: published in the range, or (work)
    # with work in the range.
    published = func.coalesce(Advisory.published_at, Advisory.collected_at)
    client_ids = sorted(clients)
    work_pairs: set[tuple[int, int]] = set()
    advisory_moments: dict[int, datetime] = {}
    # Done on dates of these clients' items: (client, advisory) -> UTC.
    done_on: dict[tuple[int, int], datetime] = {}
    for chunk in _chunks(client_ids):
        for client_id, advisory_id, starts_at in db.execute(
            select(ClientItemDoneOn.client_id, ClientItemDoneOn.advisory_id, ClientItemDoneOn.starts_at)
            .where(ClientItemDoneOn.client_id.in_(chunk))
        ):
            done_on[(client_id, advisory_id)] = _utc(starts_at)
    if request.basis == "published":
        advisory_ids = list(db.scalars(
            select(Advisory.id).where(Advisory.vendor_id.in_(set(vendors) or {0}), published >= start, published < end)
        ))
    else:
        def recording(pair, kind, new_status) -> bool:
            """A history row that only records an item's update (its
            Updated status, time, Done on): with a Done on, the update
            counts on that date instead."""
            return pair in done_on and (kind in ("time", "done_on")
                                        or (kind == "client_cve_status" and new_status == "UPDATED"))

        for chunk in _chunks(client_ids):
            for client_id, advisory_id, kind, new_status in db.execute(
                select(WorkflowHistory.client_id, WorkflowHistory.advisory_id, WorkflowHistory.kind,
                       WorkflowHistory.new_status).where(
                    WorkflowHistory.client_id.in_(chunk), WorkflowHistory.advisory_id.is_not(None),
                    WorkflowHistory.changed_at >= start, WorkflowHistory.changed_at < end,
                ).distinct()
            ):
                if not recording((client_id, advisory_id), kind, new_status):
                    work_pairs.add((client_id, advisory_id))
            dated = or_(*[and_(column >= start, column < end) for column in (
                ClientCVETracking.first_reviewed_at, ClientCVETracking.scheduled_at,
                ClientCVETracking.not_affected_at)])
            work_pairs.update(db.execute(
                select(ClientCVETracking.client_id, ClientCVETracking.advisory_id)
                .where(ClientCVETracking.client_id.in_(chunk), dated).distinct()
            ).all())
            # Became Updated in the range: unless the item has a Done on.
            work_pairs.update(pair for pair in db.execute(
                select(ClientCVETracking.client_id, ClientCVETracking.advisory_id).where(
                    ClientCVETracking.client_id.in_(chunk), ClientCVETracking.marked_updated_at >= start,
                    ClientCVETracking.marked_updated_at < end,
                ).distinct()
            ).all() if tuple(pair) not in done_on)
            work_pairs.update(pair for pair in db.execute(
                select(ClientItemTime.client_id, ClientItemTime.advisory_id).where(
                    ClientItemTime.client_id.in_(chunk), ClientItemTime.advisory_id.is_not(None),
                    ClientItemTime.recorded_at >= start, ClientItemTime.recorded_at < end,
                ).distinct()
            ).all() if tuple(pair) not in done_on)
        # The Done on itself in the range.
        work_pairs.update(pair for pair, when in done_on.items() if start <= when < end)
        # Advisory work time recorded in the range: remediation work on it.
        worked = set(db.scalars(select(ClientItemTime.advisory_id).where(
            ClientItemTime.client_id.is_(None), ClientItemTime.recorded_at >= start,
            ClientItemTime.recorded_at < end)))
        if request.base == "client":
            # Its share goes to the Affected clients: their items are in the report.
            for chunk in _chunks(sorted(worked)):
                for client_chunk in _chunks(client_ids):
                    work_pairs.update(db.execute(
                        select(ClientCVETracking.client_id, ClientCVETracking.advisory_id).where(
                            ClientCVETracking.advisory_id.in_(chunk), ClientCVETracking.client_id.in_(client_chunk),
                            ClientCVETracking.is_affected.is_(True), ClientCVETracking.status.in_(AFFECTED),
                        ).distinct()
                    ).all())
        advisory_set = {a for _, a in work_pairs}
        if request.base == "vendor":
            for advisory_id, first in db.execute(select(WorkflowHistory.advisory_id, func.min(WorkflowHistory.changed_at))
                                                 .where(
                WorkflowHistory.kind.in_(("advisory_status", "advisory_severity", "advisory_cvss")),
                WorkflowHistory.changed_at >= start, WorkflowHistory.changed_at < end,
                WorkflowHistory.advisory_id.is_not(None)).group_by(WorkflowHistory.advisory_id)):
                advisory_moments[advisory_id] = _utc(first)
            advisory_set |= set(advisory_moments)
            advisory_set |= worked
        advisory_ids = []
        for chunk in _chunks(sorted(advisory_set)):
            advisory_ids += list(db.scalars(
                select(Advisory.id).where(Advisory.id.in_(chunk), Advisory.vendor_id.in_(set(vendors) or {0}))))

    advisories: dict[int, Advisory] = {}
    cves: dict[int, list] = defaultdict(list)
    for chunk in _chunks(sorted(advisory_ids)):
        for advisory in db.scalars(select(Advisory).where(Advisory.id.in_(chunk))
                                   .options(selectinload(Advisory.tracking), selectinload(Advisory.vendor))):
            advisories[advisory.id] = advisory
        for advisory_id, cve_db_id, cve_id, cvss, severity in db.execute(
            select(AdvisoryCVE.advisory_id, CVE.id, CVE.cve_id, AdvisoryCVE.cvss, AdvisoryCVE.severity)
            .join(CVE, CVE.id == AdvisoryCVE.cve_id).where(AdvisoryCVE.advisory_id.in_(chunk))
            .order_by(CVE.cve_id)
        ):
            cves[advisory_id].append((cve_db_id, cve_id, cvss, severity))

    # Advisory status filter: only advisories whose current status is chosen.
    if request.advisory_statuses:
        wanted = set(request.advisory_statuses)
        advisories = {a: adv for a, adv in advisories.items()
                      if (adv.tracking.status if adv.tracking else "NEW") in wanted}

    by_vendor: dict[int, list[int]] = defaultdict(list)
    for advisory in advisories.values():
        by_vendor[advisory.vendor_id].append(advisory.id)

    # Client rows (tracking: ids, states and report dates only).
    tracking: dict[tuple[int, int, int], Any] = {}
    times: dict[tuple[int, int], tuple[int, datetime, str]] = {}
    advisory_work: dict[int, tuple[int, datetime, str]] = {}
    assignees: dict[tuple[int, int], dict[str, str]] = defaultdict(dict)
    schedules: dict[tuple[int, int], datetime] = {}
    status_changes: list[tuple[int, int, str]] = []
    assign_history: dict[tuple[int, int, str], list[tuple[datetime, int | None]]] = defaultdict(list)
    decided_by: dict[tuple[int, int], str] = {}
    calendar = patch_schedule.enabled()
    for chunk in _chunks(sorted(advisories)):
        for t in db.scalars(select(ClientCVETracking).where(
                ClientCVETracking.advisory_id.in_(chunk), ClientCVETracking.client_id.in_(client_ids or [0]))):
            tracking[(t.client_id, t.advisory_id, t.cve_id)] = t
        for client_id, advisory_id, minutes, recorded_at, recorded_by in db.execute(
            select(ClientItemTime.client_id, ClientItemTime.advisory_id, ClientItemTime.minutes,
                   ClientItemTime.recorded_at, ClientItemTime.recorded_by_name)
            .where(ClientItemTime.advisory_id.in_(chunk))
        ):
            if client_id is None:
                advisory_work[advisory_id] = (minutes, recorded_at, recorded_by or "")
            elif client_id in clients and client_id not in analysis_only:
                # One per client + advisory (migration e6b2d9f4a8c1).
                times[(client_id, advisory_id)] = (minutes, recorded_at, recorded_by or "")
        for advisory_id, client_id, stage, username in db.execute(
            select(ClientAssignment.advisory_id, ClientAssignment.client_id, ClientAssignment.stage, User.username)
            .join(User, User.id == ClientAssignment.assignee_id).where(ClientAssignment.advisory_id.in_(chunk))
        ):
            if client_id in clients:
                assignees[(advisory_id, client_id)][stage] = username
        for client_id, advisory_id, actor in db.execute(
            select(WorkflowHistory.client_id, WorkflowHistory.advisory_id, WorkflowHistory.actor_name).where(
                WorkflowHistory.kind == "client_cve_status", WorkflowHistory.advisory_id.in_(chunk),
                WorkflowHistory.changed_at >= start, WorkflowHistory.changed_at < end)
        ):
            if client_id in clients:
                status_changes.append((client_id, advisory_id, actor or ""))
        # Who was assigned when (any time: the moment a time belongs to may
        # be before the range), and who made each item's first decision.
        for advisory_id, client_id, stage, new_assignee, changed_at in db.execute(
            select(WorkflowHistory.advisory_id, WorkflowHistory.client_id, WorkflowHistory.stage,
                   WorkflowHistory.new_assignee_id, WorkflowHistory.changed_at).where(
                WorkflowHistory.kind == "assignment", WorkflowHistory.advisory_id.in_(chunk))
            .order_by(WorkflowHistory.changed_at, WorkflowHistory.id)
        ):
            if client_id in clients and stage:
                assign_history[(advisory_id, client_id, stage)].append((changed_at, new_assignee))
        for client_id, advisory_id, actor in db.execute(
            select(WorkflowHistory.client_id, WorkflowHistory.advisory_id, WorkflowHistory.actor_name).where(
                WorkflowHistory.kind == "client_cve_status", WorkflowHistory.advisory_id.in_(chunk),
                WorkflowHistory.new_status.in_(AFFECTED))
            .order_by(WorkflowHistory.changed_at, WorkflowHistory.id)
        ):
            if client_id in clients:
                decided_by.setdefault((client_id, advisory_id), actor or "")
        if calendar:
            for advisory_id, client_id, starts_at in db.execute(
                select(PatchSchedule.advisory_id, PatchSchedule.client_id, PatchSchedule.starts_at)
                .where(PatchSchedule.advisory_id.in_(chunk))
            ):
                if client_id in clients:
                    schedules[(advisory_id, client_id)] = starts_at

    items: dict[tuple[int, int], Item] = {}
    for client_id in client_ids:
        for vendor_id in sorted(links.get(client_id, ())):
            for advisory_id in by_vendor.get(vendor_id, ()):
                if request.basis == "work" and (client_id, advisory_id) not in work_pairs:
                    continue
                item = Item(client_id, advisory_id)
                for cve_db_id, _, _, _ in cves.get(advisory_id, ()):
                    t = tracking.get((client_id, advisory_id, cve_db_id))
                    state = _state(t)
                    # Updated: on the item's Done on when it has one.
                    updated_at = t.marked_updated_at if t else None
                    if state == "UPDATED" and (client_id, advisory_id) in done_on:
                        updated_at = done_on[(client_id, advisory_id)]
                    item.rows.append(Row(client_id, advisory_id, cve_db_id, state,
                                         t.first_reviewed_at if t else None, t.scheduled_at if t else None,
                                         updated_at, t.marked_updated_at if t else None))
                items[(client_id, advisory_id)] = item

    # Client status filter: only the client CVE rows with a chosen status;
    # pairs (and, then, advisories) left without one drop out.
    kept = None
    if request.client_statuses:
        states = set().union(*(CLIENT_STATUS_STATES[s] for s in request.client_statuses))
        for item in items.values():
            item.rows = [r for r in item.rows if r.state in states]
        items = {key: item for key, item in items.items() if item.rows}
        kept = {(r.client_id, r.advisory_id, r.cve_id) for item in items.values() for r in item.rows}
        used = {a for _, a in items}
        advisories = {a: adv for a, adv in advisories.items() if a in used}

    # Advisory work time is split between the clients Affected for the
    # advisory: every client that has its vendor (not only the chosen ones),
    # one of the advisory's CVEs Affected, with remediation ("Analysis
    # only" clients don't share it; their contract type is read in the
    # app, never filtered in SQL).
    affected_pairs: set[tuple[int, int]] = set()
    for chunk in _chunks(sorted(a for a in advisory_work if a in advisories)):
        affected_pairs.update(tuple(pair) for pair in db.execute(
            select(ClientCVETracking.advisory_id, ClientCVETracking.client_id)
            .join(Advisory, Advisory.id == ClientCVETracking.advisory_id)
            .join(AdvisoryCVE, and_(AdvisoryCVE.advisory_id == ClientCVETracking.advisory_id,
                                    AdvisoryCVE.cve_id == ClientCVETracking.cve_id))
            .join(ClientVendor, and_(ClientVendor.client_id == ClientCVETracking.client_id,
                                     ClientVendor.vendor_id == Advisory.vendor_id))
            .where(ClientCVETracking.advisory_id.in_(chunk), ClientCVETracking.is_affected.is_(True),
                   ClientCVETracking.status.in_(AFFECTED))
            .distinct()
        ))
    others = {c for _, c in affected_pairs if c not in clients}
    sharing_out = analysis_only | analysis_only_clients(db, others)
    affected_clients = dict(Counter(a for a, c in affected_pairs if c not in sharing_out))

    user_ids = {new for entries in assign_history.values() for _, new in entries if new is not None}
    user_names = dict(db.execute(select(User.id, User.username).where(User.id.in_(user_ids))).all()) if user_ids else {}
    return Data(request, start, end, clients, vendors, links, advisories, cves, items, times, advisory_work,
                assignees, status_changes, schedules, calendar, kept, done_on, dict(assign_history), user_names,
                decided_by, affected_clients, advisory_moments, analysis_only)


# ------------------------------------------------------------------
# Measures (one group = one client or one vendor)
# ------------------------------------------------------------------

def row_cvss(advisory: Advisory, cve_cvss: float | None) -> float | None:
    """The analyst's CVSS (or N/A: none) first, else the CVE's own, else
    the advisory's."""
    tracking = advisory.tracking
    if tracking is not None and (tracking.cvss_na or tracking.cvss_override is not None):
        return effective_cvss(advisory)
    return cve_cvss if cve_cvss is not None else effective_cvss(advisory)


def advisory_severity(advisory: Advisory) -> str:
    return _norm_severity(effective_severity(advisory))


def row_severity(advisory: Advisory, cve_severity: str | None) -> str:
    tracking = advisory.tracking
    if tracking is not None and tracking.manual_severity:
        return _norm_severity(tracking.manual_severity)
    return _norm_severity(cve_severity) if cve_severity else advisory_severity(advisory)


class Measures:
    """Everything a summary row can show, for one set of items (and, for
    a vendor, its advisories)."""

    def __init__(self, data: Data, items: list[Item], advisory_ids: Iterable[int]):
        self.data, self.items = data, items
        self.advisory_ids = sorted(set(advisory_ids))
        work = data.request.basis == "work"
        rows = [r for item in items for r in item.rows]
        self.rows = rows
        self.status = Counter(r.state for r in rows)
        self.affected_items = [i for i in items if i.is_affected]
        self.open_items = [i for i in self.affected_items if not i.done]
        self.done_items = [i for i in self.affected_items if i.done]
        # Analysis: affected pairs (work: first decision on an Affected CVE in the range).
        self.analysis_items = [i for i in self.affected_items if not work or data.in_range(i.first_decision)]
        self.analysis = len(self.analysis_items) * analysis_minutes()
        # One remediation time per item (never an Analysis only client's).
        client_time = sum(entry[0] for i in items if (entry := data.item_time(i)))
        # Advisory work time (always remediation): a vendor's advisories
        # whole; client base, each Affected item's equal share.
        if data.request.base == "vendor":
            self.advisory_work = sum(w[0] for a in self.advisory_ids if (w := data.advisory_work_in(a)))
        else:
            self.advisory_work = sum(s[0] for i in items if (s := data.advisory_share(i)))
        self.remediation = _minutes(client_time + self.advisory_work)
        self.total = _minutes(self.analysis + self.remediation)
        done = [i for i in self.done_items if not work or data.in_range(i.done_at)]
        self.published_to_updated = _avg_days([(data.published(i.advisory_id), i.done_at) for i in done])
        decided = [i for i in items if i.any_first_decision and (not work or data.in_range(i.any_first_decision))]
        self.reaction = _avg_days([(data.published(i.advisory_id), i.any_first_decision) for i in decided])
        self.scheduled_to_updated = _avg_days([(i.scheduled_at, i.done_at) for i in done])
        today = datetime.now(LOCAL_TZ).date()
        self.planned = [i for i in items if (i.advisory_id, i.client_id) in data.schedules and i.is_affected]
        self.overdue = [i for i in self.planned if not i.done
                        and _day(data.schedules[(i.advisory_id, i.client_id)]) < today]
        self.unassigned = 0
        for item in self.open_items:
            stage = "review" if any(r.state == "REVIEWING" for r in item.affected) else "update"
            if stage not in data.assignees.get((item.advisory_id, item.client_id), {}):
                self.unassigned += 1
        self.critical_open = sum(
            1 for item in self.open_items for r in item.affected if r.state != "UPDATED"
            and self.severity_of(r) in ("Critical", "High")
        )

    def severity_of(self, row: Row) -> str:
        return self.data.row_severity(row.advisory_id, row.cve_id)

    @property
    def cve_count(self) -> int:
        if self.data.kept is not None:
            return len({r.cve_id for r in self.rows})
        return len({cve[0] for a in self.advisory_ids for cve in self.data.cves.get(a, ())})

    def advisories_by_severity(self) -> Counter:
        return Counter(advisory_severity(self.data.advisories[a]) for a in self.advisory_ids)

    def cves_by_severity(self) -> Counter:
        counter: Counter = Counter()
        if self.data.kept is not None:
            for a, cve in {(r.advisory_id, r.cve_id) for r in self.rows}:
                counter[self.data.row_severity(a, cve)] += 1
            return counter
        for a in self.advisory_ids:
            for _, _, _, severity in self.data.cves.get(a, ()):
                counter[row_severity(self.data.advisories[a], severity)] += 1
        return counter


# ------------------------------------------------------------------
# Building the report
# ------------------------------------------------------------------

def _col(label: str, kind: str = "int") -> dict:
    """kind: text, int, minutes (shown "12h 30m", Excel hours), days."""
    return {"label": label, "kind": kind}


def _table(key: str, title: str, columns: list[dict], rows: list[list], note: str = "") -> dict:
    return {"key": key, "title": title, "columns": columns, "rows": rows, "note": note, "total_rows": len(rows)}


def _pie(key: str, title: str, counts: list[tuple[str, float]], slice_labels: bool = False) -> dict:
    """Zero slices left out. slice_labels: each slice shows "Name 29%"
    (slice_label())."""
    counts = [(name, value) for name, value in counts if value]
    if len(counts) > PIE_SLICES:
        counts = sorted(counts, key=lambda c: -c[1])
        counts = counts[:PIE_SLICES - 1] + [("Other", sum(v for _, v in counts[PIE_SLICES - 1:]))]
    chart = {"key": key, "title": title, "type": "pie", "labels": [n for n, _ in counts],
             "series": [{"name": title, "values": [v for _, v in counts]}]}
    if slice_labels:
        chart["slice_labels"] = True
    return chart


def slice_labels(chart: dict) -> list[str]:
    """A pie's slice texts: "Fortinet 29%" (whole percent of the total)."""
    values = chart["series"][0]["values"]
    total = sum(values) or 1
    return [f"{label} {round(value * 100 / total)}%" for label, value in zip(chart["labels"], values)]


def _bar(key: str, title: str, labels: list[str], series: list[tuple[str, list[float]]],
         integer: bool = True) -> dict:
    """integer: counts (whole-number axis steps); False for hours."""
    return {"key": key, "title": title, "type": "bar", "labels": labels, "integer": integer,
            "series": [{"name": name, "values": values} for name, values in series]}


def month_name(year: int, month: int) -> str:
    """"Oct 2026"."""
    return f"{MONTH_NAMES[month - 1]} {year}"


def _combo(key: str, title: str, labels: list[str], months: list[tuple[int, int]],
           counts: list[Counter], line_name: str = "Total") -> dict:
    """Bars + a line: per label (vendor) one bar per month (series = the
    months, in order) and a line with the label's total. Counts."""
    return {"key": key, "title": title, "type": "combo", "labels": labels, "integer": True,
            "series": [{"name": month_name(y, m), "values": [c[(y, m)] for c in counts]} for y, m in months],
            "line": {"name": line_name, "values": [sum(c[ym] for ym in months) for c in counts]}}


def _cve_months(data: Data, items: list[Item], advisory_ids: Iterable[int]) -> dict[int, Counter]:
    """Vendor id -> Counter((year, month) -> CVEs): each CVE in the report
    (distinct per vendor) in one month. Published date: the advisory's
    published month. Date of the work: the CVE's first work in the range
    (a decision, Updated, its time recorded), else the advisory's first
    work in the range (any of these on its other CVEs, an advisory change,
    its advisory work time). A CVE in two advisories: the earlier."""
    work = data.request.basis == "work"
    rows: dict[tuple[int, int], list[Row]] = defaultdict(list)
    for item in items:
        for row in item.rows:
            rows[(row.advisory_id, row.cve_id)].append(row)
    advisory_ids = set(advisory_ids)
    if data.kept is not None:
        pairs = set(rows)
    else:
        pairs = {(a, cve[0]) for a in advisory_ids for cve in data.cves.get(a, ())}

    def row_dates(row: Row) -> list[datetime]:
        dates = [row.first_decision, row.updated_at if row.state == "UPDATED" else None]
        # The item's remediation time: work on its Updated CVEs.
        entry = data.times.get((row.client_id, row.advisory_id)) if row.state == "UPDATED" else None
        if entry:
            dates.append(data.work_moment(row.client_id, row.advisory_id, entry[1]))
        return [_utc(d) for d in dates if d is not None and data.in_range(d)]

    first_work: dict[int, datetime] = {}
    if work:
        for (a, _), cve_rows in rows.items():
            for row in cve_rows:
                for moment in row_dates(row):
                    first_work[a] = min(first_work.get(a, moment), moment)
        for a in advisory_ids:
            candidates = [first_work.get(a), data.advisory_moments.get(a)]
            entry = data.advisory_work.get(a)
            if entry and data.in_range(entry[1]):
                candidates.append(_utc(entry[1]))
            if data.in_range(data.published(a)):
                candidates.append(data.published(a))
            candidates = [c for c in candidates if c is not None]
            if candidates:
                first_work[a] = min(candidates)

    per_vendor: dict[int, dict[int, datetime]] = defaultdict(dict)
    for a, cve in pairs:
        if a not in data.advisories:
            continue
        if work:
            own = [d for row in rows.get((a, cve), ()) for d in row_dates(row)]
            moment = min(own) if own else first_work.get(a)
        else:
            moment = data.published(a)
        if moment is None:
            continue
        seen = per_vendor[data.advisories[a].vendor_id]
        seen[cve] = min(seen.get(cve, moment), moment)
    out: dict[int, Counter] = {}
    for vendor_id, by_cve in per_vendor.items():
        counter: Counter = Counter()
        for moment in by_cve.values():
            day = _day(moment)
            counter[(day.year, day.month)] += 1
        out[vendor_id] = counter
    return out


def _vendor_charts(data: Data, order: list[int], groups: list[tuple[str, Measures]],
                   items: list[Item], advisory_ids: Iterable[int]) -> list[dict]:
    """The per-vendor charts (both bases; client based: the chosen clients'
    vendors): Remediation (hours) per vendor, Total CVEs reported per
    vendor, CVE trend. groups: (vendor name, its Measures) in `order`."""
    names = [name for name, _ in groups]
    months = _months(data.request.date_from, data.request.date_to)
    per_vendor = _cve_months(data, items, advisory_ids)
    return [
        _bar("remediation_per_vendor", "Remediation (hours) per vendor", names,
             [("Remediation", [_h(m.remediation) for _, m in groups])], integer=False),
        _pie("cves_per_vendor", "Total CVEs reported per vendor",
             [(name, m.cve_count) for name, m in groups], slice_labels=True),
        _combo("cve_trend", "CVE trend", names, months, [per_vendor.get(v, Counter()) for v in order]),
    ]


def _h(minutes: int) -> float:
    return round(minutes / 60, 2)


def all_selected(db: Session, request: ReportRequest) -> bool:
    """No ids (the API's "all"), or every client / vendor there is."""
    if not request.ids:
        return True
    model = Client if request.base == "client" else Vendor
    return len(request.ids) >= db.scalar(select(func.count()).select_from(model))


# The result / export header names at most this many, then "+N more".
SELECTION_NAMES = 10


def selection_label(data: Data, everything: bool) -> str:
    """The result and the PDF / Excel header: "All clients" / "All
    vendors", else the chosen names (A-Z), the first 10 and "+N more"."""
    if everything:
        return "All clients" if data.request.base == "client" else "All vendors"
    names = sorted((data.clients if data.request.base == "client" else data.vendors).values(), key=str.lower)
    more = len(names) - SELECTION_NAMES
    return ", ".join(names[:SELECTION_NAMES]) + (f" +{more} more" if more > 0 else "")


def build(db: Session, request: ReportRequest, *, user: User, detail_limit: int | None = SCREEN_DETAIL_ROWS) -> dict:
    data = load(db, request)
    report = build_client(data, detail_limit) if request.base == "client" else build_vendor(data, detail_limit)
    labels = dict((k, label) for k, label, _ in FACTORS[request.base])
    chart_labels = dict((k, label) for k, label, _ in CHARTS[request.base])
    generated = datetime.now(LOCAL_TZ)
    everything = all_selected(db, request)
    report["meta"] = {
        "title": "Client based report" if request.base == "client" else "Vendor based report",
        "base": request.base,
        "selection": selection_label(data, everything),
        "date_from": dmy(request.date_from),
        "date_to": dmy(request.date_to),
        "basis": request.basis,
        "basis_label": BASIS_LABELS[request.basis],
        "status_filter": status_filter_label(request),
        "factors": [labels[f] for f in request.factors],
        "charts": [chart_labels[c] for c in request.charts],
        "analysis_minutes": analysis_minutes(),
        "remediation_note": REMEDIATION_NOTE,
        "calendar": data.calendar,
        "generated_at": generated.strftime("%d-%m-%Y %H:%M"),
        "generated_by": user.username,
    }
    report["tables"] = [hide_columns(t, request.hidden_columns.get(t["key"], ())) if t["key"] in CHOOSABLE_TABLES
                        else t for t in report["tables"]]
    report["charts"] = [c for c in report["charts"] if c["key"] in request.charts]
    report["charts"].sort(key=lambda c: request.charts.index(c["key"]))
    return report


def _status_columns() -> list[dict]:
    return [_col("Not checked"), _col("Affected"), _col("Not affected"), _col("Not affected (automatic)"),
            _col("Reviewing"), _col("Scheduled"), _col("Updated")]


def _status_values(m: Measures) -> list:
    s = m.status
    return [s["not_checked"], s["REVIEWING"] + s["SCHEDULED"] + s["UPDATED"], s["na_hand"], s["na_auto"],
            s["REVIEWING"], s["SCHEDULED"], s["UPDATED"]]


def _summary(m: Measures, factors: set[str], data: Data, vendor: bool) -> tuple[list[dict], list]:
    """The summary row's columns and values for these factors."""
    columns, values = [], []

    def add(label, kind, value):
        columns.append(_col(label, kind))
        values.append(value)

    if not vendor and "concerned" in factors or vendor and "counts" in factors:
        add("Advisories", "int", len(m.advisory_ids))
        add("CVEs", "int", m.cve_count)
    if vendor and "clients" in factors:
        add("Clients with the vendor", "int", m.clients_with_vendor)
    # One factor each: only the ticked ones add their column.
    for i, key in enumerate(OUTCOME_FACTORS):
        if vendor and key in factors:
            add(OUTCOME_LABELS[i] + " clients", "int", m.outcome[i])
    if not vendor and "statuses" in factors:
        for column, value in zip(_status_columns(), _status_values(m)):
            add(column["label"], "int", value)
    if vendor and "workflow" in factors:
        statuses = Counter((data.advisories[a].tracking.status if data.advisories[a].tracking else "NEW")
                           for a in m.advisory_ids)
        for key, label in WORKFLOW:
            add(label, "int", statuses[key])
    if vendor and "manual" in factors:
        add("Manual severity", "int", sum(1 for a in m.advisory_ids if data.advisories[a].tracking
                                          and data.advisories[a].tracking.manual_severity))
        add("Manual CVSS", "int", sum(1 for a in m.advisory_ids if data.advisories[a].tracking and (
            data.advisories[a].tracking.cvss_override is not None or data.advisories[a].tracking.cvss_na)))
    if "open_done" in factors:
        add("Affected items", "int", len(m.affected_items))
        add("Open", "int", len(m.open_items))
        add("Done", "int", len(m.done_items))
    if "planned" in factors and data.calendar:
        add("Planned", "int", len(m.planned))
        add("Overdue", "int", len(m.overdue))
    if "unassigned" in factors:
        add("Unassigned open items", "int", m.unassigned)
    if "critical_open" in factors:
        add("Critical / High open CVEs", "int", m.critical_open)
    if "analysis" in factors:
        add("Analysis items", "int", len(m.analysis_items))
        add("Analysis time", "minutes", m.analysis)
    if "remediation" in factors:
        add("Remediation time", "minutes", m.remediation)
    if "total" in factors:
        add("Total time", "minutes", m.total)
    if "reaction" in factors:
        add("Published → first decision (days)", "days", m.reaction)
    if "published_to_updated" in factors:
        add("Published → Updated (days)", "days", m.published_to_updated)
    if not vendor and "scheduled_to_updated" in factors:
        add("Scheduled → Updated (days)", "days", m.scheduled_to_updated)
    return columns, values


PEOPLE_NOTE = ("Time is credited to the assigned person; if nobody was assigned, to the person who recorded it. "
               "Advisory work time (part of remediation): to the person who entered it. "
               "Review / Scheduled assigned: current assignees. Status changes: who made them.")


def _people(data: Data, groups: list[tuple[str, list[Item], list[int]]], first: str) -> dict:
    """Per person. Time goes to the assigned person (Data.credited):
    remediation to the Scheduled stage's person when the CVE was set
    Updated, analysis to the Review stage's person at the first decision;
    the advisory work time (remediation; client base: each Affected item's
    share) to the person who entered it. "Items handled" = the items
    credited to them (advisory work isn't an item). Status changes: who
    really made them. A group: name, its items, its advisories."""
    rows = []
    for name, items, advisory_ids in groups:
        keys = {(i.client_id, i.advisory_id) for i in items}
        review, update, changes = Counter(), Counter(), Counter()
        analysis, remediation = Counter(), Counter()
        handled: dict[str, set[tuple[int, int]]] = defaultdict(set)
        for item in items:
            people = data.assignees.get((item.advisory_id, item.client_id), {})
            if people.get("review"):
                review[people["review"]] += 1
            if people.get("update"):
                update[people["update"]] += 1
        for client_id, advisory_id, actor in data.status_changes:
            if (client_id, advisory_id) in keys and actor and actor != "system":
                changes[actor] += 1
        for item in items:
            # The item's remediation time: the Scheduled person when its
            # last CVE was set Updated.
            entry = data.item_time(item)
            if entry is None:
                continue
            value, recorded_at, by = entry
            marked = [_utc(r.marked_at) for r in item.rows if r.state == "UPDATED" and r.marked_at]
            person = data.credited(item.advisory_id, item.client_id, "update",
                                   max(marked) if marked else recorded_at, by)
            remediation[person] += value
            handled[person].add((item.client_id, item.advisory_id))
        if data.request.base == "vendor":
            for advisory_id in set(advisory_ids):
                if entry := data.advisory_work_in(advisory_id):
                    remediation[entry[1]] += entry[0]
        else:
            for item in items:
                if share := data.advisory_share(item):
                    remediation[share[1]] += share[0]
        for item in Measures(data, items, [i.advisory_id for i in items]).analysis_items:
            person = data.credited(item.advisory_id, item.client_id, "review", item.first_decision,
                                   data.decided_by.get((item.client_id, item.advisory_id)))
            analysis[person] += analysis_minutes()
            handled[person].add((item.client_id, item.advisory_id))
        people = set(review) | set(update) | set(changes) | set(handled) | set(remediation)
        for person in sorted(people, key=str.lower):
            rows.append([name, person, review[person], update[person], changes[person], len(handled[person]),
                         analysis[person], _minutes(remediation[person])])
    return _table("people", "Who worked on it",
                  [_col(first, "text"), _col("Person", "text"), _col("Review assigned"), _col("Scheduled assigned"),
                   _col("Status changes in the range"), _col("Items handled"), _col("Analysis time", "minutes"),
                   _col("Remediation time", "minutes")], rows, PEOPLE_NOTE)


def _trend_note(data: Data, vendor: bool) -> str:
    """What the per-month numbers count: only this report's advisories
    (its clients / vendors, date filter and status filters)."""
    request = data.request
    if vendor:
        scope = "the chosen vendors' advisories" if request.ids else "every vendor's advisories"
    else:
        scope = ("advisories of the chosen clients' vendors" if request.ids
                 else "advisories of every client's vendors")
    if request.basis == "work":
        scope += " that had client work in the range"
        grouping = ("by the month the work was done: a CVE decision (first Affected / Not affected) or "
                    "Updated (the Done on date when one was entered)")
    else:
        scope += " published in the range"
        grouping = "by the month the advisory was published (its decisions and updates whenever they were done)"
    filters = status_filter_label(request)
    filters = "" if filters == "All statuses" else f"; status filter: {filters}"
    return (f"Only the advisories in this report: {scope}{filters}; not every advisory collected. Grouped "
            f"{grouping}. Months with nothing show 0.")


def _trend(data: Data, items: list[Item], advisory_ids: Iterable[int], vendor: bool) -> tuple[dict, dict]:
    """Per month, every month of the range (0 included). Advisory
    published date: everything by the advisory's published month. Date of
    the work: by the month the work was done (decisions; Updated = its
    Done on when entered); an advisory counts in each month it had work."""
    months = _months(data.request.date_from, data.request.date_to)
    work = data.request.basis == "work"
    advisories: dict[tuple[int, int], set[int]] = defaultdict(set)
    decisions, updated = Counter(), Counter()

    def month(value) -> tuple[int, int] | None:
        day = _day(value)
        return (day.year, day.month) if day else None

    if not work:
        for a in set(advisory_ids):
            if data.in_range(data.published(a)):
                advisories[month(data.published(a))].add(a)
    for item in items:
        published = month(data.published(item.advisory_id))
        for row in item.rows:
            decided = row.first_decision is not None and (not work or data.in_range(row.first_decision))
            done = row.state == "UPDATED" and row.updated_at is not None and (
                not work or data.in_range(row.updated_at))
            if work:
                if decided:
                    decisions[month(row.first_decision)] += 1
                    advisories[month(row.first_decision)].add(item.advisory_id)
                if done:
                    updated[month(row.updated_at)] += 1
                    advisories[month(row.updated_at)].add(item.advisory_id)
            elif published is not None:
                decisions[published] += decided
                updated[published] += done
    labels = [f"{m:02d}-{y}" for y, m in months]
    if work:
        columns = ["Advisories with work that month", "CVE decisions that month", "CVEs Updated that month"]
        by = "by month of the work"
    else:
        columns = ["Advisories published that month", "CVE decisions on them", "CVEs Updated on them"]
        by = "by published month"
    rows = [[label, len(advisories[ym]), decisions[ym], updated[ym]] for label, ym in zip(labels, months)]
    # Short: the title is also the Excel sheet's name (31 characters).
    table = _table("trend", "Per month (work date)" if work else "Per month (published date)", [_col("Month", "text"), *[_col(c) for c in columns]], rows,
                   _trend_note(data, vendor))
    if vendor:
        chart = _bar("per_month", f"Advisories in this report, {by}", labels,
                     [(columns[0], [len(advisories[ym]) for ym in months])])
    else:
        chart = _bar("per_month", f"CVE decisions and updates in this report, {by}", labels,
                     [(columns[1], [decisions[ym] for ym in months]), (columns[2], [updated[ym] for ym in months])])
    return table, chart


def _severity_table(groups: list[tuple[str, Measures]], first: str) -> dict:
    rows = []
    for name, m in groups:
        advisories, cves = m.advisories_by_severity(), m.cves_by_severity()
        for severity in SEVERITIES:
            if advisories[severity] or cves[severity]:
                rows.append([name, severity, advisories[severity], cves[severity]])
    return _table("severity", "Per severity", [_col(first, "text"), _col("Severity", "text"), _col("Advisories"),
                                              _col("CVEs")], rows)


def _cut(rows: list[list], limit: int | None) -> tuple[list[list], str]:
    if limit is not None and len(rows) > limit:
        return rows[:limit], f"First {limit:,} of {len(rows):,} rows; narrow the selection or export for more."
    return rows, ""


def build_client(data: Data, detail_limit: int | None) -> dict:
    factors = set(data.request.factors)
    by_client: dict[int, list[Item]] = defaultdict(list)
    for item in data.items.values():
        by_client[item.client_id].append(item)
    order = sorted(data.clients, key=lambda c: data.clients[c].lower())
    groups = [(data.clients[c], Measures(data, by_client[c], [i.advisory_id for i in by_client[c]])) for c in order]
    everything = Measures(data, list(data.items.values()), [i.advisory_id for i in data.items.values()])

    tables, charts = [], []
    columns, rows = [_col("Client", "text")], []
    for name, m in groups:
        cols, values = _summary(m, factors, data, vendor=False)
        rows.append([name] + values)
    columns += _summary(everything, factors, data, vendor=False)[0]
    if len(columns) > 1:
        total = ["All selected"] + _summary(everything, factors, data, vendor=False)[1]
        tables.append(_table("summary", "Summary per client", columns, rows + ([total] if len(rows) > 1 else [])))

    if "concerned" in factors:
        per_vendor = []
        for client_id in order:
            counts: dict[int, set[int]] = defaultdict(set)
            cve_rows: Counter = Counter()
            for item in by_client[client_id]:
                vendor_id = data.advisories[item.advisory_id].vendor_id
                counts[vendor_id].add(item.advisory_id)
                cve_rows[vendor_id] += len(item.rows)
            for vendor_id, advisory_ids in sorted(counts.items(), key=lambda kv: data.vendors[kv[0]].lower()):
                per_vendor.append([data.clients[client_id], data.vendors[vendor_id], len(advisory_ids),
                                   cve_rows[vendor_id]])
        tables.append(_table("per_vendor", "Advisories and CVEs per vendor",
                             [_col("Client", "text"), _col("Vendor", "text"), _col("Advisories"), _col("CVEs")],
                             per_vendor))
    if "severity" in factors:
        tables.append(_severity_table(groups, "Client"))
    if "people" in factors:
        tables.append(_people(data, [(data.clients[c], by_client[c], [i.advisory_id for i in by_client[c]])
                                     for c in order], "Client"))
    trend_table, trend_chart = _trend(data, list(data.items.values()), [i.advisory_id for i in data.items.values()],
                                      vendor=False)
    if "trend" in factors:
        tables.append(trend_table)
    if "detail" in factors:
        detail = []
        for client_id in order:
            for item in sorted(by_client[client_id], key=lambda i: (data.published(i.advisory_id) or data.start),
                               reverse=True):
                advisory = data.advisories[item.advisory_id]
                planned = data.schedules.get((item.advisory_id, item.client_id))
                cve_info = {c[0]: c for c in data.cves.get(item.advisory_id, ())}
                # The item's one remediation time, on its first CVE row only
                # (a column sum stays the items' total).
                item_entry = data.times.get((client_id, item.advisory_id))
                for index, row in enumerate(item.rows):
                    cve = cve_info[row.cve_id]
                    time_row = item_entry if index == 0 else None
                    detail.append([
                        data.clients[client_id], data.vendors[advisory.vendor_id], advisory.advisory_id,
                        advisory.title, cve[1], row_severity(advisory, cve[3]),
                        row_cvss(advisory, cve[2]),
                        STATUS_LABELS[row.state], dmy(data.published(item.advisory_id)), dmy(row.first_decision),
                        dmy(row.scheduled_at), dmy(row.updated_at) if row.state == "UPDATED" else "",
                        dmy(planned) if data.calendar else "", time_row[0] if time_row else None,
                    ])
        # The Vendor header filter: every vendor in the list (before the
        # screen cut, A-Z) for its dropdown; hidden ones' rows left out here,
        # before the row limit (PDF / Excel hold all the ticked vendors' rows).
        vendors_in_list = sorted({row[1] for row in detail}, key=str.lower)
        hidden_vendors = set(data.request.hidden_vendors) & set(vendors_in_list)
        filter_note = ""
        if hidden_vendors:
            detail = [row for row in detail if row[1] not in hidden_vendors]
            shown = [v for v in vendors_in_list if v not in hidden_vendors]
            filter_note = (f"Vendors shown ({len(shown)} of {len(vendors_in_list)}): "
                           + (", ".join(shown) if shown else "none") + ".")
        # Time spent: the time entered for that client CVE (the client's share
        # of the advisory work time is in the remediation totals only).
        rows_, note = _cut(detail, detail_limit)
        note = " ".join(n for n in (filter_note, note) if n)
        table = _table("detail", "Detail list", [
            _col("Client", "text"), _col("Vendor", "text"), _col("Advisory", "text"), _col("Title", "text"),
            _col("CVE", "text"), _col("Severity", "text"), _col("CVSS", "cvss"), _col("Client status", "text"),
            _col("Published", "text"), _col("First decision", "text"), _col("Scheduled", "text"),
            _col("Updated", "text"), _col("Planned", "text"), _col("Time spent", "minutes")], rows_, note)
        table["total_rows"] = len(detail)
        table["vendors"] = vendors_in_list
        tables.append(table)

    # Charts (all computed; build() keeps the chosen ones).
    per_vendor_count: Counter = Counter()
    for advisory_id in {i.advisory_id for i in data.items.values()}:
        per_vendor_count[data.vendors[data.advisories[advisory_id].vendor_id]] += 1
    charts.append(_pie("advisories_per_vendor", "Advisories per vendor", per_vendor_count.most_common()))
    severity = Counter()
    for item in data.items.values():
        for row in item.rows:
            severity[everything.severity_of(row)] += 1
    charts.append(_pie("cves_per_severity", "CVEs per severity", [(s, severity[s]) for s in SEVERITIES]))
    charts.append(_pie("client_statuses", "Client statuses",
                       [(STATUS_LABELS[k], everything.status[k]) for k in STATUS_LABELS]))
    names = [name for name, _ in groups]
    charts.append(_bar("time_per_client", "Time per client (hours)", names,
                       [("Remediation", [_h(m.remediation) for _, m in groups]),
                        ("Analysis", [_h(m.analysis) for _, m in groups])], integer=False))
    charts.append(_bar("open_done_per_client", "Open vs done per client", names,
                       [("Open", [len(m.open_items) for _, m in groups]),
                        ("Done", [len(m.done_items) for _, m in groups])]))
    charts.append(trend_chart)
    # Per vendor (the chosen clients' vendors), over the chosen clients' items.
    by_vendor: dict[int, list[Item]] = defaultdict(list)
    for item in data.items.values():
        by_vendor[data.advisories[item.advisory_id].vendor_id].append(item)
    vendor_order = sorted(data.vendors, key=lambda v: data.vendors[v].lower())
    vendor_groups = [(data.vendors[v], Measures(data, by_vendor[v], [i.advisory_id for i in by_vendor[v]]))
                     for v in vendor_order]
    charts += _vendor_charts(data, vendor_order, vendor_groups, list(data.items.values()),
                             [i.advisory_id for i in data.items.values()])
    return {"tables": tables, "charts": charts}


def build_vendor(data: Data, detail_limit: int | None) -> dict:
    factors = set(data.request.factors)
    by_vendor_items: dict[int, list[Item]] = defaultdict(list)
    for item in data.items.values():
        by_vendor_items[data.advisories[item.advisory_id].vendor_id].append(item)
    by_vendor_advisories: dict[int, list[int]] = defaultdict(list)
    for advisory in data.advisories.values():
        by_vendor_advisories[advisory.vendor_id].append(advisory.id)
    order = sorted(data.vendors, key=lambda v: data.vendors[v].lower())

    def measures(vendor_ids: list[int]) -> Measures:
        items = [i for v in vendor_ids for i in by_vendor_items[v]]
        m = Measures(data, items, [a for v in vendor_ids for a in by_vendor_advisories[v]])
        m.clients_with_vendor = len({c for c, vs in data.links.items() if vs & set(vendor_ids)})
        per_client: dict[int, list[Item]] = defaultdict(list)
        for item in items:
            per_client[item.client_id].append(item)
        affected = {c for c, its in per_client.items() if any(i.is_affected for i in its)}
        updated = {c for c in affected if all(i.done for i in per_client[c] if i.is_affected)}
        not_affected = {c for c, its in per_client.items() if c not in affected
                        and any(r.state in ("na_hand", "na_auto") for i in its for r in i.rows)}
        m.outcome = (len(affected), len(not_affected), len(updated))
        return m

    groups = [(data.vendors[v], measures([v])) for v in order]
    everything = measures(order)
    tables, charts = [], []
    columns = [_col("Vendor", "text")] + _summary(everything, factors, data, vendor=True)[0]
    rows = [[name] + _summary(m, factors, data, vendor=True)[1] for name, m in groups]
    if len(columns) > 1:
        if len(rows) > 1:
            rows.append(["All selected"] + _summary(everything, factors, data, vendor=True)[1])
        tables.append(_table("summary", "Summary per vendor", columns, rows,
                             "Clients: affected = at least one CVE affected; updated = all its affected CVEs "
                             "Updated; not affected = none affected and at least one marked Not affected."))
    if "severity" in factors:
        tables.append(_severity_table(groups, "Vendor"))
    if "people" in factors:
        tables.append(_people(data, [(data.vendors[v], by_vendor_items[v], by_vendor_advisories[v]) for v in order],
                              "Vendor"))
    trend_table, trend_chart = _trend(data, list(data.items.values()), list(data.advisories), vendor=True)
    if "trend" in factors:
        tables.append(trend_table)
    if "detail" in factors:
        detail = []
        for vendor_id in order:
            items_by_advisory: dict[int, list[Item]] = defaultdict(list)
            for item in by_vendor_items[vendor_id]:
                items_by_advisory[item.advisory_id].append(item)
            for advisory_id in sorted(by_vendor_advisories[vendor_id],
                                      key=lambda a: data.published(a) or data.start, reverse=True):
                advisory = data.advisories[advisory_id]
                its = items_by_advisory.get(advisory_id, [])
                # Client time + the advisory work time (remediation).
                minutes = sum(entry[0] for i in its if (entry := data.times.get((i.client_id, i.advisory_id)))
                              and (data.kept is None or any(r.state == "UPDATED" for r in i.rows)))
                minutes += data.advisory_work.get(advisory_id, (0,))[0]
                detail.append([
                    data.vendors[vendor_id], advisory.advisory_id, advisory.title, advisory_severity(advisory),
                    effective_cvss(advisory), (advisory.tracking.status if advisory.tracking else "NEW").replace("_", " ")
                    .capitalize(), dmy(data.published(advisory_id)), (len({r.cve_id for i in its for r in i.rows}) if data.kept is not None
                                                      else len(data.cves.get(advisory_id, ()))),
                    sum(1 for i in its if i.is_affected), sum(1 for i in its if i.done), minutes,
                ])
        rows_, note = _cut(detail, detail_limit)
        table = _table("detail", "Detail list", [
            _col("Vendor", "text"), _col("Advisory", "text"), _col("Title", "text"), _col("Severity", "text"),
            _col("CVSS", "cvss"), _col("Workflow status", "text"), _col("Published", "text"), _col("CVEs"),
            _col("Affected clients"), _col("Updated clients"), _col("Remediation time", "minutes")], rows_, note)
        table["total_rows"] = len(detail)
        tables.append(table)

    names = [name for name, _ in groups]
    charts.append(_pie("advisories_per_vendor", "Advisories per vendor",
                       [(name, len(m.advisory_ids)) for name, m in groups]))
    charts.append(_pie("advisories_per_severity", "Advisories per severity",
                       [(s, everything.advisories_by_severity()[s]) for s in SEVERITIES]))
    statuses = Counter((data.advisories[a].tracking.status if data.advisories[a].tracking else "NEW")
                       for a in everything.advisory_ids)
    charts.append(_pie("workflow_status", "Workflow status", [(label, statuses[key]) for key, label in WORKFLOW]))
    charts.append(_bar("time_per_vendor", "Time per vendor (hours)", names,
                       [("Remediation", [_h(m.remediation) for _, m in groups]),
                        ("Analysis", [_h(m.analysis) for _, m in groups])], integer=False))
    # The ticked client factors' bars; none ticked: all three.
    outcomes = [i for i, key in enumerate(OUTCOME_FACTORS) if key in factors] or [0, 1, 2]
    charts.append(_bar("clients_per_vendor", "Clients per vendor", names,
                       [(OUTCOME_LABELS[i], [m.outcome[i] for _, m in groups]) for i in outcomes]))
    charts.append(trend_chart)
    charts += _vendor_charts(data, order, groups, list(data.items.values()), list(data.advisories))
    return {"tables": tables, "charts": charts}


def options(db: Session, base: str) -> dict:
    """What the Reports page offers: the clients or vendors to choose,
    the factors and charts, and the analysis time setting."""
    if base not in BASES:
        raise ReportError("Base must be client or vendor")
    if base == "client":
        choices = sorted(({"id": c.id, "name": c.name or f"Client {c.id}"} for c in db.scalars(select(Client))),
                         key=lambda c: c["name"].lower())
    else:
        choices = [{"id": v, "name": n} for v, n in db.execute(select(Vendor.id, Vendor.name).order_by(Vendor.name))]
    return {
        "base": base,
        "choices": choices,
        "factors": [{"key": k, "label": label, "group": group} for k, label, group in FACTORS[base]
                    if k != "planned" or patch_schedule.enabled()],
        "charts": [{"key": k, "label": label, "type": kind} for k, label, kind in CHARTS[base]],
        "analysis_minutes": analysis_minutes(),
        "default_basis": "work" if base == "client" else "published",
    }
