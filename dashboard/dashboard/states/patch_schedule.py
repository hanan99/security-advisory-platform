"""Patch scheduling (TRIAL; docs/patch-calendar-trial.md): the feature
switch as the API reports it, the scheduling dialog, the Calendar page,
the dashboard card and the planned dates the other pages show.

The API decides everything: while the trial is off its routes answer 404
(this module then shows nothing), and a status change that makes an item
Scheduled without a date gets 409 "planned_date_required" -- the page
then opens the dialog here, which sends the same change again with the
date. Cancel sends nothing, so nothing changes.

"Cancel schedule" (CancelScheduleState) asks first, then the API removes
the date and moves the item back to Reviewing in one step."""

import calendar
import json
from datetime import date, datetime, time, timedelta, timezone
from typing import TypedDict
from zoneinfo import ZoneInfo

import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..utils import api_client

LOCAL_TZ = ZoneInfo("Europe/Rome")
# The fixed slots (Europe/Rome), by start time, in day order; the API
# stores exactly the chosen ones (app/services/patch_schedule.SLOTS).
SLOTS = (("08:30", "10:30"), ("10:30", "12:30"), ("12:30", "14:00"), ("14:00", "16:00"), ("16:00", "18:00"))
SLOT_ENDS = dict(SLOTS)
LUNCH = "12:30"
LUNCH_LABEL = "Lunch break"
# "Whole day": the four 2-hour slots (the lunch slot is inside it).
WORK_SLOTS = ("08:30", "10:30", "14:00", "16:00")
WHOLE_DAY_LABEL = "08:30–18:00"
ALL = "all"
WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
STATUS_LABELS = {"SCHEDULED": "Scheduled", "UPDATED": "Updated"}
# An event's kind (its colour, icon and label: components/patch_status.py).
KIND_LABELS = {"scheduled": "Scheduled", "updated": "Updated", "overdue": "Overdue"}


def event_kind(status, overdue) -> str:
    """"overdue" (Scheduled, planned day passed), "updated" or
    "scheduled"."""
    if overdue:
        return "overdue"
    return "updated" if status == "UPDATED" else "scheduled"


def minutes_label(minutes) -> str:
    """"5h 40m", "2h", "45m"; "" for none."""
    if not minutes:
        return ""
    hours, rest = divmod(int(minutes), 60)
    if hours and rest:
        return f"{hours}h {rest}m"
    return f"{hours}h" if hours else f"{rest}m"


# ------------------------------------------------------------------
# Helpers for the other pages
# ------------------------------------------------------------------

def _parse(value) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(LOCAL_TZ)


def slot_label(start: str) -> str:
    """"08:30–10:30"; the lunch slot "12:30–14:00 (Lunch break)"."""
    return f"{start}–{SLOT_ENDS[start]}" + (f" ({LUNCH_LABEL})" if start == LUNCH else "")


def is_whole_day(slots) -> bool:
    """The four 2-hour slots are all chosen (with or without lunch)."""
    return bool(slots) and all(s in slots for s in WORK_SLOTS)


def slots_text(slots) -> str:
    """The chosen slots: "08:30–10:30, 14:00–16:00" / "whole day"; ""
    for none."""
    chosen = [start for start, _ in SLOTS if start in (slots or ())]
    if not chosen:
        return ""
    if is_whole_day(chosen):
        return "whole day"
    return ", ".join(slot_label(start) for start in chosen)


def time_range(starts_at, ends_at, slots=None) -> str:
    """The chosen slots (slots_text); a date from before the slots:
    "09:30–10:30" / "09:30" (Europe/Rome)."""
    if slots:
        return slots_text(slots)
    start, end = _parse(starts_at), _parse(ends_at)
    if start is None:
        return ""
    return start.strftime("%H:%M") + (f"–{end.strftime('%H:%M')}" if end else "")


def planned_label(starts_at, ends_at, slots=None) -> str:
    """"30-10-2026 08:30–10:30, 14:00–16:00" / "30-10-2026 whole day";
    a date from before the slots: "15-10-2026 09:30–10:30" (Europe/Rome)."""
    start = _parse(starts_at)
    if start is None:
        return ""
    return f"{start.strftime('%d-%m-%Y')} {time_range(starts_at, ends_at, slots)}"


def slot_over(day: str, start: str, now: datetime | None = None) -> bool:
    """The slot of this day (ISO) is already over (Europe/Rome): it can't
    be chosen. One in progress still can."""
    if not day:
        return False
    end = datetime.combine(date.fromisoformat(day), time.fromisoformat(SLOT_ENDS[start]), tzinfo=LOCAL_TZ)
    return end <= (now or datetime.now(timezone.utc)).astimezone(LOCAL_TZ)


def toggle_slot(chosen: list[str], start: str, day: str, now: datetime | None = None) -> list[str]:
    """One click selects a slot, another unselects it; a slot that is
    over is left alone. Kept in day order."""
    if start not in SLOT_ENDS or (start not in chosen and slot_over(day, start, now)):
        return list(chosen)
    picked = set(chosen) ^ {start}
    return [s for s, _ in SLOTS if s in picked]


def toggle_whole_day(chosen: list[str], day: str, now: datetime | None = None) -> list[str]:
    """"Whole day": the four 2-hour slots, or none of them when all four
    are chosen (the lunch slot is left as it is). Not while one of them
    is over (today)."""
    if is_whole_day(chosen):
        return [s for s in chosen if s not in WORK_SLOTS]
    if any(slot_over(day, s, now) for s in WORK_SLOTS):
        return list(chosen)
    picked = set(chosen) | set(WORK_SLOTS)
    return [s for s, _ in SLOTS if s in picked]


async def planned_dates(state: rx.State, pairs) -> dict[str, dict]:
    """"<advisory id>-<client id>" -> {"label", "overdue"} for the rows a
    page shows; {} while the trial is off (404) or on any error."""
    pairs = sorted({(int(a), int(c)) for a, c in pairs})
    if not pairs:
        return {}
    result: dict[str, dict] = {}
    try:
        async with api_client(state=state, timeout=10.0) as client:
            for start in range(0, len(pairs), 500):
                response = await client.get(
                    f"{API_BASE_URL}/api/patch-schedule/dates",
                    params=[("item", f"{a}:{c}") for a, c in pairs[start:start + 500]],
                )
                if response.status_code == 404:
                    return {}
                response.raise_for_status()
                for row in response.json():
                    result[f"{row['advisory_id']}-{row['client_id']}"] = {
                        "label": planned_label(row.get("starts_at"), row.get("ends_at"), row.get("slots")),
                        "overdue": bool(row.get("overdue")),
                    }
    except (httpx.HTTPError, ValueError, KeyError):
        return {}
    return result


def planned_date_required(response: httpx.Response) -> dict | None:
    """The API's 409 detail when a change needs a planned date."""
    if response.status_code != 409:
        return None
    try:
        detail = response.json().get("detail")
    except ValueError:
        return None
    if isinstance(detail, dict) and detail.get("code") == "planned_date_required":
        return detail
    return None


class PlannedDateNeeded(Exception):
    """Raised by a page's request helper on that 409: the change (path,
    body) to send again from the dialog, with the date."""

    def __init__(self, detail: dict, path: str, body: dict):
        super().__init__("A planned date is required to move to Scheduled")
        self.detail, self.path, self.body = detail, path, body


def _error_text(response: httpx.Response) -> str:
    try:
        detail = response.json().get("detail")
    except ValueError:
        detail = None
    if isinstance(detail, dict):
        detail = detail.get("message")
    return str(detail or f"HTTP {response.status_code}")


# ------------------------------------------------------------------
# Feature switch
# ------------------------------------------------------------------

class PatchFeatureState(rx.State):
    """Whether the trial is on (the API's /api/features), loaded by the
    sidebar on every page. Off (or unknown): nothing of it is shown."""

    enabled: bool = False

    @rx.event
    async def load_feature(self):
        try:
            async with api_client(state=self, timeout=10.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/features")
            self.enabled = response.status_code == 200 and bool(response.json().get("patch_calendar"))
        except Exception:
            self.enabled = False


# ------------------------------------------------------------------
# Events (dialog and Calendar)
# ------------------------------------------------------------------

def _marked_updated(data: dict) -> str:
    """When the item was marked Updated and by whom."""
    if data.get("status") != "UPDATED":
        return ""
    when = _parse(data.get("marked_updated_at"))
    who = str(data.get("marked_updated_by") or "")
    label = when.strftime("%d-%m-%Y %H:%M") if when else "Date unknown"
    return f"{label} by {who}" if who else f"{label} (by unknown)"


def _time_spent(data: dict) -> str:
    """The item's one remediation time (per CVE only for an old API
    answer that still lists them)."""
    total = minutes_label(data.get("time_minutes"))
    if not total:
        return ""
    per_cve = ", ".join(f"{t['cve_id']}: {minutes_label(t['minutes'])}" for t in data.get("cve_times") or [])
    return f"{total} ({per_cve})" if per_cve else total


class CalEvent(TypedDict):
    key: str
    advisory_id: int
    client_id: int
    client: str
    advisory: str
    title: str
    vendor: str
    cves: str
    day: str
    start: str
    end: str
    # The chosen slots' start times ([] for a date from before them).
    slots: list[str]
    time_label: str
    assignee: str
    status_label: str
    overdue: bool
    # "scheduled" / "updated" / "overdue" and its label.
    kind: str
    kind_label: str
    href: str
    chip: str
    line: str
    # Not a planned date: an Updated item's "Done on".
    done_on: bool


def done_on_label(starts_at, ends_at, slots) -> str:
    """A Done on: "12-11-2026 08:30–10:30" / "12-11-2026 whole day"; a
    day without a slot: "12-11-2026"."""
    if slots:
        return planned_label(starts_at, ends_at, slots)
    start = _parse(starts_at)
    return start.strftime("%d-%m-%Y") if start else ""


def cal_event(item: dict) -> CalEvent:
    start, end = _parse(item.get("starts_at")), _parse(item.get("ends_at"))
    slots = [str(s) for s in item.get("slots") or []]
    done_on = bool(item.get("done_on"))
    times = time_range(item.get("starts_at"), item.get("ends_at"), slots)
    if done_on and not slots:
        # A Done on day without a slot: the day's row (as "whole day"),
        # no time.
        slots, times, end = list(WORK_SLOTS), "Done on (no time)", None
    assignee = str(item.get("assignee") or "")
    client = str(item.get("client_name") or "")
    advisory = str(item.get("advisory_ref") or "")
    kind = event_kind(item.get("status"), item.get("overdue"))
    kind_label = KIND_LABELS[kind] + (" (Done on)" if done_on else "")
    return {
        "key": f"{item['advisory_id']}-{item['client_id']}",
        "advisory_id": int(item["advisory_id"]),
        "client_id": int(item["client_id"]),
        "client": client,
        "advisory": advisory,
        "title": str(item.get("advisory_title") or ""),
        "vendor": str(item.get("vendor_name") or ""),
        "cves": ", ".join(item.get("cve_ids") or []),
        "day": start.date().isoformat() if start else "",
        "start": start.strftime("%H:%M") if start else "",
        "end": end.strftime("%H:%M") if end else "",
        "slots": slots,
        "time_label": times,
        "assignee": assignee,
        "status_label": STATUS_LABELS.get(str(item.get("status")), str(item.get("status") or "")),
        "overdue": bool(item.get("overdue")),
        "kind": kind,
        "kind_label": kind_label,
        "href": f"/advisories/{item['advisory_id']}",
        "chip": f"{times} {client} · {advisory}",
        # The hover text says the status too (not colour alone).
        "line": f"{kind_label} · {times} · {client} · {advisory} · {assignee or 'Scheduled not assigned'}",
        "done_on": done_on,
    }


async def _fetch_events(state: rx.State, params: list[tuple[str, str]]) -> list[CalEvent] | None:
    """None when the trial is off or on an error (state.error is set)."""
    try:
        async with api_client(state=state, timeout=20.0) as client:
            response = await client.get(f"{API_BASE_URL}/api/patch-schedule/events", params=params)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return [cal_event(item) for item in response.json()]
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        state.error = f"Couldn't load the planned patches: {exc}"
        return None


def _month_grid(year: int, month: int) -> list[date]:
    """Whole weeks (Monday first) covering the month."""
    first = date(year, month, 1)
    start = first - timedelta(days=first.weekday())
    last = date(year, month, calendar.monthrange(year, month)[1])
    end = last + timedelta(days=6 - last.weekday())
    return [start + timedelta(days=i) for i in range((end - start).days + 1)]


def _minutes(hhmm: str) -> int:
    hour, minute = hhmm.split(":")
    return int(hour) * 60 + int(minute)


def covers(event: dict, slot: str) -> bool:
    """The event takes this slot: one of its chosen slots; a date from
    before the slots, when its start-end overlaps it (only its start
    without an end time)."""
    if event.get("slots"):
        return slot in event["slots"]
    if not event.get("start"):
        return False
    start = _minutes(event["start"])
    end = _minutes(event["end"]) if event.get("end") else start + 1
    return start < _minutes(SLOT_ENDS[slot]) and _minutes(slot) < end


# ------------------------------------------------------------------
# Scheduling dialog
# ------------------------------------------------------------------

class DialogDay(TypedDict):
    iso: str
    day: str
    in_month: bool
    today: bool
    past: bool
    selected: bool
    count: int
    lines: list[str]


class DialogSlot(TypedDict):
    # Its start time (what the API gets) and "08:30–10:30".
    start: str
    label: str
    # "Lunch break" for the lunch slot (its tile spans the row), else "".
    name: str
    lunch: bool
    past: bool
    selected: bool
    # "2 other patches in this slot" ("" for none); the patches on hover.
    warning: str
    lines: str


class ScheduleDialogState(rx.State):
    """One dialog for every page: a status change that needs a date
    ("change": the same request is sent again with the date added -- My
    Workspace's item route or the advisory / client page's per-CVE
    route) or a date change ("edit")."""

    open: bool = False
    kind: str = ""
    heading: str = ""
    explanation: str = ""
    item_advisory_id: int = 0
    item_client_id: int = 0
    # The change waiting for its date: API path and JSON body.
    request_path: str = ""
    request_body: str = "{}"
    # The item itself, left out of the clash count.
    item_key: str = ""
    # Opened with the item's current planned date ("Cancel schedule" is
    # offered when editing).
    had_date: bool = False
    origin: str = ""

    year: int = 2026
    month: int = 1
    selected_day: str = ""
    # The chosen slots' start times, in day order.
    chosen: list[str] = []
    note: str = ""
    events: list[CalEvent] = []
    error: str = ""
    saving: bool = False

    # Opening ---------------------------------------------------------

    async def _open(self, *, kind, advisory_id, client_id, heading, origin, current: str | None,
                    slots: list[str] | None = None, note: str = ""):
        self.kind, self.origin = kind, origin
        self.item_advisory_id, self.item_client_id = advisory_id, client_id
        self.item_key = f"{advisory_id}-{client_id}"
        self.heading = heading
        self.error, self.saving = "", False
        self.note = note
        start = _parse(current)
        self.had_date = start is not None
        today = datetime.now(LOCAL_TZ).date()
        if start is not None:
            self.selected_day = start.date().isoformat()
            # A date from before the slots: none chosen (the explanation
            # shows it).
            self.chosen = [s for s, _ in SLOTS if s in (slots or [])]
            shown = start.date()
        else:
            self.selected_day, self.chosen = "", []
            shown = today
        self.year, self.month = shown.year, shown.month
        self.open = True
        await self._load_month()

    @rx.event
    async def open_status_change(self, path: str, body: dict, advisory_id: int, client_id: int,
                                 heading: str, origin: str, detail: dict):
        """After a 409: the change (path, body) sets the first CVE of the
        item(s) in detail["advisory_ids"] to Scheduled (one item: the
        status is per advisory). advisory_id: the item's advisory."""
        items = [int(a) for a in detail.get("advisory_ids") or []]
        if advisory_id not in items and items:
            advisory_id = items[0]
        current = (detail.get("current") or {}).get(str(advisory_id))
        await self._open(kind="change", advisory_id=advisory_id, client_id=client_id,
                         heading=heading, origin=origin, current=current)
        self.request_path = path
        self.request_body = json.dumps(body)
        self.explanation = (
            "Moving to Scheduled needs the planned date, for the whole item: every CVE of this "
            "advisory for the client (but the Not affected ones) gets it. Nothing is saved until you "
            "click Schedule."
        )

    @rx.event
    async def open_edit(self, advisory_id: int, client_id: int, heading: str, origin: str,
                        starts_at: str, ends_at: str, note: str, slots: str = ""):
        """slots: the current ones' start times, comma-separated."""
        chosen = [s for s in slots.split(",") if s]
        await self._open(kind="edit", advisory_id=advisory_id, client_id=client_id, heading=heading,
                         origin=origin, current=starts_at or None, slots=chosen, note=note)
        now = planned_label(starts_at, ends_at, chosen)
        self.explanation = "Change the planned day and time slots." + (f" Now: {now}." if now else "")

    @rx.event
    async def open_edit_item(self, advisory_id: int, client_id: int, heading: str, origin: str):
        """"Set date" / "Change date" from a page row: the current values
        come from the API."""
        starts_at = ends_at = note = slots = ""
        try:
            async with api_client(state=self) as client:
                response = await client.get(f"{API_BASE_URL}/api/patch-schedule/{advisory_id}/{client_id}")
            if response.status_code == 200:
                data = response.json()
                starts_at = str(data.get("starts_at") or "")
                ends_at = str(data.get("ends_at") or "")
                note = str(data.get("note") or "")
                slots = ",".join(str(s) for s in data.get("slots") or [])
        except (httpx.HTTPError, ValueError):
            pass
        return ScheduleDialogState.open_edit(advisory_id, client_id, heading, origin, starts_at, ends_at, note,
                                             slots)

    # Month -----------------------------------------------------------

    async def _load_month(self):
        grid = _month_grid(self.year, self.month)
        events = await _fetch_events(self, [("start", grid[0].isoformat()), ("end", grid[-1].isoformat())])
        self.events = events or []

    @rx.event
    async def prev_month(self):
        self.year, self.month = (self.year - 1, 12) if self.month == 1 else (self.year, self.month - 1)
        await self._load_month()

    @rx.event
    async def next_month(self):
        self.year, self.month = (self.year + 1, 1) if self.month == 12 else (self.year, self.month + 1)
        await self._load_month()

    @rx.var
    def month_label(self) -> str:
        return f"{calendar.month_name[self.month]} {self.year}"

    @rx.var
    def days(self) -> list[DialogDay]:
        today = datetime.now(LOCAL_TZ).date()
        by_day: dict[str, list[str]] = {}
        for event in self.events:
            if event["key"] != self.item_key:
                by_day.setdefault(event["day"], []).append(event["line"])
        return [
            {
                "iso": d.isoformat(),
                "day": str(d.day),
                "in_month": d.month == self.month,
                "today": d == today,
                "past": d < today,
                "selected": d.isoformat() == self.selected_day,
                "count": len(by_day.get(d.isoformat(), [])),
                "lines": by_day.get(d.isoformat(), []),
            }
            for d in _month_grid(self.year, self.month)
        ]

    @rx.event
    def select_day(self, iso: str):
        if date.fromisoformat(iso) < datetime.now(LOCAL_TZ).date():
            return
        if iso != self.selected_day:
            self.selected_day, self.chosen = iso, []

    # Slots -----------------------------------------------------------

    def _day_events(self) -> list[CalEvent]:
        return [e for e in self.events if e["day"] == self.selected_day and e["key"] != self.item_key]

    @rx.var
    def selected_day_label(self) -> str:
        if not self.selected_day:
            return "Pick a day"
        d = date.fromisoformat(self.selected_day)
        return f"{WEEKDAYS[d.weekday()]} {d.strftime('%d-%m-%Y')}"

    @rx.var
    def slots(self) -> list[DialogSlot]:
        if not self.selected_day:
            return []
        events = self._day_events()
        result = []
        for start, end in SLOTS:
            lines = [e["line"] for e in events if covers(e, start)]
            others = len(lines)
            result.append({
                "start": start,
                "label": f"{start}–{end}",
                "name": LUNCH_LABEL if start == LUNCH else "",
                "lunch": start == LUNCH,
                "past": slot_over(self.selected_day, start),
                "selected": start in self.chosen,
                "warning": f"{others} other patch{'es' if others > 1 else ''} in this slot" if others else "",
                "lines": "\n".join(lines),
            })
        return result

    @rx.var
    def whole_day(self) -> bool:
        return is_whole_day(self.chosen)

    @rx.var
    def whole_day_past(self) -> bool:
        """Today, with a slot already over: "Whole day" can't be chosen."""
        return any(slot_over(self.selected_day, s) for s in WORK_SLOTS)

    @rx.event
    def toggle_slot(self, start: str):
        if self.selected_day:
            self.chosen = toggle_slot(self.chosen, start, self.selected_day)

    @rx.event
    def toggle_whole_day(self):
        if self.selected_day:
            self.chosen = toggle_whole_day(self.chosen, self.selected_day)

    @rx.event
    def set_note(self, value: str):
        self.note = value[:200]

    @rx.var
    def can_save(self) -> bool:
        return bool(self.selected_day and self.chosen) and not self.saving

    # Buttons ---------------------------------------------------------

    @rx.event
    def cancel(self):
        """Nothing is sent: the status stays as it was."""
        self.open = False
        self.error = ""

    @rx.event
    def set_open(self, value: bool):
        if not value:
            self.open = False

    @rx.event
    async def save(self):
        if not (self.selected_day and self.chosen):
            self.error = "Pick a day and at least one time slot."
            return
        planned = {"date": self.selected_day, "slots": list(self.chosen), "note": self.note.strip() or None}
        if self.kind == "change":
            url = f"{API_BASE_URL}{self.request_path}"
            body = {**json.loads(self.request_body), "planned": planned}
        else:
            url = f"{API_BASE_URL}/api/patch-schedule/{self.item_advisory_id}/{self.item_client_id}"
            body = planned
        self.saving, self.error = True, ""
        try:
            async with api_client(state=self) as client:
                response = await client.put(url, json=body)
            # The same change also makes an item Updated: the time-spent
            # popup takes over, with the date already in the body.
            from .item_time import TimeSpentDialogState, time_spent_required
            needed = time_spent_required(response) if self.kind == "change" else None
            if needed is not None:
                self.open = False
                return TimeSpentDialogState.open_status_change(self.request_path, body, self.origin, needed)
            if response.status_code >= 400:
                self.error = _error_text(response)
                return
            message = ""
            try:
                message = str(response.json().get("message") or "")
            except (ValueError, AttributeError):
                pass
        except httpx.HTTPError as exc:
            self.error = str(exc)
            return
        finally:
            self.saving = False
        self.open = False
        from .item_time import _as_list
        from .version_note import after_item_change
        path = self.request_path if self.kind == "change" else ""
        return [*_as_list(_after_save(self.origin, message or "Scheduled.")),
                *after_item_change(path, response, self.origin, body)]


class CancelScheduleState(rx.State):
    """"Cancel schedule": a confirmation with an optional reason. The API
    removes the planned date and moves the item back to Reviewing in one
    request; the reason becomes one of the item's notes."""

    open: bool = False
    question: str = ""
    reason: str = ""
    error: str = ""
    saving: bool = False
    item_advisory_id: int = 0
    item_client_id: int = 0
    origin: str = ""

    @rx.event
    async def open_cancel(self, advisory_id: int, client_id: int, origin: str):
        """The client and the date come from the API (what the page shows
        may be older)."""
        self.item_advisory_id, self.item_client_id, self.origin = int(advisory_id), int(client_id), origin
        self.reason, self.error, self.saving = "", "", False
        client_name, when = "this client", ""
        try:
            async with api_client(state=self) as client:
                response = await client.get(f"{API_BASE_URL}/api/patch-schedule/{advisory_id}/{client_id}")
            if response.status_code == 200:
                data = response.json()
                client_name = str(data.get("client_name") or client_name)
                when = planned_label(data.get("starts_at"), data.get("ends_at"), data.get("slots"))
        except (httpx.HTTPError, ValueError):
            pass
        self.question = f"Cancel the patch planned for {client_name}" + (f" on {when}?" if when else "?")
        self.open = True
        closing = []
        if origin == "calendar":
            closing.append(CalendarState.set_detail_open(False))
        return [ScheduleDialogState.set_open(False), *closing]

    @rx.event
    def set_reason(self, value: str):
        self.reason = value

    @rx.event
    def set_open(self, value: bool):
        if not value and not self.saving:
            self.open = False

    @rx.event
    def keep(self):
        """Nothing is sent."""
        self.open = False
        self.error = ""

    @rx.event
    async def confirm(self):
        self.saving, self.error = True, ""
        try:
            async with api_client(state=self) as client:
                response = await client.post(
                    f"{API_BASE_URL}/api/patch-schedule/{self.item_advisory_id}/{self.item_client_id}/cancel",
                    json={"reason": self.reason.strip() or None},
                )
            if response.status_code >= 400:
                self.error = _error_text(response)
                return
        except httpx.HTTPError as exc:
            self.error = str(exc)
            return
        finally:
            self.saving = False
        self.open = False
        return _after_save(self.origin, "Schedule cancelled; the client is back to Reviewing.")


def _after_save(origin: str, message: str):
    """Reload the page the dialog was opened from."""
    if origin == "workspace":
        from .work import SidebarWorkState
        from .workflow_page import WorkspaceState
        return [WorkspaceState.show_notice(message), WorkspaceState.load_items, SidebarWorkState.load_summary]
    if origin == "workflow":
        from .work import SidebarWorkState
        from .workflow_page import WorkflowState
        return [WorkflowState.show_notice(message), WorkflowState.load_items, SidebarWorkState.load_summary]
    if origin == "advisory":
        from .advisory_detail import AdvisoryDetailState
        return AdvisoryDetailState.load_advisory
    if origin == "client":
        from .client_detail import ClientDetailState
        return ClientDetailState.reload_after_schedule
    if origin == "calendar":
        return [CalendarState.load_events, CalendarState.reload_detail]
    return None


# ------------------------------------------------------------------
# Calendar page
# ------------------------------------------------------------------

class CalDay(TypedDict):
    iso: str
    label: str
    in_month: bool
    today: bool
    events: list[CalEvent]
    more: int


class NoteItem(TypedDict):
    text: str
    author: str
    when: str


MONTH_CHIPS = 3

# Day and week views: a time grid like Outlook's. Hours 08:00-18:00
# (wider when a date from before the slots falls outside), HOUR_PX tall
# each; "whole day" events in a row above it.
HOUR_PX = 60
GRID_START, GRID_END = 8 * 60, 18 * 60
# Overlapping events share the width equally; more than MAX_SIDE: the
# first MAX_SIDE - 1 and "+N more".
MAX_SIDE = 4


class GridBlock(TypedDict):
    # An event's block (one per chosen slot), or "+N more" (more > 0).
    key: str
    advisory_id: int
    client_id: int
    kind: str
    time: str
    client: str
    advisory: str
    line: str
    top: str
    height: str
    left: str
    width: str
    # Narrow (3 or more side by side, or a short block): less text.
    compact: bool
    more: int
    # The time block "+N more" stands for (minutes; -1: whole day).
    more_start: int
    more_end: int


class GridDay(TypedDict):
    iso: str
    label: str
    today: bool
    blocks: list[GridBlock]
    all_day: list[GridBlock]


class GridHour(TypedDict):
    label: str
    top: str


def event_blocks(event: dict) -> list[tuple[int, int, str]]:
    """Where an event goes in the time grid: (start, end in minutes,
    time label), one per chosen slot (the lunch slot too); a date from
    before the slots: its start-end (30 minutes without an end). [] for
    "whole day" (the row above the hours) or no time at all."""
    slots = event.get("slots") or []
    if slots:
        if is_whole_day(slots):
            return []
        return [(_minutes(s), _minutes(e), slot_label(s)) for s, e in SLOTS if s in slots]
    if not event.get("start"):
        return []
    start = _minutes(event["start"])
    end = _minutes(event["end"]) if event.get("end") else 0
    if end <= start:
        end = start + 30
    return [(start, end, event.get("time_label") or event["start"])]


def layout_blocks(blocks: list[tuple[int, int, object]]) -> list[tuple[int, int, object, int, int, int]]:
    """Outlook-style: blocks that overlap (directly or through others)
    form a group; each gets the first free column and the group's
    columns share the width equally. (start, end, item) -> (start, end,
    item, column, columns, group); a group's blocks in the order given
    (start time first)."""
    placed: list[tuple[int, int, object, int, int, int]] = []
    group: list[tuple[int, int, object, int]] = []
    ends: list[int] = []
    group_end, number = -1, -1

    def flush():
        placed.extend((s, e, item, col, len(ends), number) for s, e, item, col in group)

    for start, end, item in sorted(blocks, key=lambda b: (b[0], -b[1])):
        if start >= group_end:
            flush()
            group, ends, number = [], [], number + 1
        col = next((i for i, last in enumerate(ends) if last <= start), len(ends))
        if col == len(ends):
            ends.append(end)
        else:
            ends[col] = end
        group.append((start, end, item, col))
        group_end = max(group_end, end)
    flush()
    return placed


def _share(col: int, cols: int) -> tuple[str, str]:
    """left / width of column col of cols (a 2px gap between them)."""
    return f"calc({col * 100 / cols:.4f}% + 1px)", f"calc({100 / cols:.4f}% - 2px)"


def _block(event: dict, time_label: str, top: int, height: int, col: int, cols: int) -> GridBlock:
    left, width = _share(col, cols)
    return {
        "key": event["key"], "advisory_id": event["advisory_id"], "client_id": event["client_id"],
        "kind": event["kind"], "time": time_label, "client": event["client"], "advisory": event["advisory"],
        "line": event["line"], "top": f"{top}px", "height": f"{height}px", "left": left, "width": width,
        "compact": cols >= 3 or height < 45, "more": 0, "more_start": 0, "more_end": 0,
    }


def _more(count: int, top: int, height: int, col: int, cols: int, start: int, end: int) -> GridBlock:
    left, width = _share(col, cols)
    return {
        "key": f"more-{start}-{end}", "advisory_id": 0, "client_id": 0, "kind": "", "time": "",
        "client": "", "advisory": "", "line": f"{count} more", "top": f"{top}px", "height": f"{height}px",
        "left": left, "width": width, "compact": True, "more": count, "more_start": start, "more_end": end,
    }


def grid_range(events: list[dict]) -> tuple[int, int]:
    """08:00-18:00, wider (whole hours) for blocks outside it."""
    start, end = GRID_START, GRID_END
    for event in events:
        for s, e, _ in event_blocks(event):
            start, end = min(start, s // 60 * 60), max(end, -(-e // 60) * 60)
    return start, min(end, 24 * 60)


def day_layout(events: list[dict], grid_start: int) -> tuple[list[GridBlock], list[GridBlock]]:
    """One day's (time blocks, whole-day row): side by side when they
    overlap, never on top of each other; a group needing more than
    MAX_SIDE columns shows the first MAX_SIDE - 1 and "+N more" (N: the
    events left out). Whole-day events follow the same rule."""
    whole = [e for e in events if is_whole_day(e.get("slots"))]
    all_day: list[GridBlock] = []
    shown = whole if len(whole) <= MAX_SIDE else whole[:MAX_SIDE - 1]
    cols = min(len(whole), MAX_SIDE)
    for i, event in enumerate(shown):
        all_day.append(_block(event, "Whole day", 0, 0, i, cols))
    if len(whole) > MAX_SIDE:
        all_day.append(_more(len(whole) - len(shown), 0, 0, MAX_SIDE - 1, MAX_SIDE, -1, -1))

    items = [(s, e, (event, label)) for event in events for s, e, label in event_blocks(event)]
    by_group: dict[int, list] = {}
    for placed in layout_blocks(items):
        by_group.setdefault(placed[5], []).append(placed)
    blocks: list[GridBlock] = []

    def y(minutes: int) -> int:
        return (minutes - grid_start) * HOUR_PX // 60

    for group in by_group.values():
        cols = group[0][4]
        start, end = min(p[0] for p in group), max(p[1] for p in group)
        for s, e, (event, label), col, _, _ in group:
            if cols <= MAX_SIDE or col < MAX_SIDE - 1:
                blocks.append(_block(event, label, y(s), max(y(e) - y(s) - 2, 18), col, min(cols, MAX_SIDE)))
        if cols > MAX_SIDE:
            hidden = len({p[2][0]["key"] for p in group if p[3] >= MAX_SIDE - 1})
            blocks.append(_more(hidden, y(start), max(y(end) - y(start) - 2, 18), MAX_SIDE - 1, MAX_SIDE,
                                start, end))
    return blocks, all_day


class CalendarState(rx.State):
    view: str = "month"
    # The shown day (month / week / day around it), Europe/Rome.
    anchor: str = ""
    employee: str = ALL
    client: str = ALL
    vendor: str = ALL
    status: str = ALL
    events: list[CalEvent] = []
    client_options: list[dict[str, str]] = []
    loading: bool = False
    error: str = ""
    enabled: bool = True

    # Details panel.
    detail_open: bool = False
    detail: dict[str, str] = {}
    detail_overdue: bool = False
    # "scheduled" / "updated" / "overdue" (its colour, icon and label).
    detail_kind: str = "scheduled"
    detail_can_change: bool = False
    detail_can_cancel: bool = False
    detail_notes: list[NoteItem] = []
    new_note: str = ""
    note_error: str = ""

    @rx.event
    async def load_page(self):
        params = self.router.url.query_parameters
        view = params.get("view")
        view = view[0] if isinstance(view, list) else view
        if view in ("month", "week", "day"):
            self.view = view
        if not self.anchor:
            self.anchor = datetime.now(LOCAL_TZ).date().isoformat()
        self.detail_open = False
        try:
            async with api_client(state=self) as client:
                response = await client.get(f"{API_BASE_URL}/api/workflow/clients")
            response.raise_for_status()
            self.client_options = [{"id": str(c["id"]), "name": str(c["name"])} for c in response.json()]
        except (httpx.HTTPError, ValueError, KeyError):
            self.client_options = []
        return CalendarState.load_events

    def _range(self) -> tuple[date, date]:
        anchor = date.fromisoformat(self.anchor) if self.anchor else datetime.now(LOCAL_TZ).date()
        if self.view == "day":
            return anchor, anchor
        if self.view == "week":
            monday = anchor - timedelta(days=anchor.weekday())
            return monday, monday + timedelta(days=6)
        grid = _month_grid(anchor.year, anchor.month)
        return grid[0], grid[-1]

    @rx.event
    async def load_events(self):
        start, end = self._range()
        params = [("start", start.isoformat()), ("end", end.isoformat())]
        if self.employee != ALL:
            params.append(("employee", self.employee))
        if self.client != ALL:
            params.append(("client_id", self.client))
        if self.vendor != ALL:
            params.append(("vendor", self.vendor))
        # SCHEDULED (not overdue), UPDATED or OVERDUE; all: the three.
        if self.status != ALL:
            params.append(("status", self.status))
        self.loading, self.error = True, ""
        events = await _fetch_events(self, params)
        self.loading = False
        self.enabled = events is not None or bool(self.error)
        self.events = events or []

    # Navigation ------------------------------------------------------

    @rx.event
    def set_view(self, value: str | list[str]):
        value = value[0] if isinstance(value, list) else value
        if value not in ("month", "week", "day"):
            return
        self.view = value
        return CalendarState.load_events

    def _shift(self, direction: int):
        anchor = date.fromisoformat(self.anchor)
        if self.view == "day":
            anchor += timedelta(days=direction)
        elif self.view == "week":
            anchor += timedelta(days=7 * direction)
        else:
            month = anchor.month - 1 + direction
            anchor = date(anchor.year + month // 12, month % 12 + 1, 1)
        self.anchor = anchor.isoformat()
        return CalendarState.load_events

    @rx.event
    def previous(self):
        return self._shift(-1)

    @rx.event
    def next(self):
        return self._shift(1)

    @rx.event
    def today(self):
        self.anchor = datetime.now(LOCAL_TZ).date().isoformat()
        return CalendarState.load_events

    @rx.event
    def open_day(self, iso: str):
        self.anchor, self.view = iso, "day"
        return CalendarState.load_events

    # Filters ---------------------------------------------------------

    @rx.event
    def set_employee(self, value: str):
        self.employee = value
        return CalendarState.load_events

    @rx.event
    def set_client(self, value: str):
        self.client = value
        return CalendarState.load_events

    @rx.event
    def set_vendor(self, value: str):
        self.vendor = value
        return CalendarState.load_events

    @rx.event
    def set_status(self, value: str):
        self.status = value
        return CalendarState.load_events

    @rx.event
    def clear_filters(self):
        self.employee = self.client = self.vendor = self.status = ALL
        return CalendarState.load_events

    # Views -----------------------------------------------------------

    @rx.var
    def title(self) -> str:
        if not self.anchor:
            return ""
        start, end = self._range()
        anchor = date.fromisoformat(self.anchor)
        if self.view == "day":
            return f"{WEEKDAYS[anchor.weekday()]} {anchor.strftime('%d-%m-%Y')}"
        if self.view == "week":
            return f"{start.strftime('%d-%m-%Y')} – {end.strftime('%d-%m-%Y')}"
        return f"{calendar.month_name[anchor.month]} {anchor.year}"

    def _days(self, chips: int | None) -> list[CalDay]:
        if not self.anchor:
            return []
        start, end = self._range()
        anchor = date.fromisoformat(self.anchor)
        today = datetime.now(LOCAL_TZ).date()
        by_day: dict[str, list[CalEvent]] = {}
        for event in self.events:
            by_day.setdefault(event["day"], []).append(event)
        days = []
        d = start
        while d <= end:
            events = by_day.get(d.isoformat(), [])
            shown = events if chips is None else events[:chips]
            days.append({
                "iso": d.isoformat(),
                "label": f"{WEEKDAYS[d.weekday()]} {d.strftime('%d-%m-%Y')}" if self.view != "month" else str(d.day),
                "in_month": d.month == anchor.month,
                "today": d == today,
                "events": shown,
                "more": len(events) - len(shown),
            })
            d += timedelta(days=1)
        return days

    @rx.var
    def month_days(self) -> list[CalDay]:
        return self._days(MONTH_CHIPS) if self.view == "month" else []

    def _grid_events(self) -> dict[str, list[CalEvent]]:
        if self.view not in ("week", "day") or not self.anchor:
            return {}
        start, end = self._range()
        by_day: dict[str, list[CalEvent]] = {}
        d = start
        while d <= end:
            by_day[d.isoformat()] = []
            d += timedelta(days=1)
        for event in self.events:
            if event["day"] in by_day:
                by_day[event["day"]].append(event)
        return by_day

    @rx.var
    def grid_days(self) -> list[GridDay]:
        """Week (7 days) or day view: each day's time blocks and its
        whole-day row."""
        by_day = self._grid_events()
        start, _ = grid_range([e for events in by_day.values() for e in events])
        today = datetime.now(LOCAL_TZ).date()
        days = []
        for iso, events in by_day.items():
            blocks, all_day = day_layout(events, start)
            d = date.fromisoformat(iso)
            days.append({"iso": iso, "label": f"{WEEKDAYS[d.weekday()]} {d.strftime('%d-%m-%Y')}",
                         "today": d == today, "blocks": blocks, "all_day": all_day})
        return days

    @rx.var
    def grid_hours(self) -> list[GridHour]:
        """The hour lines and labels on the left (08:00 ... 18:00)."""
        by_day = self._grid_events()
        start, end = grid_range([e for events in by_day.values() for e in events])
        return [{"label": f"{m // 60:02d}:00", "top": f"{(m - start) * HOUR_PX // 60}px"}
                for m in range(start, end + 1, 60)]

    @rx.var
    def grid_height(self) -> str:
        by_day = self._grid_events()
        start, end = grid_range([e for events in by_day.values() for e in events])
        return f"{(end - start) * HOUR_PX // 60}px"

    @rx.var
    def has_all_day(self) -> bool:
        return any(is_whole_day(e.get("slots")) for events in self._grid_events().values() for e in events)

    # "+N more": every event of that time block (or whole-day row).
    more_open: bool = False
    more_title: str = ""
    more_events: list[CalEvent] = []

    @rx.event
    def open_more(self, day: str, start: int, end: int):
        events = [e for e in self.events if e["day"] == day]
        if start < 0:
            chosen = [e for e in events if is_whole_day(e.get("slots"))]
            when = "whole day"
        else:
            chosen = [e for e in events if any(s < end and start < e_ for s, e_, _ in event_blocks(e))]
            when = f"{start // 60:02d}:{start % 60:02d}–{end // 60:02d}:{end % 60:02d}"
        d = date.fromisoformat(day)
        self.more_title = f"{WEEKDAYS[d.weekday()]} {d.strftime('%d-%m-%Y')}, {when}: {len(chosen)} patches"
        self.more_events = chosen
        self.more_open = True

    @rx.event
    def set_more_open(self, value: bool):
        self.more_open = value

    @rx.event
    def open_from_more(self, advisory_id: int, client_id: int):
        self.more_open = False
        return CalendarState.open_detail(advisory_id, client_id)

    @rx.var
    def day_events(self) -> list[CalEvent]:
        if self.view != "day":
            return []
        return [e for e in self.events if e["day"] == self.anchor]

    @rx.var
    def overdue_count(self) -> int:
        return sum(1 for e in self.events if e["overdue"])

    # Details panel ---------------------------------------------------

    async def _load_detail(self, advisory_id: int, client_id: int):
        self.note_error = ""
        self.mark_error = ""
        try:
            async with api_client(state=self) as client:
                response = await client.get(f"{API_BASE_URL}/api/patch-schedule/{advisory_id}/{client_id}")
            if response.status_code == 404:
                self.detail_open = False
                return
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            self.error = f"Couldn't load the details: {exc}"
            return
        event = cal_event(data)
        self.detail = {
            "advisory_id": str(advisory_id),
            "client_id": str(client_id),
            "client": event["client"],
            "advisory": event["advisory"],
            "title": event["title"],
            "vendor": event["vendor"],
            "cves": event["cves"],
            "when": (done_on_label(data.get("starts_at"), data.get("ends_at"), data.get("slots"))
                     if data.get("done_on") else
                     planned_label(data.get("starts_at"), data.get("ends_at"), data.get("slots")) or "No date yet"),
            # A Done on (an Updated item without a planned date) or the
            # planned date.
            "when_title": "Done on" if data.get("done_on") else "Planned",
            "assignee": event["assignee"] or "Scheduled not assigned",
            "status": event["status_label"],
            "note": str(data.get("note") or ""),
            "href": event["href"],
            "starts_at": str(data.get("starts_at") or ""),
            "ends_at": str(data.get("ends_at") or ""),
            "slots": ",".join(event["slots"]),
            "heading": f"{event['advisory']} · {event['client']}",
            # "27-10-2026 14:05 by Fake Analyst" ("" unless Updated).
            "marked_updated": _marked_updated(data),
            # "1h 15m (CVE-2026-1: 30m, CVE-2026-2: 45m)" ("" for none).
            "time_spent": _time_spent(data),
        }
        self.detail_overdue = event["overdue"]
        self.detail_kind = event["kind"]
        self.detail_can_change = data.get("status") == "SCHEDULED"
        self.detail_can_cancel = self.detail_can_change and bool(data.get("starts_at"))
        self.detail_notes = [
            {
                "text": str(n.get("text") or ""),
                "author": str(n.get("author") or ""),
                "when": (_parse(n.get("created_at")) or datetime.now(LOCAL_TZ)).strftime("%d-%m-%Y %H:%M"),
            }
            for n in data.get("notes") or []
        ]
        self.detail_open = True

    @rx.event
    async def open_detail(self, advisory_id: int, client_id: int):
        self.new_note = ""
        await self._load_detail(advisory_id, client_id)

    @rx.event
    async def reload_detail(self):
        if self.detail_open and self.detail:
            await self._load_detail(int(self.detail["advisory_id"]), int(self.detail["client_id"]))

    @rx.event
    def set_detail_open(self, value: bool):
        self.detail_open = value

    @rx.event
    def set_new_note(self, value: str):
        self.new_note = value

    @rx.event
    async def add_note(self):
        text = self.new_note.strip()
        if not text:
            return
        a, c = int(self.detail["advisory_id"]), int(self.detail["client_id"])
        try:
            async with api_client(state=self) as client:
                # Only the text: the author is the login, set by the API.
                response = await client.post(f"{API_BASE_URL}/api/patch-schedule/{a}/{c}/notes",
                                             json={"text": text})
            if response.status_code >= 400:
                self.note_error = _error_text(response)
                return
        except httpx.HTTPError as exc:
            self.note_error = str(exc)
            return
        self.new_note = ""
        await self._load_detail(a, c)

    # "Mark as Updated" (CVE users, a Scheduled item): the API answers
    # 409 "time_spent_required" and the time-spent popup sends it again
    # with the time; its Cancel changes nothing.
    mark_error: str = ""

    @rx.event
    async def mark_updated(self):
        """The shared status change (states/status_change.py), as every
        other page: the time popup, the note popups, the same rules."""
        from .status_change import send_status_change

        a, c = int(self.detail["advisory_id"]), int(self.detail["client_id"])
        self.mark_error = ""
        result = await send_status_change(self, f"/api/workflow/{a}/{c}/status", {"status": "UPDATED"},
                                          origin="calendar", heading=self.detail.get("heading") or "Schedule",
                                          advisory_id=a, client_id=c)
        if result.error:
            self.mark_error = result.error
            return
        self.detail_open = False
        if result.response is None:
            return result.events
        return [CalendarState.load_events, CalendarState.reload_detail, *result.events]

    @rx.event
    def change_date(self):
        self.detail_open = False
        return ScheduleDialogState.open_edit(
            int(self.detail["advisory_id"]), int(self.detail["client_id"]), self.detail["heading"],
            "calendar", self.detail["starts_at"], self.detail["ends_at"], self.detail["note"],
            self.detail.get("slots", ""),
        )


# ------------------------------------------------------------------
# Dashboard card
# ------------------------------------------------------------------

class PatchWeekState(rx.State):
    shown: bool = False
    count: int = 0
    overdue: int = 0
    # This week's planned patches (the ones `count` counts), oldest
    # first: when, client, advisory, Scheduled assignee, overdue, kind
    # ("scheduled" / "updated" / "overdue": the Calendar's colours).
    items: list[dict[str, str]] = []

    @rx.event
    async def load_summary(self):
        try:
            async with api_client(state=self, timeout=10.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/patch-schedule/week-summary")
                if response.status_code != 200:
                    self.shown = False
                    return
                data = response.json()
                # The same week (Europe/Rome, computed by the API) as the count.
                events = await client.get(
                    f"{API_BASE_URL}/api/patch-schedule/events",
                    params={"start": data["week_start"], "end": data["week_end"]},
                )
                events.raise_for_status()
            self.count = int(data.get("count") or 0)
            self.overdue = int(data.get("overdue") or 0)
            self.items = [
                {
                    "when": planned_label(event.get("starts_at"), event.get("ends_at"), event.get("slots")),
                    "client": str(event.get("client_name") or ""),
                    "advisory_ref": str(event.get("advisory_ref") or ""),
                    "assignee": str(event.get("assignee") or "Unassigned"),
                    "overdue": "1" if event.get("overdue") else "",
                    "kind": event_kind(event.get("status"), event.get("overdue")),
                    "href": f"/advisories/{event['advisory_id']}",
                }
                for event in events.json()
            ]
            self.shown = True
        except Exception:
            self.shown = False
