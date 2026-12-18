"""Remediation time, ONE per client + advisory: the popup
(app/services/item_time.py).

The API decides: a status change that makes a client's CVEs Updated
without the item's time gets 409 "time_spent_required" (nothing saved).
The page then opens this popup -- a single "Remediation time" field for
the advisory, however many CVEs become Updated -- which sends the same
change again with time_spent (minutes). Cancel sends nothing, so nothing
changes. "Analysis only" clients never get the 409 (no remediation
time).

The advisory page's pencils use the same popup: per client (correct the
item's time, or add one to an item with an Updated CVE; an Analysis only
client: only its Done on) and the advisory work.

If the change also needs a planned date (patch scheduling trial), the
two dialogs hand over to each other, each adding its part to the body.

A Delivery user on the item's Scheduled stage (the 409's
"time_optional"): "Assigned to Delivery: time optional", and Save works
with every field empty or 0 (time_spent sent empty: no time saved).

"Done on" (app/services/item_done_on.py): optional, under the times,
for an item without a planned date (the API's 409 says whether, and
the one entered earlier to pre-fill): a day (today or earlier) and
optionally one time slot or the whole day. Left empty, nothing changes
(the moment of saving counts); emptying a pre-filled one removes it. The
pencil (kind "edit") shows it too, to change or remove it.
"""

import json
from datetime import datetime
from typing import TypedDict
from zoneinfo import ZoneInfo

import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..utils import api_client

MAX_MINUTES = 99 * 60 + 59
LOCAL_TZ = ZoneInfo("Europe/Rome")
# "Done on" time slot choices: value, label (the Calendar's slots;
# "none": just the day; "whole": the four 2-hour slots).
DONE_SLOTS = (("none", "No time slot (just the day)"), ("08:30", "08:30–10:30"), ("10:30", "10:30–12:30"),
              ("12:30", "12:30–14:00 (Lunch break)"), ("14:00", "14:00–16:00"), ("16:00", "16:00–18:00"),
              ("whole", "Whole day"))
WORK_SLOTS = ["08:30", "10:30", "14:00", "16:00"]


def done_slot_choice(slots) -> str:
    """The dropdown's value for stored slots."""
    slots = list(slots or [])
    if not slots:
        return "none"
    if all(s in slots for s in WORK_SLOTS):
        return "whole"
    return slots[0]


def done_on_body(allowed: bool, day: str, slot: str, had: bool) -> dict | None:
    """What a save sends as done_on: None (not sent: nothing changes),
    {"date": ""} (remove the one entered earlier), or the date + slots."""
    if not allowed:
        return None
    day = (day or "").strip()
    if not day:
        return {"date": ""} if had else None
    slots = WORK_SLOTS if slot == "whole" else [] if slot in ("", "none") else [slot]
    return {"date": day, "slots": slots}


def done_on_error(day: str, now: datetime | None = None) -> str:
    """A Done on date after today (Europe/Rome) is refused here already."""
    day = (day or "").strip()
    today = (now or datetime.now(LOCAL_TZ)).astimezone(LOCAL_TZ).date().isoformat()
    return "The Done on date can't be in the future." if day and day > today else ""


def format_minutes(minutes) -> str:
    """"5h 40m", "2h", "45m"; "" for none (as the API's labels)."""
    try:
        minutes = int(minutes or 0)
    except (TypeError, ValueError):
        return ""
    if minutes <= 0:
        return ""
    hours, rest = divmod(minutes, 60)
    if hours and rest:
        return f"{hours}h {rest}m"
    return f"{hours}h" if hours else f"{rest}m"


def time_spent_required(response: httpx.Response) -> dict | None:
    """The API's 409 detail when a change needs the time spent."""
    if response.status_code != 409:
        return None
    try:
        detail = response.json().get("detail")
    except ValueError:
        return None
    if isinstance(detail, dict) and detail.get("code") == "time_spent_required":
        return detail
    return None


class TimeSpentNeeded(Exception):
    """Raised by a page's request helper on that 409: the change (path,
    body) to send again from the popup, with the time."""

    def __init__(self, detail: dict, path: str, body: dict):
        super().__init__("The time spent is required to move to Updated")
        self.detail, self.path, self.body = detail, path, body


class TimeRow(TypedDict):
    # "remediation" (a client + advisory), or the advisory's id for the
    # advisory work.
    key: str
    advisory_id: int
    client_id: int
    question: str
    hours: str
    minutes: str


def _fields(minutes) -> tuple[str, str]:
    """The hours / minutes fields: the time recorded earlier for that
    client + advisory, else 0h 0m (you type the real time; never a
    pre-set amount)."""
    if not minutes:
        return "0", "0"
    hours, rest = divmod(int(minutes), 60)
    return str(hours), str(rest)


def _row(item: dict) -> TimeRow:
    """The client + advisory of the API's 409 (or the pencil): one
    "Remediation time" field, whatever the number of CVEs."""
    refs = ", ".join(item.get("advisory_refs") or [])
    cves = [str(c) for c in item.get("cve_ids") or []]
    hours, minutes = _fields(item.get("minutes"))
    client = item.get("client_name") or "this client"
    return {
        "key": "remediation",
        "advisory_id": int(item.get("advisory_id") or 0),
        "client_id": int(item["client_id"]),
        "question": (
            f"Remediation time for {client}" + (f" on {refs}" if refs else "")
            + (f" ({len(cves)} CVEs: {', '.join(cves)})" if len(cves) > 1 else f" ({cves[0]})" if cves else "")
        ),
        "hours": hours,
        "minutes": minutes,
    }


def _minutes(row: TimeRow, allow_zero: bool = False) -> int | None:
    """The row's total in minutes, or None when it isn't valid (0 only
    for the advisory work)."""
    try:
        hours = int(row["hours"].strip() or 0)
        minutes = int(row["minutes"].strip() or 0)
    except ValueError:
        return None
    if not (0 <= hours <= 99 and 0 <= minutes <= 59):
        return None
    total = hours * 60 + minutes
    return total if (0 if allow_zero else 1) <= total <= MAX_MINUTES else None


def _change_minutes(row: TimeRow) -> int | None:
    """A status change's row: its minutes, 0 when left empty (no time,
    not sent), or None when it isn't valid."""
    if not (row["hours"].strip() or row["minutes"].strip()):
        return 0
    return _minutes(row, allow_zero=True)


def change_times(rows: list[TimeRow]) -> int | None:
    """A status change's remediation time to send (minutes): 0 when the
    field is left empty (no time: only allowed for Delivery on the
    Scheduled stage), None when it isn't valid."""
    total = 0
    for row in rows:
        minutes = _change_minutes(row)
        if minutes is None:
            return None
        total += minutes
    return total if total <= MAX_MINUTES else None


def _as_list(events) -> list:
    if events is None:
        return []
    return list(events) if isinstance(events, list) else [events]


class TimeSpentDialogState(rx.State):
    """One popup for every page. kind "change": a status change waiting
    for its time(s) (request_path / request_body, sent again with
    time_spent). kind "edit": the pencil of a client row on the advisory
    page. kind "advisory": the pencil next to "Time spent" (the
    advisory's own work, 0 allowed)."""

    open: bool = False
    kind: str = ""
    explanation: str = ""
    rows: list[TimeRow] = []
    # The pencil's item (kind "edit"): advisory, client and the CVE row
    # it was clicked on (the route's path). No rows = Analysis only: only
    # the Done on.
    edit_advisory: int = 0
    edit_client: int = 0
    edit_cve: str = ""
    request_path: str = ""
    request_body: str = "{}"
    # The page to reload afterwards (see patch_schedule._after_save).
    origin: str = ""
    error: str = ""
    saving: bool = False
    # "Done on": offered (no planned date), the date (ISO), the slot
    # choice (DONE_SLOTS), and whether one was entered earlier.
    # The Scheduled stage's person is a Delivery user: no time needed.
    time_optional: bool = False
    done_allowed: bool = False
    done_date: str = ""
    done_slot: str = "none"
    done_had: bool = False

    def _set_done(self, allowed: bool, current: dict | None):
        current = current or {}
        self.done_allowed = bool(allowed)
        self.done_date = str(current.get("date") or "") if allowed else ""
        self.done_slot = done_slot_choice(current.get("slots")) if allowed else "none"
        self.done_had = bool(allowed and self.done_date)

    @rx.event
    def set_done_date(self, value: str):
        self.done_date = value or ""

    @rx.event
    def set_done_slot(self, value: str):
        self.done_slot = value if value in dict(DONE_SLOTS) else "none"

    @rx.event
    def clear_done(self):
        self.done_date, self.done_slot = "", "none"

    @rx.event
    def open_status_change(self, path: str, body: dict, origin: str, detail: dict):
        """After a 409: the change (path, body) makes detail["items"]
        Updated."""
        self.kind, self.origin = "change", origin
        self.time_optional = bool(detail.get("time_optional"))
        self.rows = [_row(item) for item in detail.get("items") or []]
        self.request_path = path
        self.request_body = json.dumps(body)
        # The same text from every page (either route: a status reaches every
        # CVE of the advisory for the client but the Not affected ones).
        self.explanation = (
            "The client is marked Updated for every CVE of this advisory (not the Not affected ones); "
            "when all affected clients are updated, the advisory is completed automatically. "
            "Moving to Updated needs the remediation time: one time for this client on this advisory, "
            "however many CVEs (more than 0, at most 99h 59m). Nothing is saved until you click Save."
        )
        if any(item.get("minutes") for item in detail.get("items") or []):
            self.explanation += " The time recorded earlier is filled in; saving replaces it."
        if self.time_optional:
            self.explanation = (
                "Assigned to Delivery: time optional. Leave the fields empty (or 0) to save with no time; "
                "a time you enter is saved. Nothing is saved until you click Save."
            )
        done = detail.get("done_on") or {}
        self._set_done(bool(done.get("allowed")), done.get("current"))
        self.error, self.saving = "", False
        self.open = True

    @rx.event
    def open_edit(self, advisory_id: int, client_id: int, cve_id: str, client_name: str, minutes: int,
                  origin: str = "advisory", done_on: dict | None = None, done_allowed: bool = False,
                  analysis_only: bool = False):
        """The pencil: correct (or add) the client's remediation time in an
        advisory, and the item's Done on (done_on: the one entered, None:
        none; done_allowed: no planned date). Analysis only: no time
        field, only the Done on."""
        self.kind, self.origin = "edit", origin
        self._set_done(done_allowed, done_on)
        self.time_optional = False
        self.edit_advisory, self.edit_client, self.edit_cve = int(advisory_id), int(client_id), str(cve_id)
        self.rows = [] if analysis_only else [_row({"advisory_id": advisory_id, "client_id": client_id,
                                                     "client_name": client_name, "minutes": minutes})]
        self.request_path, self.request_body = "", "{}"
        self.explanation = (
            "Analysis only contract: no remediation time. Only the Done on can be changed."
            if analysis_only else
            "Correct the remediation time (one for this client on this advisory). The change is recorded "
            "in Recent Changes."
        )
        self.error, self.saving = "", False
        self.open = True

    @rx.event
    def open_advisory_work(self, advisory_id: int, advisory_ref: str, minutes: int):
        """The pencil next to "Time spent": time on the advisory itself."""
        self.kind, self.origin = "advisory", "advisory"
        self._set_done(False, None)
        self.time_optional = False
        hours, rest = _fields(minutes)
        self.rows = [{
            "key": str(advisory_id), "advisory_id": advisory_id, "client_id": 0,
            "question": f"Advisory work on {advisory_ref}: time not tied to one client (e.g. analysis)",
            "hours": hours, "minutes": rest,
        }]
        self.request_path, self.request_body = "", "{}"
        self.explanation = (
            "Added to the clients' times in the total. 0 to 99h 59m. "
            "The change is recorded in Recent Changes."
        )
        self.error, self.saving = "", False
        self.open = True

    @rx.event
    def set_hours(self, index: int, value: str):
        rows = list(self.rows)
        rows[index] = {**rows[index], "hours": value}
        self.rows = rows

    @rx.event
    def set_minutes(self, index: int, value: str):
        rows = list(self.rows)
        rows[index] = {**rows[index], "minutes": value}
        self.rows = rows

    @rx.var
    def can_save(self) -> bool:
        if self.saving:
            return False
        if not self.rows:
            # Analysis only: the pencil saves only the Done on.
            return self.kind == "edit" and self.done_allowed
        if self.kind == "change":
            # The time is required; Delivery on the Scheduled stage: empty
            # is fine too.
            times = change_times(self.rows)
            return times is not None and (bool(times) or self.time_optional)
        zero = self.kind == "advisory"
        return all(_minutes(row, zero) is not None for row in self.rows)

    @rx.var
    def time_hint(self) -> str:
        """Under the field while Save is off because the time is 0h 0m
        (a time above 0 is required; not for Delivery on the Scheduled
        stage, where 0 saves with no time)."""
        if self.kind not in ("change", "edit") or not self.rows or self.time_optional:
            return ""
        return "Enter the remediation time" if change_times(self.rows) == 0 else ""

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
        from .patch_schedule import ScheduleDialogState, _after_save, _error_text, planned_date_required

        times: dict = {}
        remediation = 0
        if self.kind == "change":
            remediation = change_times(self.rows)
            if remediation is None:
                self.error = "Enter hours (0-99) and minutes (0-59): at most 99h 59m."
                return
            if not remediation and not self.time_optional:
                self.error = "Enter the remediation time."
                return
        else:
            for row in self.rows:
                total = _minutes(row, self.kind == "advisory")
                if total is None:
                    self.error = (
                        "Enter hours (0-99) and minutes (0-59): at most 99h 59m"
                        + ("." if self.kind == "advisory" else ", more than 0.")
                    )
                    return
                times[row["key"]] = total

        self.error = done_on_error(self.done_date) if self.done_allowed else ""
        if self.error:
            return
        done_on = done_on_body(self.done_allowed, self.done_date, self.done_slot, self.done_had)
        if self.kind == "advisory":
            row = self.rows[0]
            path = f"/api/advisories/{row['advisory_id']}/clients/time-spent/advisory-work"
            body = {"minutes": times[row["key"]]}
        elif self.kind == "edit":
            path = f"/api/clients/{self.edit_client}/cves/{self.edit_cve}/time-spent"
            body = {"advisory_id": self.edit_advisory}
            if self.rows:
                body["minutes"] = times[self.rows[0]["key"]]
            elif done_on is None:
                # Analysis only and nothing changed: nothing to send.
                self.open = False
                return
            if done_on is not None:
                body["done_on"] = done_on
        else:
            path = self.request_path
            body = {**json.loads(self.request_body), "time_spent": remediation}
            if done_on is not None:
                body["done_on"] = done_on

        self.saving, self.error = True, ""
        try:
            async with api_client(state=self) as client:
                response = await client.put(f"{API_BASE_URL}{path}", json=body)
            # The same change also needs a planned date (another item
            # becomes Scheduled): the scheduling dialog takes over, with
            # the times already in the body.
            planned = planned_date_required(response)
            if planned is not None:
                self.open = False
                first = self.rows[0]
                return ScheduleDialogState.open_status_change(
                    path, body, first["advisory_id"], first["client_id"], "Schedule", self.origin, planned,
                )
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
        from .version_note import after_item_change
        return [*_as_list(_after_save(self.origin, message or "Saved.")),
                *after_item_change(path, response, self.origin, body)]


def updated_confirm_required(response: httpx.Response) -> dict | None:
    """The API's 409 detail when an Analysis only client's change to
    Updated needs the "Mark as Updated?" confirmation."""
    if response.status_code != 409:
        return None
    try:
        detail = response.json().get("detail")
    except ValueError:
        return None
    if isinstance(detail, dict) and detail.get("code") == "updated_confirm_required":
        return detail
    return None


class ConfirmUpdatedState(rx.State):
    """"Mark as Updated?" -- the small confirmation for an Analysis only
    client (no time popup for them), the same on every page: the API's
    409 "updated_confirm_required" opens it (states/status_change.py);
    "Mark as Updated" sends the same change again with confirmed; Cancel
    sends nothing."""

    open: bool = False
    question: str = ""
    request_path: str = ""
    request_body: str = "{}"
    origin: str = ""
    error: str = ""
    saving: bool = False

    @rx.event
    def open_confirm(self, path: str, body: dict, origin: str, detail: dict):
        item = (detail.get("items") or [{}])[0]
        refs = ", ".join(item.get("advisory_refs") or [])
        cves = [str(c) for c in item.get("cve_ids") or []]
        self.question = (
            f"Mark {item.get('client_name') or 'this client'} as Updated"
            + (f" on {refs}" if refs else "")
            + (f" ({len(cves)} CVEs: {', '.join(cves)})" if len(cves) > 1 else f" ({cves[0]})" if cves else "")
            + "? Analysis only contract: no remediation time."
        )
        self.request_path, self.request_body, self.origin = path, json.dumps(body), origin
        self.error, self.saving, self.open = "", False, True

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
    async def confirm(self):
        from .patch_schedule import _after_save, _error_text
        from .version_note import after_item_change

        body = {**json.loads(self.request_body), "confirmed": True}
        self.saving, self.error = True, ""
        try:
            async with api_client(state=self) as client:
                response = await client.put(f"{API_BASE_URL}{self.request_path}", json=body)
            if response.status_code >= 400:
                self.error = _error_text(response)
                return
            try:
                message = str(response.json().get("message") or "")
            except (ValueError, AttributeError):
                message = ""
        except httpx.HTTPError as exc:
            self.error = str(exc)
            return
        finally:
            self.saving = False
        self.open = False
        return [*_as_list(_after_save(self.origin, message or "Marked as Updated.")),
                *after_item_change(self.request_path, response, self.origin, body)]
