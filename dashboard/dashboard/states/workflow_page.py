"""The Workflow page (everyone's client work) and My Workspace (mine):
both read /api/workflow/, filtered, counted and paged by the API."""

import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..constants import VENDORS
from ..types import ClientOption, WorkItem
from ..utils import api_client
from ..url_state import first, flag, has_any, positive_int, query_values, replace_url
from .patch_schedule import planned_dates
from .work import (
    ITEM_STATUS_LABELS,
    STAGE_LABELS,
    UNASSIGNED,
    SidebarWorkState,
    UsersState,
    save_assignment,
    short_date,
    stage_fields,
)

ALL = "all"
PAGE_SIZE = 25

# Status filter: select value -> API values.
STATUS_FILTERS = {
    "open": ["OPEN"],
    ALL: [],
    # "Not affected" items are listed last (Open leaves them out).
    **{code: [code] for code in ITEM_STATUS_LABELS},
}

_VENDOR_API_NAME = {v["name"]: v["api_vendor"] for v in VENDORS}


def cve_rows(cves: list, notes: list) -> list[dict]:
    """Each CVE once; those marked Affected carry their note's hover text."""
    summaries = {str(n.get("cve_id") or ""): str(n.get("summary") or "") for n in notes}
    return [
        {"cve_id": str(cve), "noted": str(cve) in summaries, "summary": summaries.get(str(cve), "")}
        for cve in cves
    ]


def work_item(item: dict) -> WorkItem:
    review = stage_fields("review", item.get("review"))
    update = stage_fields("update", item.get("update"))
    stage = str(item.get("stage") or "")
    if stage == "review":
        current = review["review_name"] or "Unassigned"
        current_stage = item.get("review") or {}
    elif stage == "update":
        current = update["update_name"] or "Unassigned"
        current_stage = item.get("update") or {}
    else:
        current = update["update_name"] or review["review_name"] or "Unassigned"
        current_stage = (item.get("update") or {}) if update["update_name"] else (item.get("review") or {})
    assigned_note = ""
    if current_stage.get("assigned_at"):
        assigned_note = (
            f"assigned to you by {current_stage.get('assigned_by') or 'former user'}, "
            f"{short_date(current_stage['assigned_at'])}"
        )
    status = str(item.get("status") or "")
    # My Workspace "show done": a finished stage of mine, who has the
    # item now (the next stage's person, or nobody when it's done) and
    # when it moved on.
    done_stage = str(item.get("done_stage") or "")
    done_label = f"Done: {STAGE_LABELS[done_stage]}" if done_stage in STAGE_LABELS else ""
    done_note = ""
    if done_label:
        if stage == "update":
            now = f"now with {update['update_name']}" if update["update_name"] else "Scheduled not assigned yet"
        else:
            now = "finished"
        moved = short_date(item.get("moved_on_at"))
        done_note = f"{now}, moved on {moved}" if moved else now
    return {
        "key": f"{item['advisory_id']}-{item['client_id']}",
        "advisory_id": int(item["advisory_id"]),
        "client_id": int(item["client_id"]),
        "vendor_advisory_id": str(item.get("vendor_advisory_id") or ""),
        "title": str(item.get("title") or ""),
        "advisory_href": f"/advisories/{item['advisory_id']}",
        "vendor": str(item.get("vendor") or ""),
        "cves": ", ".join(item.get("cves") or []),
        "client_name": str(item.get("client_name") or ""),
        "status": status,
        "status_label": ITEM_STATUS_LABELS.get(status, status),
        "stage": stage,
        "stage_label": STAGE_LABELS.get(stage, ""),
        **review,
        **update,
        "current_name": current,
        "last_change": short_date(item.get("last_change")),
        "assigned_note": assigned_note,
        "done_label": done_label,
        "done_note": done_note,
        "group_heading": "",
        "planned_label": "",
        "planned_overdue": False,
        # One per CVE marked Affected: its note's hover text.
        "version_notes": [
            {"cve_id": str(n.get("cve_id") or ""), "summary": str(n.get("summary") or "")}
            for n in item.get("version_notes") or []
        ],
        "cve_rows": cve_rows(item.get("cves") or [], item.get("version_notes") or []),
    }


async def with_planned_dates(state: rx.State, items: list[WorkItem]) -> list[WorkItem]:
    """Patch scheduling (trial): the rows' planned dates (none while
    it's switched off)."""
    dates = await planned_dates(state, [(i["advisory_id"], i["client_id"]) for i in items])
    if not dates:
        return items
    return [
        {**i, "planned_label": dates[i["key"]]["label"], "planned_overdue": dates[i["key"]]["overdue"]}
        if i["key"] in dates else i
        for i in items
    ]



class WorkListMixin(rx.State, mixin=True):
    """Paging and loading for both pages; a mixin, so each page has its
    own items (a plain base state would share them)."""

    items: list[WorkItem] = []
    total: int = 0
    advisories: int = 0
    page: int = 1
    loading: bool = False
    error: str = ""
    client_options: list[ClientOption] = []

    @rx.var
    def total_pages(self) -> int:
        return max(1, (self.total + PAGE_SIZE - 1) // PAGE_SIZE)

    async def _fetch(self, path: str, params: list[tuple[str, str]], quiet: bool = False) -> dict | None:
        """quiet: no spinner (a reload after a change in a row: the
        table stays)."""
        self.loading = not quiet
        self.error = ""
        try:
            async with api_client(state=self, timeout=20.0) as client:
                response = await client.get(
                    f"{API_BASE_URL}{path}",
                    params=params + [("limit", PAGE_SIZE), ("offset", (self.page - 1) * PAGE_SIZE)],
                )
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            self.error = f"Couldn't load the items: {exc}"
            return None
        finally:
            self.loading = False

    async def _load_client_options(self):
        try:
            async with api_client(state=self) as client:
                response = await client.get(f"{API_BASE_URL}/api/workflow/clients")
            response.raise_for_status()
            self.client_options = [{"id": str(c["id"]), "name": str(c["name"])} for c in response.json()]
        except (httpx.HTTPError, ValueError, KeyError):
            self.client_options = []

    # CVEs column (both pages): the first 2 and "+N more"; a row's full
    # list opens in place, "Show less" closes it.
    cves_open: list[str] = []

    @rx.event
    def toggle_cves(self, key: str):
        if key in self.cves_open:
            self.cves_open = [k for k in self.cves_open if k != key]
        else:
            self.cves_open = [*self.cves_open, key]

    # Changing a row's client status (CVE users; on My Workspace also
    # the item's own assignee). ---------------------------------------

    # The last status change: where the item went.
    notice: str = ""

    def _origin(self) -> str:
        """For the dialogs: which page to reload after saving."""
        raise NotImplementedError

    def _after_status_change(self) -> list:
        raise NotImplementedError

    @rx.event
    def show_notice(self, text: str):
        self.notice = text

    @rx.event
    async def change_status(self, advisory_id: int, client_id: int, label: str):
        code = {v: k for k, v in ITEM_STATUS_LABELS.items()}.get(label)
        if code is None:
            return
        return await self._save_status(advisory_id, client_id, code)

    def _item(self, advisory_id: int, client_id: int) -> WorkItem | None:
        return next((i for i in self.items if i["advisory_id"] == advisory_id and i["client_id"] == client_id), None)

    async def _save_status(self, advisory_id: int, client_id: int, code: str):
        """The shared status change (states/status_change.py): the same
        popups and rules as every other page."""
        from .status_change import send_status_change

        self.error = ""
        path = f"/api/workflow/{advisory_id}/{client_id}/status"
        item = self._item(advisory_id, client_id)
        heading = f"Schedule {item['vendor_advisory_id']} · {item['client_name']}" if item else "Schedule"
        result = await send_status_change(self, path, {"status": code}, origin=self._origin(), heading=heading,
                                          advisory_id=advisory_id, client_id=client_id)
        if result.error:
            self.error = result.error
            return
        if result.response is None:
            return result.events
        what = f"{item['vendor_advisory_id']} · {item['client_name']}: " if item else ""
        try:
            self.notice = what + str(result.response.json().get("message") or "")
        except ValueError:
            self.notice = what
        return [*self._after_status_change(), *result.events]


class WorkflowState(WorkListMixin, rx.State):
    employee: str = ALL
    client: str = ALL
    status: str = "open"
    vendor: str = ALL
    group_by_employee: bool = False

    @rx.event
    async def load_page(self):
        """Filters from the URL (the dashboard's cards link here)."""
        params = self.router.url.query_parameters

        def first(name: str) -> str | None:
            value = params.get(name)
            return (value[0] if value else None) if isinstance(value, list) else value

        # Also Back, a reload or a link: the page's choices are in its
        # URL (url_state.py), status always.
        if any(first(name) for name in ("employee", "status", "client", "vendor", "group", "page")):
            self.employee = first("employee") or ALL
            self.status = first("status") or ALL
            self.client = first("client") or ALL
            self.vendor = first("vendor") or ALL
            if self.status not in STATUS_FILTERS:
                self.status = ALL
            self.group_by_employee = first("group") == "employee"
            page = first("page") or ""
            self.page = int(page) if page.isdigit() and int(page) > 0 else 1
        await self._load_client_options()
        return [UsersState.load_users, WorkflowState.load_items]

    def _params(self) -> list[tuple[str, str]]:
        params: list[tuple[str, str]] = [("employee", self.employee)]
        if self.client != ALL:
            params.append(("client_id", self.client))
        params += [("status", s) for s in STATUS_FILTERS.get(self.status, [])]
        if self.vendor != ALL:
            params.append(("vendor", _VENDOR_API_NAME.get(self.vendor, self.vendor)))
        if self.group_by_employee:
            params.append(("group", "employee"))
        return params

    @rx.event
    async def load_items(self):
        return await self._load_items()

    @rx.event
    async def refresh_items(self):
        """After assigning in a row: reload without the spinner."""
        return await self._load_items(quiet=True)

    async def _load_items(self, quiet: bool = False):
        data = await self._fetch("/api/workflow/", self._params(), quiet=quiet)
        if data is None:
            self.items, self.total, self.advisories = [], 0, 0
            return
        items = await with_planned_dates(self, [work_item(item) for item in data.get("items", [])])
        if self.group_by_employee:
            previous = None
            for item in items:
                if item["current_name"] != previous:
                    item["group_heading"] = item["current_name"]
                    previous = item["current_name"]
        self.items = items
        self.total = int(data.get("total", 0))
        self.advisories = int(data.get("advisories", 0))
        return replace_url("/workflow", self._url_pairs())

    def _url_pairs(self) -> list[tuple[str, str]]:
        pairs = [("status", self.status)]
        for key, value in (("employee", self.employee), ("client", self.client), ("vendor", self.vendor)):
            if value != ALL:
                pairs.append((key, value))
        if self.group_by_employee:
            pairs.append(("group", "employee"))
        if self.page != 1:
            pairs.append(("page", str(self.page)))
        return pairs

    def _reload(self):
        self.page = 1
        return WorkflowState.load_items

    @rx.event
    def set_employee(self, value: str):
        self.employee = value
        return self._reload()

    @rx.event
    def set_client(self, value: str):
        self.client = value
        return self._reload()

    @rx.event
    def set_status(self, value: str):
        self.status = value
        return self._reload()

    @rx.event
    def set_vendor(self, value: str):
        self.vendor = value
        return self._reload()

    @rx.event
    def set_group_by_employee(self, value: bool):
        self.group_by_employee = value
        return self._reload()

    @rx.event
    def clear_filters(self):
        self.employee, self.client, self.status = ALL, ALL, "open"
        self.vendor = ALL
        return self._reload()

    @rx.event
    def go_page(self, page: int):
        self.page = max(1, min(page, self.total_pages))
        return WorkflowState.load_items

    def _origin(self) -> str:
        return "workflow"

    # Assigning in the table (CVE users): the same API and rules as the
    # advisory page and the Review Queue (/api/assignments, who/when from
    # the session, audit entry, workflow history). ---------------------

    @rx.event
    async def assign(self, advisory_id: int, client_id: int, stage: str, value: str):
        """Assign (a user id) or unassign ("none") one stage of a row. The
        row shows it at once; on an error it goes back."""
        if stage not in STAGE_LABELS:
            return
        item = self._item(advisory_id, client_id)
        if item is None or item[f"{stage}_id"] == value:
            return
        if value == UNASSIGNED:
            name = ""
        else:
            users = await self.get_state(UsersState)
            name = next((u["name"] for u in users.users if u["id"] == value), None)
            if name is None:
                return  # not someone who can be assigned
        self.error = ""
        self.notice = ""
        before = item
        self._set_item(before, {**before, f"{stage}_id": value, f"{stage}_name": name, f"{stage}_note": ""})
        error = await save_assignment(self, advisory_id, client_id, stage, value)
        if error:
            self._set_item(before, before)
            self.error = error
            return
        who = f"assigned to {name}" if name else "unassigned"
        self.notice = f"{before['vendor_advisory_id']} · {before['client_name']}: {STAGE_LABELS[stage]} {who}."
        return [WorkflowState.refresh_items, SidebarWorkState.load_summary]

    def _set_item(self, item: WorkItem, new: WorkItem) -> None:
        self.items = [new if i["key"] == item["key"] else i for i in self.items]

    def _after_status_change(self) -> list:
        return [WorkflowState.load_items, SidebarWorkState.load_summary]


class WorkspaceState(WorkListMixin, rx.State):
    """My Workspace: where I'm the current stage's assignee."""

    client: str = ALL
    status: str = ALL
    stage: str = ALL
    show_done: bool = False

    @rx.event
    async def load_page(self):
        self.notice = ""
        # Back, a reload or a link: the choices in the URL (url_state.py).
        values = query_values(self)
        if has_any(values, ("client", "status", "stage", "show_done", "page")):
            self.client = first(values, "client", ALL)
            self.status = first(values, "status", ALL)
            self.stage = first(values, "stage", ALL)
            self.show_done = flag(values, "show_done")
            self.page = positive_int(values, "page")
        await self._load_client_options()
        return WorkspaceState.load_items

    def _url_pairs(self) -> list[tuple[str, str]]:
        pairs = [
            (key, value)
            for key, value in (("client", self.client), ("status", self.status), ("stage", self.stage))
            if value != ALL
        ]
        if self.show_done:
            pairs.append(("show_done", "1"))
        if self.page != 1:
            pairs.append(("page", str(self.page)))
        return pairs

    def _params(self) -> list[tuple[str, str]]:
        params: list[tuple[str, str]] = []
        if self.client != ALL:
            params.append(("client_id", self.client))
        if self.status != ALL:
            params.append(("status", self.status))
        if self.stage != ALL:
            params.append(("stage", self.stage))
        if self.show_done:
            params.append(("show_done", "true"))
        return params

    @rx.event
    async def load_items(self):
        data = await self._fetch("/api/workflow/mine", self._params())
        if data is None:
            self.items, self.total, self.advisories = [], 0, 0
            return
        self.items = await with_planned_dates(self, [work_item(item) for item in data.get("items", [])])
        self.total = int(data.get("total", 0))
        self.advisories = int(data.get("advisories", 0))
        return replace_url("/workspace", self._url_pairs())

    def _reload(self):
        self.page = 1
        return WorkspaceState.load_items

    @rx.event
    def set_client(self, value: str):
        self.client = value
        return self._reload()

    @rx.event
    def set_status(self, value: str):
        self.status = value
        return self._reload()

    @rx.event
    def set_stage(self, value: str):
        self.stage = value
        return self._reload()

    @rx.event
    def set_show_done(self, value: bool):
        self.show_done = value
        # "Not affected" is only among the finished items.
        if not value and self.status == "NOT_AFFECTED":
            self.status = ALL
        return self._reload()

    @rx.event
    def go_page(self, page: int):
        self.page = max(1, min(page, self.total_pages))
        return WorkspaceState.load_items

    def _origin(self) -> str:
        return "workspace"

    def _after_status_change(self) -> list:
        return [WorkspaceState.load_items, SidebarWorkState.load_summary]


# The filter choices, for the pages.
# The employee filter, before the list of people. "All employees" is the
# default. "All employees (assigned)" = someone is on the current stage
# (the dashboard's "Work in progress"); "My current items" = I'm on the
# current stage (My Workspace, the sidebar badge); "Unassigned" = nobody
# on the current stage.
EMPLOYEE_FIXED_CHOICES = [
    ("All employees", ALL),
    ("All employees (assigned)", "assigned"),
    ("My current items", "mine_now"),
    ("Assigned to me (any stage)", "mine"),
    ("Unassigned", "unassigned"),
]
STATUS_CHOICES = [("Open (not done)", "open"), ("All statuses", ALL)] + [
    (label, code) for code, label in ITEM_STATUS_LABELS.items()
]
