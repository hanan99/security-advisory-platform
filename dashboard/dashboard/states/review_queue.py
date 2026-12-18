import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..constants import (
    CLIENT_STATUS_LABELS,
    advisory_status_label,
    client_status_label,
)
from .patch_schedule import planned_dates
from .work import SidebarWorkState, save_assignment, stage_fields
from ..utils import api_client, date_label, iso_date, last_days_range
from ..types import (
    ReviewQueueItem,
    ClientOption,
    ReviewQueueClientItem,
)
from .advisories import _VENDOR_API_NAME
from ..url_state import first, flag, has_any, positive_int, query_values, replace_url

# Open advisories: not decided yet, or applicable and not completed.
REVIEW_QUEUE_STATUSES = {
    "NEW",
    "REVIEWING",
    "APPLICABLE",
}

VIEW_BY_ADVISORY = "advisory"
VIEW_BY_CLIENT = "client"

# Client status filter (By client): select value -> API statuses.
# "open" = what the client still needs.
CLIENT_STATUS_FILTERS = {
    "open": ["REVIEWING", "SCHEDULED"],
    "all": [],
    **{
        status.lower(): [status]
        for status in CLIENT_STATUS_LABELS
    },
    # Checked, not affected (listed last).
    "not_affected": ["NOT_AFFECTED"],
}

ALL_CLIENTS = "all"

# Every choice either view keeps in the URL (url_state.py).
REVIEW_QUEUE_URL_KEYS = (
    "view", "status", "client", "client_status", "min_cvss", "severity",
    "vendor", "published_from", "published_to", "updated_from",
    "updated_to", "monitored", "page",
)

# CVEs shown per row; the rest behind "+N more".
CVE_PREVIEW_COUNT = 3


def _advisory_item(item: dict) -> ReviewQueueItem:
    """An advisory from the API (AdvisorySummaryResponse) as a row."""
    cves = [str(cve) for cve in item.get("cves") or []]
    cvss = item.get("cvss")
    published_at = item.get("published_at") or ""
    updated_at = item.get("updated_at") or ""

    return {
        "id": int(item["id"]),
        "vendor": str(item.get("vendor") or "Unknown"),
        "advisory_id": str(item.get("advisory_id") or ""),
        "title": str(item.get("title") or ""),
        "cves": ", ".join(cves),
        "cve_preview": cves[:CVE_PREVIEW_COUNT],
        "cves_more": max(len(cves) - CVE_PREVIEW_COUNT, 0),
        "cvss": (
            "N/A"
            if item.get("cvss_na")
            else f"{float(cvss):.1f}"
            if cvss is not None
            else "-"
        ),
        "severity": str(item.get("severity") or "Unknown"),
        "status": advisory_status_label(
            item.get("workflow_status")
        ),
        "published_date": (
            date_label(published_at) or "-"
        ),
        "updated_date": (
            date_label(updated_at) or "-"
        ),
        "href": f"/advisories/{item['id']}",
    }


class QueueFilters(rx.State, mixin=True):
    """Filters, paging and loading shared by both views. Each view's
    state has its own copy, so switching views keeps each view's
    filters. Every change reloads straight away (min CVSS: when the
    field is left or Enter is pressed)."""

    min_cvss: str = ""
    selected_severity: str = ""
    selected_vendor: str = ""
    published_from: str = ""
    published_to: str = ""
    updated_from: str = ""
    updated_to: str = ""
    monitored_only: bool = False

    total: int = 0
    page: int = 1
    page_size: int = 20

    loading: bool = False
    error: str = ""

    def _filter_params(self) -> dict:
        """The API query for the filters; ValueError for a bad min
        CVSS (shown, nothing loaded)."""
        params: dict = {
            "limit": self.page_size,
            "offset": (self.page - 1) * self.page_size,
        }

        if self.min_cvss.strip():
            try:
                min_cvss = float(self.min_cvss)
            except ValueError:
                min_cvss = -1.0

            if not 0 <= min_cvss <= 10:
                raise ValueError(
                    "Min CVSS must be a number from 0 to 10."
                )

            params["min_cvss"] = min_cvss

        if self.selected_severity:
            params["severity"] = self.selected_severity

        if self.selected_vendor:
            params["vendor"] = _VENDOR_API_NAME.get(
                self.selected_vendor,
                self.selected_vendor,
            )

        for name in (
            "published_from",
            "published_to",
            "updated_from",
            "updated_to",
        ):
            # Text in a date field that isn't a date: not applied.
            if iso_date(getattr(self, name)):
                params[name] = getattr(self, name)

        if self.monitored_only:
            params["relevant_only"] = True

        return params

    def _reload(self):
        self.page = 1
        return type(self).load_queue

    @rx.var
    def total_pages(self) -> int:
        return max(
            1,
            (self.total + self.page_size - 1)
            // self.page_size,
        )

    @rx.var
    def has_filters(self) -> bool:
        return bool(
            self.min_cvss
            or self.selected_severity
            or self.selected_vendor
            or self.published_from
            or self.published_to
            or self.updated_from
            or self.updated_to
            or self.monitored_only
        )

    @rx.event
    def set_min_cvss(self, value: str):
        # Typed only; applied by apply_min_cvss.
        self.min_cvss = value

    @rx.event
    def apply_min_cvss(self, _value=None):
        return self._reload()

    @rx.event
    def min_cvss_key_down(self, key: str):
        if key == "Enter":
            return self._reload()

    @rx.event
    def set_severity(self, value: str):
        self.selected_severity = (
            "" if value == "All severities" else value
        )
        return self._reload()

    @rx.event
    def set_vendor(self, value: str):
        self.selected_vendor = (
            "" if value == "All vendors" else value
        )
        return self._reload()

    @rx.event
    def set_published_from(self, value: str):
        self.published_from = value
        return self._reload()

    @rx.event
    def set_published_to(self, value: str):
        self.published_to = value
        return self._reload()

    @rx.event
    def set_updated_from(self, value: str):
        self.updated_from = value
        return self._reload()

    @rx.event
    def set_updated_to(self, value: str):
        self.updated_to = value
        return self._reload()

    @rx.event
    def set_last_days(self, days: int):
        """Published OR updated in the last `days` days (both ranges
        set: the OR rule)."""
        date_from, date_to = last_days_range(days)

        self.published_from = date_from
        self.published_to = date_to
        self.updated_from = date_from
        self.updated_to = date_to

        return self._reload()

    @rx.event
    def set_monitored_only(self, value: bool):
        self.monitored_only = value
        return self._reload()

    def _clear_view_filters(self):
        """The view's own filters (status tab, client, ...)."""

    @rx.event
    def clear_filters(self):
        self.min_cvss = ""
        self.selected_severity = ""
        self.selected_vendor = ""
        self.published_from = ""
        self.published_to = ""
        self.updated_from = ""
        self.updated_to = ""
        self.monitored_only = False
        self._clear_view_filters()

        return self._reload()

    # The view's own choices in the URL (status tab, client, ...).
    def _view_url_pairs(self) -> list[tuple[str, str]]:
        return []

    def _apply_view_url(self, values: dict[str, list[str]]):
        pass

    def _url_pairs(self) -> list[tuple[str, str]]:
        """The view's filters and page, for the URL (url_state.py)."""
        pairs = self._view_url_pairs()
        for key, value in (
            ("min_cvss", self.min_cvss.strip()),
            ("severity", self.selected_severity),
            ("vendor", self.selected_vendor),
            ("published_from", iso_date(self.published_from)),
            ("published_to", iso_date(self.published_to)),
            ("updated_from", iso_date(self.updated_from)),
            ("updated_to", iso_date(self.updated_to)),
        ):
            if value:
                pairs.append((key, value))
        if self.monitored_only:
            pairs.append(("monitored", "1"))
        if self.page != 1:
            pairs.append(("page", str(self.page)))
        return pairs

    def _apply_url(self, values: dict[str, list[str]]):
        """The URL's choices, replacing the view's current ones."""
        self.min_cvss = first(values, "min_cvss")
        self.selected_severity = first(values, "severity")
        self.selected_vendor = first(values, "vendor")
        self.published_from = first(values, "published_from")
        self.published_to = first(values, "published_to")
        self.updated_from = first(values, "updated_from")
        self.updated_to = first(values, "updated_to")
        self.monitored_only = flag(values, "monitored")
        self._clear_view_filters()
        self._apply_view_url(values)
        self.page = positive_int(values, "page")

    @rx.event
    def first_page(self):
        if self.page != 1:
            self.page = 1
            return type(self).load_queue

    @rx.event
    def previous_page(self):
        if self.page > 1:
            self.page -= 1
            return type(self).load_queue

    @rx.event
    def next_page(self):
        if self.page * self.page_size < self.total:
            self.page += 1
            return type(self).load_queue

    @rx.event
    def last_page(self):
        if self.page != self.total_pages:
            self.page = self.total_pages
            return type(self).load_queue


class ReviewQueueState(QueueFilters, rx.State):
    """By advisory (and which view is shown)."""

    view: str = VIEW_BY_ADVISORY

    selected_status: str = "NEW"

    items: list[ReviewQueueItem] = []

    def _load_view(self):
        if self.view == VIEW_BY_CLIENT:
            return ReviewQueueClientState.open_view

        return ReviewQueueState.load_queue

    @rx.event
    async def load_page(self):
        """On page load: the view that is shown. The view and its
        choices from the URL when it has them (Back, a reload, a link)."""
        values = query_values(self)
        if has_any(values, REVIEW_QUEUE_URL_KEYS):
            if first(values, "view") == VIEW_BY_CLIENT:
                self.view = VIEW_BY_CLIENT
                by_client = await self.get_state(ReviewQueueClientState)
                by_client._apply_url(values)
            else:
                self.view = VIEW_BY_ADVISORY
                self._apply_url(values)
        return self._load_view()

    def _clear_view_filters(self):
        self.selected_status = "NEW"

    def _view_url_pairs(self) -> list[tuple[str, str]]:
        return [] if self.selected_status == "NEW" else [("status", self.selected_status)]

    def _apply_view_url(self, values: dict[str, list[str]]):
        status = first(values, "status")
        if status in REVIEW_QUEUE_STATUSES:
            self.selected_status = status

    @rx.event
    def set_view(self, view: str | list[str]):
        # The segmented control's on_change type; always one value here.
        if isinstance(view, list):
            view = view[0] if view else ""

        if view not in (VIEW_BY_ADVISORY, VIEW_BY_CLIENT):
            return

        self.view = view

        return self._load_view()

    @rx.event
    def set_status(self, status: str):
        if status not in REVIEW_QUEUE_STATUSES:
            return

        self.selected_status = status

        return self._reload()

    @rx.event
    async def load_queue(self):
        self.loading = True
        self.error = ""

        yield

        try:
            params = {
                **self._filter_params(),
                "workflow_status": self.selected_status,
            }

            async with api_client(
                state=self,
                timeout=15.0,
            ) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/advisories/",
                    params=params,
                )

            response.raise_for_status()

            data = response.json()

            self.total = int(data.get("total", 0))
            self.items = [
                _advisory_item(item)
                for item in data.get("items", [])
            ]

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.items = []
            self.total = 0
            self.error = (
                "Could not load the review "
                f"queue: {exc}"
            )

        finally:
            self.loading = False

        yield replace_url("/review-queue", self._url_pairs())


class ReviewQueueClientState(QueueFilters, rx.State):
    """By client: one row per affected client + advisory."""

    selected_client: str = ALL_CLIENTS
    client_status: str = "open"

    client_options: list[ClientOption] = []

    items: list[ReviewQueueClientItem] = []

    def _clear_view_filters(self):
        self.selected_client = ALL_CLIENTS
        self.client_status = "open"

    def _view_url_pairs(self) -> list[tuple[str, str]]:
        pairs = [("view", VIEW_BY_CLIENT)]
        if self.selected_client != ALL_CLIENTS:
            pairs.append(("client", self.selected_client))
        if self.client_status != "open":
            pairs.append(("client_status", self.client_status))
        return pairs

    def _apply_view_url(self, values: dict[str, list[str]]):
        self.selected_client = first(values, "client", ALL_CLIENTS)
        client_status = first(values, "client_status")
        if client_status in CLIENT_STATUS_FILTERS:
            self.client_status = client_status

    @rx.event
    def open_view(self):
        # The client list only once; the rows every time.
        if not self.client_options:
            # Rows first: load_queue clears the error, so a client
            # list error stays shown.
            return [
                ReviewQueueClientState.load_queue,
                ReviewQueueClientState.load_client_options,
            ]

        return ReviewQueueClientState.load_queue

    @rx.event
    def set_client(self, value: str):
        self.selected_client = value
        return self._reload()

    @rx.event
    def set_client_status(self, value: str):
        if value not in CLIENT_STATUS_FILTERS:
            return

        self.client_status = value
        return self._reload()

    @rx.event
    async def assign(self, advisory_id: int, client_id: int, stage: str, value: str):
        """Assign (a user id) or unassign ("none") one stage of a row."""
        error = await save_assignment(self, advisory_id, client_id, stage, value)
        if error:
            self.error = error
            return
        return [ReviewQueueClientState.load_queue, SidebarWorkState.load_summary]

    @rx.event
    async def load_client_options(self):
        try:
            async with api_client(
                state=self,
                timeout=15.0,
            ) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/clients/",
                )

            response.raise_for_status()

            # Already sorted by name by the API.
            self.client_options = [
                {
                    "id": str(item["id"]),
                    "name": str(item.get("name") or ""),
                }
                for item in response.json()
            ]

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.client_options = []
            self.error = (
                f"Could not load the clients: {exc}"
            )

    @rx.event
    async def load_queue(self):
        self.loading = True
        self.error = ""

        yield

        try:
            params = self._filter_params()

            if self.selected_client != ALL_CLIENTS:
                params["client_id"] = int(
                    self.selected_client
                )

            statuses = CLIENT_STATUS_FILTERS.get(
                self.client_status,
                [],
            )

            if statuses:
                params["client_status"] = statuses

            async with api_client(
                state=self,
                timeout=15.0,
            ) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/review-queue/clients",
                    params=params,
                )

            response.raise_for_status()

            data = response.json()

            self.total = int(data.get("total", 0))
            self.items = [
                {
                    **_advisory_item(item["advisory"]),
                    "client_id": int(item["client_id"]),
                    "client_name": str(
                        item.get("client_name") or ""
                    ),
                    "client_status": (
                        "Not affected"
                        if item.get("client_status") == "NOT_AFFECTED"
                        else client_status_label(item.get("client_status"))
                    ),
                    **stage_fields("review", item.get("review")),
                    **stage_fields("update", item.get("update")),
                    "planned_label": "",
                    "planned_overdue": False,
                }
                for item in data.get("items", [])
            ]
            # Patch scheduling (trial): planned dates (none while off).
            dates = await planned_dates(self, [(i["id"], i["client_id"]) for i in self.items])
            if dates:
                self.items = [
                    {**i, "planned_label": dates[k]["label"], "planned_overdue": dates[k]["overdue"]}
                    if (k := f"{i['id']}-{i['client_id']}") in dates else i
                    for i in self.items
                ]

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.items = []
            self.total = 0
            self.error = (
                "Could not load the review "
                f"queue: {exc}"
            )

        finally:
            self.loading = False

        yield replace_url("/review-queue", self._url_pairs())
