# dashboard/dashboard/states/advisories.py
import reflex as rx
from ..config import API_BASE_URL
from ..utils import api_client, detected_label, iso_date, vendor_date_label
from ..url_state import first, flag, has_any, positive_int, query_values, replace_url
from ..constants import (
    ADVISORY_STATUS_BY_LABEL,
    VENDORS,
    advisory_status_label,
)

from ..types import AdvisoriesPageItem
from .list_status import ListStatusMixin, set_row_status
from .saved_searches import SavedSearchesState

# The dropdown shows each vendor's display `name`, but the API filters by
# its actual stored `Vendor.name` (`api_vendor`) -- these differ for e.g.
# "Palo Alto" -> "Palo Alto Networks" and "Citrix" -> "CITRIX". Selecting
# those in the filter must translate to the api_vendor value or the
# backend query matches nothing.
_VENDOR_API_NAME = {
    v["name"]: v["api_vendor"] for v in VENDORS
}

# The page's choices in its URL (url_state.py): name -> what it holds.
# detected / monitored / view / last_days are also the dashboard cards'.
ADVISORY_URL_KEYS = (
    "q", "vendor", "severity", "min_cvss", "status", "monitored", "product",
    "published_from", "published_to", "updated_from", "updated_to",
    "last_days", "detected", "detected_days", "priority", "potential_clients", "view", "sort", "order",
    "page",
)
ADVISORY_SORTS = ("published_at", "updated_at", "cvss", "detected_at")
# The sort dropdown: label -> sort_by.
SORT_BY_LABEL = {"Published date": "published_at", "Updated date": "updated_at", "Detected date": "detected_at"}


class AdvisoriesState(ListStatusMixin, rx.State):
    advisories: list[AdvisoriesPageItem] = []
    total: int = 0
    loading: bool = False
    error_message: str = ""
    search_query: str = ""
    # Vendors to show (display names); none = all vendors.
    selected_vendors: list[str] = []
    selected_severity: str = ""
    min_cvss: str = ""
    selected_status: str = ""
    relevant_only: bool = False
    published_from: str = ""
    published_to: str = ""
    updated_from: str = ""
    updated_to: str = ""
    # "Last N days" preset (0 = off): the API computes the dates
    # (last_days), the same rule as the dashboard's "Advisories (last 30
    # days)" card, so the totals match. The four date fields then only
    # show the dates it used; changing one turns the preset off.
    last_days: int = 0
    # Advisories our system created or updated today (Europe/Rome): the
    # same set as Today's CVEs on the dashboard.
    detected_today: bool = False
    # Created or updated by our system in the last N days (0 = off): the
    # dashboard's "Last 7 days" card.
    detected_days: int = 0
    # The dashboard's Priority Queue: monitored products, CVSS >= 7.0
    # (one backend filter, the same set as the card).
    priority: bool = False
    # At least one potentially affected client (a client has the
    # vendor): the dashboard's "To check" card (with status New).
    potential_clients: bool = False
    sort_by: str = "published_at"
    sort_order: str = "desc"
    page: int = 1
    page_size: int = 20
    selected_product: str = ""

    save_search_name: str = ""
    save_search_message: str = ""
    save_search_error: str = ""
    save_dialog_open: bool = False

    # "Export PDF": while the API builds it, and why it didn't (e.g. too
    # many advisories).
    exporting: bool = False
    export_message: str = ""


    @rx.event
    def show_saved_search_not_found(self):
        self.error_message = "Saved search not found."

    @rx.event
    async def load_advisories_page(self):
        self.error_message = ""

        try:
            query_params = (
                self.router.url.query_parameters
            )

            saved_search_id = query_params.get(
                "saved_search_id"
            )

            # The choices in the URL: from Back, a reload, a link, or a
            # dashboard card (only that card's filters, so the list
            # matches its count: Today's CVEs ?detected=today&monitored=1,
            # Priority Queue ?view=priority, ?last_days=30).
            values = query_values(self)
            if not saved_search_id and has_any(values, ADVISORY_URL_KEYS):
                self._reset_filters()
                self._apply_url(values)
                return AdvisoriesState.load_advisories

            # Normal /advisories visit:
            # just load with the current filters.
            if not saved_search_id:
                return AdvisoriesState.load_advisories

            # Defensive handling in case Reflex
            # supplies more than one value.
            if isinstance(
                saved_search_id,
                list,
            ):
                if not saved_search_id:
                    return AdvisoriesState.load_advisories

                saved_search_id = (
                    saved_search_id[0]
                )

            async with api_client(
                state=self,
            ) as client:
                response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/saved-searches/"
                        f"{saved_search_id}"
                    )
                )

                # Missing, or someone else's (saved searches
                # are personal): the API answers 404 to both.
                # The message comes after the load, which clears
                # error_message.
                if response.status_code == 404:
                    return [
                        AdvisoriesState.load_advisories,
                        AdvisoriesState.show_saved_search_not_found,
                    ]

                response.raise_for_status()

                saved_search = (
                    response.json()
                )

            filters = saved_search.get(
                "filters",
                {},
            )

            # ----------------------------------
            # Restore every saved filter
            # ----------------------------------

            self.search_query = str(
                filters.get(
                    "search_query"
                )
                or ""
            )

            # One vendor (older saved searches) or several.
            saved_vendor = filters.get("vendor") or []
            self.selected_vendors = [
                str(name)
                for name in (
                    [saved_vendor]
                    if isinstance(saved_vendor, str)
                    else saved_vendor
                )
                if name
            ]

            self.selected_severity = str(
                filters.get(
                    "severity"
                )
                or ""
            )

            min_cvss = filters.get(
                "min_cvss"
            )

            self.min_cvss = (
                str(min_cvss)
                if min_cvss is not None
                else ""
            )

            self.selected_status = str(
                filters.get(
                    "workflow_status"
                )
                or ""
            )

            self.relevant_only = bool(
                filters.get(
                    "relevant_only",
                    False,
                )
            )

            self.selected_product = str(
                filters.get(
                    "product"
                )
                or ""
            )

            self.published_from = str(
                filters.get(
                    "published_from"
                )
                or ""
            )

            self.published_to = str(
                filters.get(
                    "published_to"
                )
                or ""
            )

            self.updated_from = str(
                filters.get(
                    "updated_from"
                )
                or ""
            )

            self.updated_to = str(
                filters.get(
                    "updated_to"
                )
                or ""
            )

            # A saved search has explicit dates.
            self.last_days = 0

            self.detected_today = bool(
                filters.get(
                    "detected_today"
                )
            )

            self.detected_days = int(
                filters.get("detected_days") or 0
            )

            self.priority = bool(
                filters.get(
                    "priority"
                )
            )

            self.potential_clients = bool(
                filters.get("potential_clients")
            )

            self.sort_by = str(
                filters.get(
                    "sort_by"
                )
                or "published_at"
            )

            self.sort_order = str(
                filters.get(
                    "sort_order"
                )
                or "desc"
            )

            # Always open a saved search
            # from the first results page.
            self.page = 1

            return AdvisoriesState.load_advisories

        except Exception as exc:
            self.error_message = str(
                exc
            )


    def _filter_params(self) -> dict:
        """The search as API query parameters: the list and its PDF
        export send the same ones."""
        params = {}

        if self.search_query.strip():
            params["search"] = (
                self.search_query.strip()
            )

        # Several vendors: ?vendor=A&vendor=B (any of them).
        if self.selected_vendors:
            params["vendor"] = [
                _VENDOR_API_NAME.get(name, name)
                for name in self.selected_vendors
            ]

        if self.selected_severity:
            params["severity"] = (
                self.selected_severity
            )

        if self.min_cvss.strip():
            params["min_cvss"] = float(
                self.min_cvss
            )

        if self.selected_status:
            params["workflow_status"] = (
                self.selected_status
            )

        if self.relevant_only:
            params["relevant_only"] = True

        if self.last_days:
            params["last_days"] = self.last_days

        else:
            if iso_date(self.published_from):
                params["published_from"] = (
                    self.published_from
                )

            if iso_date(self.published_to):
                params["published_to"] = (
                    self.published_to
                )

            if iso_date(self.updated_from):
                params["updated_from"] = (
                    self.updated_from
                )

            if iso_date(self.updated_to):
                params["updated_to"] = (
                    self.updated_to
                )

        if self.selected_product.strip():
            params["product"] = (
                self.selected_product.strip()
            )

        if self.detected_days:
            params["detected_days"] = self.detected_days
        elif self.detected_today:
            params["detected_today"] = True

        if self.priority:
            params["priority"] = True

        if self.potential_clients:
            params["potential_clients"] = True

        params["sort_by"] = self.sort_by
        params["sort_order"] = self.sort_order

        return params

    def _after_status_change(self, advisory_id: int, label: str):
        """The row changes at once; the page reloads (with a status
        filter the row may leave it)."""
        self.advisories = set_row_status(self.advisories, advisory_id, label)
        return AdvisoriesState.load_advisories

    @rx.event
    async def load_advisories(self):
        self.loading = True
        self.error_message = ""
        # Another search: an earlier export's message no longer applies.
        self.export_message = ""
        # ...nor the selection (another page of the same search keeps it).
        self._keep_selection_for_search()

        try:
            params = {
                "limit": self.page_size,
                "offset": (
                    (self.page - 1)
                    * self.page_size
                ),
                **self._filter_params(),
            }

            async with api_client(
                state=self,
            ) as client:
                response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                    ),
                    params=params,
                )

                response.raise_for_status()

                data = response.json()

                self.total = data.get(
                    "total",
                    0,
                )

                # Show the dates the preset used.
                if self.last_days and data.get("date_from"):
                    self.published_from = data["date_from"]
                    self.updated_from = data["date_from"]
                    self.published_to = data["date_to"]
                    self.updated_to = data["date_to"]

                self.advisories = [
                    {
                        "id": item["id"],
                        "vendor": str(
                            item.get(
                                "vendor",
                                "",
                            )
                        ),
                        "advisory_id": str(
                            item.get(
                                "advisory_id",
                                "",
                            )
                        ),
                        "title": str(
                            item.get(
                                "title",
                                "",
                            )
                        ),
                        "cves": ", ".join(
                            item.get(
                                "cves",
                                [],
                            )
                        ),
                        # "N/A": no score, set by hand.
                        "cvss": (
                            "N/A"
                            if item.get("cvss_na")
                            else str(item["cvss"])
                            if item.get("cvss")
                            is not None
                            else "—"
                        ),
                        "severity": str(
                            item.get(
                                "severity"
                            )
                            or "Unknown"
                        ),
                        "status": advisory_status_label(
                            item.get(
                                "workflow_status"
                            )
                        ),
                        # Italian time, "12-10-2026 15:26".
                        "published_date": vendor_date_label(
                            item.get("published_at")
                        ) or "—",
                        "updated_date": vendor_date_label(
                            item.get("updated_at")
                        ) or "—",
                        # "Detected today": when our system detected
                        # today's change (empty otherwise).
                        "detected": detected_label(
                            item.get("detected_at")
                        ),
                        "href": f'/advisories/{item["id"]}',
                    }
                    for item in data.get(
                        "items",
                        [],
                    )
                ]

        except Exception as exc:
            self.error_message = str(exc)

        finally:
            self.loading = False

        # What's shown, in the URL: Back returns to exactly this.
        return replace_url("/advisories", self._url_pairs())

    @rx.event
    async def export_pdf(self):
        """Every advisory of the current search as a PDF, built by the
        API from the same parameters as the list."""
        self.exporting = True
        self.export_message = ""
        yield

        try:
            async with api_client(
                state=self,
                # Up to 5,000 rows take the API several seconds.
                timeout=120.0,
            ) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/advisories/export.pdf",
                    params=self._filter_params(),
                )

            # More than 5,000: the API's message asks to narrow the
            # filters.
            if response.status_code == 422:
                detail = response.json().get("detail")
                self.export_message = (
                    detail
                    if isinstance(detail, str)
                    else "Check the filters and try again."
                )
                return

            response.raise_for_status()

            filename = response.headers.get(
                "content-disposition", ""
            ).partition('filename="')[2].rstrip('"') or "advisories.pdf"

            yield rx.download(
                data=response.content,
                filename=filename,
                mime_type="application/pdf",
            )

        except Exception as exc:
            self.export_message = str(exc)

        finally:
            self.exporting = False

    def _url_pairs(self) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        if self.search_query.strip():
            pairs.append(("q", self.search_query.strip()))
        pairs += [("vendor", name) for name in self.selected_vendors]
        for key, value in (
            ("severity", self.selected_severity),
            ("min_cvss", self.min_cvss.strip()),
            ("status", self.selected_status),
            ("product", self.selected_product.strip()),
        ):
            if value:
                pairs.append((key, value))
        if self.relevant_only:
            pairs.append(("monitored", "1"))
        if self.last_days:
            pairs.append(("last_days", str(self.last_days)))
        else:
            for key in ("published_from", "published_to", "updated_from", "updated_to"):
                if iso_date(getattr(self, key)):
                    pairs.append((key, getattr(self, key)))
        if self.detected_days:
            pairs.append(("detected_days", str(self.detected_days)))
        elif self.detected_today:
            pairs.append(("detected", "today"))
        if self.priority:
            pairs.append(("view", "priority"))
        if self.potential_clients:
            pairs.append(("potential_clients", "1"))
        if self.sort_by != "published_at":
            pairs.append(("sort", self.sort_by))
        if self.sort_order != "desc":
            pairs.append(("order", self.sort_order))
        if self.page != 1:
            pairs.append(("page", str(self.page)))
        return pairs

    def _apply_url(self, values: dict[str, list[str]]):
        """The URL's choices, on the defaults (_reset_filters)."""
        self.search_query = first(values, "q")
        self.selected_vendors = [name for name in values.get("vendor", []) if name]
        self.selected_severity = first(values, "severity")
        min_cvss = first(values, "min_cvss")
        try:
            if 0 <= float(min_cvss) <= 10:
                self.min_cvss = min_cvss
        except ValueError:
            pass
        self.selected_status = first(values, "status")
        self.selected_product = first(values, "product")
        self.relevant_only = flag(values, "monitored")
        self.last_days = positive_int(values, "last_days", 0)
        if not self.last_days:
            for key in ("published_from", "published_to", "updated_from", "updated_to"):
                setattr(self, key, first(values, key))
        self.detected_today = first(values, "detected") == "today"
        detected_days = positive_int(values, "detected_days", 0)
        self.detected_days = detected_days if detected_days <= 31 else 0
        self.priority = first(values, "view") == "priority" or flag(values, "priority")
        self.potential_clients = flag(values, "potential_clients")
        sort = first(values, "sort")
        self.sort_by = sort if sort in ADVISORY_SORTS else "published_at"
        self.sort_order = "asc" if first(values, "order") == "asc" else "desc"
        self.page = positive_int(values, "page")

    @rx.event
    def set_search_query(
        self,
        value: str,
    ):
        self.search_query = value

    @rx.event
    def toggle_vendor(
        self,
        name: str,
        checked: bool,
    ):
        chosen = [v for v in self.selected_vendors if v != name]
        if checked:
            chosen.append(name)
        # In the vendor list's order.
        order = {v["name"]: i for i, v in enumerate(VENDORS)}
        self.selected_vendors = sorted(chosen, key=lambda v: order.get(v, len(order)))

    @rx.event
    def clear_vendors(self):
        self.selected_vendors = []

    @rx.var
    def vendors_label(self) -> str:
        """The vendor filter's button: all, the names, or how many."""
        if not self.selected_vendors:
            return "All vendors"
        if len(self.selected_vendors) <= 2:
            return ", ".join(self.selected_vendors)
        return f"{len(self.selected_vendors)} vendors"

    @rx.event
    def set_severity(
        self,
        value: str,
    ):
        self.selected_severity = (
            ""
            if value == "All severities"
            else value
        )

    @rx.event
    def set_min_cvss(
        self,
        value: str,
    ):
        self.min_cvss = value

    @rx.event
    def set_status(
        self,
        value: str,
    ):
        # The dropdown shows labels; the API takes the status value.
        self.selected_status = (
            ADVISORY_STATUS_BY_LABEL.get(
                value,
                "",
            )
        )

    @rx.var
    def selected_status_label(self) -> str:
        return (
            advisory_status_label(
                self.selected_status
            )
            if self.selected_status
            else "All statuses"
        )

    @rx.event
    def set_relevant_only(
        self,
        value: bool,
    ):
        self.relevant_only = value


    @rx.event
    def set_published_from(
        self,
        value: str,
    ):
        self.published_from = value
        self.last_days = 0


    @rx.event
    def set_published_to(
        self,
        value: str,
    ):
        self.published_to = value
        self.last_days = 0


    @rx.event
    def set_updated_from(
        self,
        value: str,
    ):
        self.updated_from = value
        self.last_days = 0


    @rx.event
    def set_updated_to(
        self,
        value: str,
    ):
        self.updated_to = value
        self.last_days = 0


    @rx.event
    def set_last_days(
        self,
        days: int,
    ):
        """Published OR updated in the last `days` days, applied
        straight away. The API computes the dates (last_days) and the
        date fields show them after the load."""
        self.last_days = days

        self.page = 1
        return AdvisoriesState.load_advisories


    @rx.event
    def set_sort_by(
        self,
        value: str,
    ):
        self.sort_by = SORT_BY_LABEL.get(value, "published_at")
        self.page = 1
        return AdvisoriesState.load_advisories


    @rx.event
    def set_sort_order(
        self,
        value: str,
    ):
        self.sort_order = (
            "asc"
            if value == "Oldest first"
            else "desc"
        )
        self.page = 1
        return AdvisoriesState.load_advisories


    @rx.var
    def total_pages(self) -> int:
        return max(
            1,
            (
                self.total
                + self.page_size
                - 1
            )
            // self.page_size,
        )

    @rx.event
    def first_page(self):
        if self.page != 1:
            self.page = 1
            return AdvisoriesState.load_advisories


    @rx.event
    def previous_page(self):
        if self.page > 1:
            self.page -= 1
            return AdvisoriesState.load_advisories


    @rx.event
    def next_page(self):
        if (
            self.page
            * self.page_size
            < self.total
        ):
            self.page += 1
            return AdvisoriesState.load_advisories


    @rx.event
    def last_page(self):
        last_page = max(
            1,
            (
                self.total
                + self.page_size
                - 1
            )
            // self.page_size,
        )

        if self.page != last_page:
            self.page = last_page
            return AdvisoriesState.load_advisories


    @rx.event
    def apply_filters(self):
        self.page = 1
        return AdvisoriesState.load_advisories

    @rx.event
    def set_product(
        self,
        value: str,
    ):
        self.selected_product = value

    @rx.event
    def clear_filters(self):
        self._reset_filters()
        return AdvisoriesState.load_advisories

    @rx.event
    def remove_detected_today(self):
        self.detected_today = False
        self.page = 1
        return AdvisoriesState.load_advisories

    @rx.event
    def remove_detected_days(self):
        self.detected_days = 0
        self.page = 1
        return AdvisoriesState.load_advisories

    @rx.event
    def remove_priority(self):
        self.priority = False
        self.page = 1
        return AdvisoriesState.load_advisories

    @rx.event
    def set_potential_clients(self, value: bool):
        self.potential_clients = value

    @rx.event
    def remove_potential_clients(self):
        self.potential_clients = False
        self.page = 1
        return AdvisoriesState.load_advisories

    @rx.var
    def sort_by_label(self) -> str:
        return next(
            (label for label, value in SORT_BY_LABEL.items() if value == self.sort_by),
            "Published date",
        )

    def _reset_filters(self):
        self.search_query = ""
        self.selected_vendors = []
        self.selected_severity = ""
        self.min_cvss = ""
        self.selected_status = ""
        self.relevant_only = False
        self.selected_product = ""
        self.published_from = ""
        self.published_to = ""
        self.updated_from = ""
        self.updated_to = ""
        self.last_days = 0
        self.detected_today = False
        self.detected_days = 0
        self.priority = False
        self.potential_clients = False
        self.sort_by = "published_at"
        self.sort_order = "desc"

        self.page = 1

    @rx.event
    def set_save_search_name(
        self,
        value: str,
    ):
        self.save_search_name = value


    @rx.event
    async def save_current_search(self):
        self.save_search_message = ""
        self.save_search_error = ""

        name = self.save_search_name.strip()

        if not name:
            self.save_search_error = (
                "Please enter a search name."
            )
            return

        filters = {
            "relevant_only": self.relevant_only,
        }

        if self.search_query.strip():
            filters["search_query"] = (
                self.search_query.strip()
            )

        if self.selected_vendors:
            filters["vendor"] = list(
                self.selected_vendors
            )

        if self.selected_severity:
            filters["severity"] = (
                self.selected_severity
            )

        if self.min_cvss.strip():
            filters["min_cvss"] = float(
                self.min_cvss
            )

        if self.selected_status:
            filters["workflow_status"] = (
                self.selected_status
            )

        if self.selected_product.strip():
            filters["product"] = (
                self.selected_product.strip()
            )

        if self.published_from:
            filters["published_from"] = (
                self.published_from
            )

        if self.published_to:
            filters["published_to"] = (
                self.published_to
            )

        if self.updated_from:
            filters["updated_from"] = (
                self.updated_from
            )

        if self.updated_to:
            filters["updated_to"] = (
                self.updated_to
            )

        if self.detected_today:
            filters["detected_today"] = True

        if self.detected_days:
            filters["detected_days"] = self.detected_days

        if self.priority:
            filters["priority"] = True

        if self.potential_clients:
            filters["potential_clients"] = True

        if self.sort_by != "published_at":
            filters["sort_by"] = self.sort_by

        if self.sort_order != "desc":
            filters["sort_order"] = self.sort_order

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.post(
                    (
                        f"{API_BASE_URL}/"
                        "api/saved-searches/"
                    ),
                    # The API sets the owner from the
                    # logged-in user.
                    json={
                        "name": name,
                        "filters": filters,
                    },
                )

                if response.status_code == 409:
                    data = response.json()

                    self.save_search_error = (
                        data.get(
                            "detail",
                            "A saved search with this name already exists.",
                        )
                    )
                    return

                response.raise_for_status()



                self.save_search_message = (
                    f'Saved search "{name}".'
                )

                self.save_search_name = ""
                self.save_dialog_open = False

            # The "Saved searches" menu shows the new one.
            return SavedSearchesState.load_saved_searches

        except Exception as exc:
            self.save_search_error = str(exc)

    @rx.event
    def open_save_dialog(self):
        # A new name each time (Cancel discarded the last one).
        self.save_search_name = ""
        self.save_search_error = ""
        self.save_search_message = ""
        self.save_dialog_open = True

    @rx.var
    def save_search_dirty(self) -> bool:
        """A name typed and not saved (components/unsaved.py)."""
        return self.save_dialog_open and self.save_search_name.strip() != ""


    @rx.event
    def close_save_dialog(self):
        self.save_dialog_open = False


    @rx.event
    def set_save_dialog_open(
        self,
        value: bool,
    ):
        self.save_dialog_open = value

    # -----------------------------------------------------------------
    # Bulk workflow status (CVE users; the API refuses everyone else).
    # The selection: rows ticked (kept across pages of the same search),
    # or every advisory matching the search (all_matching: the API
    # recomputes them with the list's own filters). A different search
    # clears it.
    # -----------------------------------------------------------------

    # "Select" on: checkboxes and the selection bar; off ("Done"): the
    # plain list, nothing selected. A bulk change keeps it on.
    selection_mode: bool = False
    selected_ids: list[int] = []
    all_matching: bool = False
    _selection_key: str = ""

    bulk_dialog_open: bool = False
    bulk_status_label: str = ""
    # How many the dialog asks about (fixed when it opens).
    bulk_dialog_count: int = 0
    bulk_busy: bool = False
    bulk_error: str = ""

    # The result message, with Undo.
    bulk_result: str = ""
    bulk_result_is_undo: bool = False
    bulk_action_id: int = 0
    bulk_undo_until: str = ""
    # The skipped advisories ("list them"), for the dialog or result.
    bulk_skipped_items: list[dict[str, str]] = []
    bulk_skipped_total: int = 0
    bulk_show_skipped: bool = False

    def _search_key(self) -> str:
        params = {k: v for k, v in self._filter_params().items() if k not in ("sort_by", "sort_order")}
        return repr(sorted(params.items()))

    def _keep_selection_for_search(self):
        key = self._search_key()
        if key != self._selection_key:
            self.selected_ids = []
            self.all_matching = False
            self._selection_key = key

    @rx.var
    def selected_count(self) -> int:
        return self.total if self.all_matching else len(self.selected_ids)

    @rx.var
    def page_all_selected(self) -> bool:
        ids = [int(item["id"]) for item in self.advisories]
        return self.all_matching or (bool(ids) and all(i in self.selected_ids for i in ids))

    @rx.event
    def start_selection(self):
        """"Select": checkboxes and the selection bar appear."""
        self.selection_mode = True

    @rx.event
    def end_selection(self):
        """"Done": back to the plain list, nothing selected."""
        self.selection_mode = False
        self.selected_ids = []
        self.all_matching = False

    @rx.event
    def toggle_row(self, advisory_id: int, checked: bool):
        advisory_id = int(advisory_id)
        if self.all_matching:
            # Unticking one row of "all matching": back to this page's rows.
            self.all_matching = False
            self.selected_ids = [int(item["id"]) for item in self.advisories]
        ids = [i for i in self.selected_ids if i != advisory_id]
        if checked:
            ids.append(advisory_id)
        self.selected_ids = ids

    @rx.event
    def select_page(self):
        """Every row of this page (added to rows ticked on other pages of
        the same search)."""
        page = [int(item["id"]) for item in self.advisories]
        self.all_matching = False
        self.selected_ids = [i for i in self.selected_ids if i not in page] + page

    @rx.event
    def select_all_matching(self):
        self.all_matching = True

    @rx.event
    def clear_selection(self):
        self.selected_ids = []
        self.all_matching = False

    def _bulk_body(self) -> dict:
        return {
            "status": ADVISORY_STATUS_BY_LABEL.get(self.bulk_status_label, ""),
            "advisory_ids": [] if self.all_matching else self.selected_ids,
            "all_matching": self.all_matching,
        }

    def _bulk_params(self) -> dict:
        # The list's own search (all pages) for "all matching".
        return self._filter_params() if self.all_matching else {}

    def _set_skipped(self, data: dict):
        self.bulk_skipped_total = int(data.get("skipped") or 0)
        self.bulk_skipped_items = [
            {
                "label": f'{item["vendor"]} {item["advisory_id"]}: {item["title"]}',
                "href": f'/advisories/{item["id"]}',
            }
            for item in data.get("skipped_items") or []
        ]
        self.bulk_show_skipped = False

    @staticmethod
    def _detail(response) -> str:
        try:
            detail = response.json().get("detail")
        except Exception:
            detail = None
        if response.status_code == 403:
            return "Your account can't change advisories."
        return detail if isinstance(detail, str) else f"Error {response.status_code}"

    @rx.event
    def open_bulk_dialog(self, label: str):
        """"Set workflow status…" -> a status: "Set N advisories to
        <status>?" with Confirm / Cancel."""
        self.bulk_status_label = label
        self.bulk_dialog_count = self.selected_count
        self.bulk_error = ""
        self.bulk_dialog_open = True

    @rx.event
    def set_bulk_dialog_open(self, value: bool):
        self.bulk_dialog_open = value

    @rx.event
    def toggle_bulk_skipped(self):
        self.bulk_show_skipped = not self.bulk_show_skipped

    @rx.event
    async def apply_bulk_status(self):
        self.bulk_busy = True
        self.bulk_error = ""
        yield
        try:
            async with api_client(state=self, timeout=120.0) as client:
                response = await client.post(
                    f"{API_BASE_URL}/api/advisories/bulk-status",
                    params=self._bulk_params(),
                    json=self._bulk_body(),
                )
            if response.status_code != 200:
                self.bulk_error = self._detail(response)
                return
            data = response.json()
            changed = int(data.get("changed") or 0)
            skipped = int(data.get("skipped") or 0)
            unchanged = int(data.get("unchanged") or 0)
            noun = "advisory" if changed == 1 else "advisories"
            parts = [f"{changed} {noun} set to {self.bulk_status_label}."]
            if skipped:
                parts.append(f"{skipped} have client work and were not changed.")
            if unchanged:
                parts.append(f"{unchanged} were already {self.bulk_status_label}.")
            self.bulk_result = " ".join(parts)
            self.bulk_result_is_undo = False
            self.bulk_action_id = int(data.get("action_id") or 0)
            undo_until = data.get("undo_until") or ""
            self.bulk_undo_until = detected_label(undo_until)[-5:] if undo_until else ""
            self._set_skipped(data)
            self.bulk_dialog_open = False
            self.selected_ids = []
            self.all_matching = False
            yield AdvisoriesState.load_advisories
        except Exception as exc:
            self.bulk_error = str(exc)
        finally:
            self.bulk_busy = False

    @rx.event
    async def undo_bulk_status(self):
        if not self.bulk_action_id:
            return
        self.bulk_busy = True
        yield
        try:
            async with api_client(state=self, timeout=120.0) as client:
                response = await client.post(
                    f"{API_BASE_URL}/api/advisories/bulk-status/{self.bulk_action_id}/undo",
                )
            if response.status_code != 200:
                self.bulk_result = self._detail(response)
                self.bulk_action_id = 0
                return
            data = response.json()
            changed = int(data.get("changed") or 0)
            skipped = int(data.get("skipped") or 0)
            noun = "advisory" if changed == 1 else "advisories"
            self.bulk_result = f"Undone: {changed} {noun} set back to their previous status." + (
                f" {skipped} changed since (or now have client work) and were kept." if skipped else ""
            )
            self.bulk_result_is_undo = True
            self.bulk_action_id = 0
            self._set_skipped(data)
            yield AdvisoriesState.load_advisories
        except Exception as exc:
            self.bulk_result = str(exc)
        finally:
            self.bulk_busy = False

    @rx.event
    def dismiss_bulk_result(self):
        self.bulk_result = ""
        self.bulk_action_id = 0
        self.bulk_skipped_items = []
        self.bulk_skipped_total = 0
