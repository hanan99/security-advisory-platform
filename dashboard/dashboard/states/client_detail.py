import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..constants import (
    CLIENT_STATUS_BY_LABEL,
    CLIENT_STATUS_LABELS,
    client_status_label,
)
from ..url_state import first, flag, positive_int, query_values, replace_url
from ..components.unsaved import snapshot
from ..utils import (
    api_client,
    contact_label,
    contact_payload,
    date_label,
    invalid_contact_email_message,
    invalid_date_message,
    iso_date,
    not_affected_note,
)
from .item_time import TimeSpentDialogState, TimeSpentNeeded, time_spent_required
from .version_note import VersionNoteState
from .patch_schedule import PlannedDateNeeded, ScheduleDialogState, planned_date_required
from ..types import (
    ClientContactEditItem,
    ClientContactItem,
    ClientCVEItem,
    ClientVendorDetailItem,
    ClientVendorEditItem,
    VendorOption,
)

# "Recent related CVEs": filtered, sorted and paged by the API over all
# the client's related CVEs (app/services/client_cves.py).
CVE_PAGE_SIZE = 50
# Rows that fit in the box (components/list_box.py, 380px): rows are
# about 81px (advisory title on a few lines) under the header. More
# than that: "Show all".
CVE_ROWS_VISIBLE = 4
CVE_DEFAULT_SORT = "published"
CVE_DEFAULT_ORDER = "desc"
# The status filter's values; "NOT_CHECKED": nobody decided on the CVE;
# "NOT_AFFECTED": checked, not affected.
CVE_STATUS_FILTERS = {
    **CLIENT_STATUS_LABELS,
    "NOT_CHECKED": "Not checked",
    "NOT_AFFECTED": "Not affected",
}
# Date filters: column -> the API's parameter prefix.
CVE_DATE_FILTERS = {
    "published": "published",
    "updated": "updated",
    "last_change": "changed",
}


def _cvss_score(text: str) -> float | None:
    """The CVSS minimum typed, None while empty or not a score."""
    try:
        value = float(text.replace(",", "."))
    except ValueError:
        return None
    return value if 0 <= value <= 10 else None


def _day(value) -> str:
    return date_label(value)


def _cve_row(item: dict) -> ClientCVEItem:
    return {
        "cve_id": str(item.get("cve_id") or ""),
        "advisory_db_id": int(item["advisory_db_id"]),
        "advisory_reference": str(item.get("advisory_reference") or ""),
        "advisory_title": str(item.get("advisory_title") or ""),
        "vendor_name": str(item.get("vendor_name") or ""),
        "cvss": (
            str(item["cvss"])
            if item.get("cvss") is not None
            else ""
        ),
        "severity": str(item.get("severity") or ""),
        "published_at": _day(item.get("published_at")),
        "updated_at": _day(item.get("updated_at")),
        "last_change": _day(item.get("last_change")),
        "analysis_enabled": bool(item.get("analysis_enabled", False)),
        "remediation_enabled": bool(item.get("remediation_enabled", False)),
        "is_affected": bool(item.get("is_affected", False)),
        # Empty: not affected, no status.
        "client_status": client_status_label(item.get("client_status")),
        "reviewed_at": _day(item.get("reviewed_at")),
        # Checked, not affected (the API lists it last; lighter).
        "not_affected": bool(item.get("not_affected")),
        "not_affected_note": not_affected_note(item),
        "version_note": str(item.get("version_note") or ""),
        "review_assignee": str(item.get("review_assignee") or ""),
        "update_assignee": str(item.get("update_assignee") or ""),
        "href": "/advisories/" + str(item["advisory_db_id"]),
    }


class ClientDetailState(rx.State):
    loading: bool = False
    saving: bool = False
    deleting: bool = False

    error_message: str = ""
    not_found: bool = False

    edit_mode: bool = False

    save_confirm_open: bool = False
    delete_confirm_open: bool = False


    @rx.var
    def client_number(self) -> int:
        """The page's client id (the route's) as a number, for the
        note icons."""
        try:
            return int(self.client_id)
        except (TypeError, ValueError):
            return 0

    # Current saved client values.
    name: str = ""
    contract_number: str = ""
    annual_contract_fee: str = ""
    contract_start: str = ""
    contract_end: str = ""
    contract_type: str = ""
    priority: str = ""
    notes: str = ""

    contacts: list[ClientContactItem] = []
    vendors: list[ClientVendorDetailItem] = []

    related_cves: list[ClientCVEItem] = []
    # Matching the filters / all the client's related CVEs.
    related_cve_count: int = 0
    related_cve_total_all: int = 0

    # The column menus (sort and filters; applied by the API).
    cve_sort: str = CVE_DEFAULT_SORT
    cve_order: str = CVE_DEFAULT_ORDER
    cve_statuses: list[str] = []
    # "", "yes" or "no".
    cve_affected: str = ""
    cve_vendors: list[str] = []
    cve_severities: list[str] = []
    cve_min_cvss: str = ""
    # Column (CVE_DATE_FILTERS) -> "YYYY-MM-DD".
    cve_dates_from: dict[str, str] = {column: "" for column in CVE_DATE_FILTERS}
    cve_dates_to: dict[str, str] = {column: "" for column in CVE_DATE_FILTERS}
    # Per stage ("review" / "update"): "" anyone, "unassigned" or a user id.
    cve_assignees: dict[str, str] = {"review": "", "update": ""}
    # The values present, for the vendor and severity menus.
    cve_vendor_options: list[str] = []
    cve_severity_options: list[str] = []

    cve_page: int = 1
    cves_expanded: bool = False

    vendor_options: list[VendorOption] = []

    edit_contacts: list[ClientContactEditItem] = []
    edit_vendors: list[ClientVendorEditItem] = []

    next_contact_key: int = 1

    # Editable copies.
    edit_name: str = ""
    edit_contract_number: str = ""
    edit_annual_contract_fee: str = ""
    edit_contract_start: str = ""
    edit_contract_end: str = ""
    edit_contract_type: str = ""
    edit_priority: str = ""
    edit_notes: str = ""
    # The editable copies as they were when editing started
    # (components/unsaved.py: unsaved changes = different now).
    edit_initial: str = ""

    def _edit_snapshot(self) -> str:
        return snapshot(
            self.edit_name,
            self.edit_contract_number,
            self.edit_annual_contract_fee,
            self.edit_contract_start,
            self.edit_contract_end,
            self.edit_contract_type,
            self.edit_priority,
            self.edit_notes,
            # The keys only number the form's rows.
            [
                {key: value for key, value in contact.items() if key != "contact_key"}
                for contact in self.edit_contacts
            ],
            self.edit_vendors,
        )

    # The saved dates as shown (the state keeps ISO for the edit form).
    @rx.var
    def contract_start_label(self) -> str:
        return date_label(self.contract_start)

    @rx.var
    def contract_end_label(self) -> str:
        return date_label(self.contract_end)

    @rx.var
    def edit_dirty(self) -> bool:
        if not self.edit_mode:
            return False
        return self._edit_snapshot() != self.edit_initial

    @rx.event
    async def load_client(self):
        self.loading = True
        self.error_message = ""
        self.not_found = False
        self.edit_mode = False
        self.save_confirm_open = False
        self.delete_confirm_open = False


        self.related_cves = []
        self.related_cve_count = 0
        self.related_cve_total_all = 0
        self._reset_cve_view()
        # Back, a reload or a link: the table's choices in the URL.
        self._apply_cve_url(query_values(self))

        try:
            client_id = int(self.client_id)

            async with api_client(
                state=self,
            ) as client:
                response = await client.get(
                    (
                        f"{API_BASE_URL}"
                        f"/api/clients/{client_id}"
                    )
                )

                vendors_response = await client.get(
                    f"{API_BASE_URL}/api/vendors/"
                )

            if response.status_code == 404:
                self.not_found = True
                return

            vendors_response.raise_for_status()

            data = response.json()
            vendors_data = vendors_response.json()

            self.vendor_options = [
                {
                    "id": int(item["id"]),
                    "name": str(item["name"]),
                }
                for item in vendors_data
            ]

            self.name = str(
                data.get("name")
                or ""
            )

            self.contract_number = str(
                data.get("contract_number")
                or ""
            )

            self.annual_contract_fee = (
                str(
                    data.get(
                        "annual_contract_fee"
                    )
                )
                if data.get(
                    "annual_contract_fee"
                )
                is not None
                else ""
            )

            self.contract_start = str(
                data.get("contract_start")
                or ""
            )

            self.contract_end = str(
                data.get("contract_end")
                or ""
            )

            self.contract_type = str(
                data.get("contract_type")
                or ""
            )

            self.priority = str(
                data.get("priority")
                or ""
            )

            self.notes = str(
                data.get("notes")
                or ""
            )

            self.contacts = [
                {
                    "id": int(item["id"]),
                    "label": contact_label(item),
                    "name": str(
                        item.get("name")
                        or ""
                    ),
                    "email": str(
                        item.get("email")
                        or ""
                    ),
                    "phone": str(
                        item.get("phone")
                        or ""
                    ),
                    "is_primary": bool(
                        item.get("is_primary")
                    ),
                }
                for item in data.get(
                    "contacts",
                    [],
                )
            ]

            self.vendors = [
                {
                    "vendor_id": int(
                        item["vendor_id"]
                    ),
                    "vendor_name": str(
                        item.get("vendor_name")
                        or ""
                    ),
                    "analysis_enabled": bool(
                        item.get(
                            "analysis_enabled",
                            False,
                        )
                    ),
                    "remediation_enabled": bool(
                        item.get(
                            "remediation_enabled",
                            False,
                        )
                    ),
                    "remediation_notes": str(
                        item.get(
                            "remediation_notes"
                        )
                        or ""
                    ),
                    "sla_remediation": str(
                        item.get(
                            "sla_remediation"
                        )
                        or ""
                    ),
                }
                for item in data.get(
                    "vendors",
                    [],
                )
            ]

            await self._load_cves()

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.error_message = str(exc)

        finally:
            self.loading = False

        if not self.not_found:
            return self._sync_cve_url()

    # --------------------------------------------------
    # Recent related CVEs: column menus, paging
    # --------------------------------------------------

    def _reset_cve_view(self):
        self.cve_sort = CVE_DEFAULT_SORT
        self.cve_order = CVE_DEFAULT_ORDER
        self.cve_statuses = []
        self.cve_affected = ""
        self.cve_vendors = []
        self.cve_severities = []
        self.cve_min_cvss = ""
        self.cve_dates_from = {column: "" for column in CVE_DATE_FILTERS}
        self.cve_dates_to = {column: "" for column in CVE_DATE_FILTERS}
        self.cve_assignees = {"review": "", "update": ""}
        self.cve_page = 1
        self.cves_expanded = False

    def _cve_url_pairs(self) -> list[tuple[str, str]]:
        """The table's choices for the page URL (url_state.py): the API's
        own names, without the defaults."""
        pairs = [
            (name, str(value))
            for name, value in self._cve_params()
            if name not in ("limit", "offset")
            and (name, value) not in (("sort", CVE_DEFAULT_SORT), ("order", CVE_DEFAULT_ORDER))
        ]
        if self.cve_page != 1:
            pairs.append(("page", str(self.cve_page)))
        if self.cves_expanded:
            pairs.append(("all", "1"))
        return pairs

    def _sync_cve_url(self):
        return replace_url(self.router.url.path, self._cve_url_pairs())

    def _apply_cve_url(self, values: dict[str, list[str]]):
        """The URL's choices (from _cve_url_pairs), on the defaults."""
        sort = first(values, "sort")
        if sort:
            self.cve_sort = sort
        if first(values, "order") in ("asc", "desc"):
            self.cve_order = first(values, "order")
        self.cve_statuses = [v for v in values.get("status", []) if v in CVE_STATUS_FILTERS]
        affected = first(values, "affected")
        self.cve_affected = {"true": "yes", "false": "no"}.get(affected, "")
        self.cve_vendors = list(values.get("vendor", []))
        self.cve_severities = list(values.get("severity", []))
        self.cve_min_cvss = first(values, "min_cvss")
        for column, prefix in CVE_DATE_FILTERS.items():
            self.cve_dates_from[column] = first(values, f"{prefix}_from")
            self.cve_dates_to[column] = first(values, f"{prefix}_to")
        for stage in ("review", "update"):
            self.cve_assignees[stage] = first(values, f"{stage}_assignee")
        self.cve_page = positive_int(values, "page")
        self.cves_expanded = flag(values, "all")

    def _cve_params(self) -> list[tuple[str, str | int]]:
        params: list[tuple[str, str | int]] = [
            ("sort", self.cve_sort),
            ("order", self.cve_order),
            ("limit", CVE_PAGE_SIZE),
            ("offset", (self.cve_page - 1) * CVE_PAGE_SIZE),
        ]
        params += [("status", value) for value in self.cve_statuses]
        if self.cve_affected in ("yes", "no"):
            params.append(("affected", "true" if self.cve_affected == "yes" else "false"))
        params += [("vendor", value) for value in self.cve_vendors]
        params += [("severity", value) for value in self.cve_severities]
        min_cvss = _cvss_score(self.cve_min_cvss)
        if min_cvss is not None:
            params.append(("min_cvss", str(min_cvss)))
        for column, prefix in CVE_DATE_FILTERS.items():
            # Text in a date field that isn't a date: not applied.
            if iso_date(self.cve_dates_from.get(column)):
                params.append((f"{prefix}_from", self.cve_dates_from[column]))
            if iso_date(self.cve_dates_to.get(column)):
                params.append((f"{prefix}_to", self.cve_dates_to[column]))
        for stage in ("review", "update"):
            if self.cve_assignees.get(stage):
                params.append((f"{stage}_assignee", self.cve_assignees[stage]))
        return params

    async def _load_cves(self):
        """The current page of the client's related CVEs; raises on an
        API error (the callers show it)."""
        client_id = int(self.client_id)

        async with api_client(state=self) as client:
            response = await client.get(
                f"{API_BASE_URL}/api/clients/{client_id}/cves",
                params=self._cve_params(),
            )
            # A change can empty the last page: go to the new last one.
            if response.status_code == 200:
                data = response.json()
                last_page = max(1, (int(data["total"]) + CVE_PAGE_SIZE - 1) // CVE_PAGE_SIZE)
                if self.cve_page > last_page:
                    self.cve_page = last_page
                    response = await client.get(
                        f"{API_BASE_URL}/api/clients/{client_id}/cves",
                        params=self._cve_params(),
                    )

        response.raise_for_status()
        data = response.json()

        self.related_cves = [_cve_row(item) for item in data["items"]]
        self.related_cve_count = int(data["total"])
        self.related_cve_total_all = int(data["total_all"])
        self.cve_vendor_options = [str(v) for v in data.get("vendors", [])]
        self.cve_severity_options = [str(v) for v in data.get("severities", [])]

    async def _reload_cves(self, first_page: bool = True):
        self.error_message = ""
        if first_page:
            self.cve_page = 1
        try:
            await self._load_cves()
        except (httpx.HTTPError, ValueError, TypeError, KeyError) as exc:
            self.error_message = f"Couldn't load the related CVEs: {exc}"
        return self._sync_cve_url()

    @rx.event
    async def set_cve_sort(self, column: str, order: str):
        self.cve_sort = column
        self.cve_order = order
        return await self._reload_cves()

    @rx.event
    async def toggle_cve_status(self, value: str, checked: bool):
        self.cve_statuses = [v for v in self.cve_statuses if v != value] + ([value] if checked else [])
        return await self._reload_cves()

    @rx.event
    async def set_cve_affected(self, value: str):
        # "Any" / "Yes" / "No" from the menu.
        value = value.lower()
        self.cve_affected = value if value in ("yes", "no") else ""
        return await self._reload_cves()

    @rx.event
    async def toggle_cve_vendor(self, value: str, checked: bool):
        self.cve_vendors = [v for v in self.cve_vendors if v != value] + ([value] if checked else [])
        return await self._reload_cves()

    @rx.event
    async def toggle_cve_severity(self, value: str, checked: bool):
        self.cve_severities = [v for v in self.cve_severities if v != value] + ([value] if checked else [])
        return await self._reload_cves()

    @rx.event
    async def set_cve_min_cvss(self, value: str):
        before = _cvss_score(self.cve_min_cvss)
        self.cve_min_cvss = value.strip()
        # Typing an invalid or half-typed score doesn't reload.
        if _cvss_score(self.cve_min_cvss) != before:
            return await self._reload_cves()

    @rx.event
    async def set_cve_date_from(self, column: str, value: str):
        if column not in CVE_DATE_FILTERS:
            return
        self.cve_dates_from = {**self.cve_dates_from, column: value}
        await self._reload_dates()

    @rx.event
    async def set_cve_date_to(self, column: str, value: str):
        if column not in CVE_DATE_FILTERS:
            return
        self.cve_dates_to = {**self.cve_dates_to, column: value}
        await self._reload_dates()

    async def _reload_dates(self):
        # A range that ends before it starts would be refused: wait for
        # the other end.
        for column in CVE_DATE_FILTERS:
            start = iso_date(self.cve_dates_from.get(column))
            end = iso_date(self.cve_dates_to.get(column))
            if start and end and start > end:
                return
        return await self._reload_cves()

    @rx.event
    async def set_cve_assignee(self, stage: str, value: str):
        if stage not in ("review", "update"):
            return
        self.cve_assignees = {**self.cve_assignees, stage: "" if value == "anyone" else value}
        return await self._reload_cves()

    @rx.event
    async def clear_cve_filters(self):
        expanded = self.cves_expanded
        self._reset_cve_view()
        self.cves_expanded = expanded
        return await self._reload_cves()

    @rx.event
    async def go_cve_page(self, page: int):
        self.cve_page = max(1, min(page, self.cve_total_pages))
        return await self._reload_cves(first_page=False)

    @rx.event
    def toggle_cves_expanded(self):
        self.cves_expanded = not self.cves_expanded
        return self._sync_cve_url()

    @rx.var
    def cve_total_pages(self) -> int:
        return max(1, (self.related_cve_count + CVE_PAGE_SIZE - 1) // CVE_PAGE_SIZE)

    @rx.var
    def has_more_cves(self) -> bool:
        return len(self.related_cves) > CVE_ROWS_VISIBLE

    @rx.var
    def cve_active_filters(self) -> list[str]:
        """The columns with a filter."""
        active = []
        if self.cve_statuses:
            active.append("status")
        if self.cve_affected:
            active.append("affected")
        if self.cve_vendors:
            active.append("vendor")
        if self.cve_severities:
            active.append("severity")
        if _cvss_score(self.cve_min_cvss) is not None:
            active.append("cvss")
        for column in CVE_DATE_FILTERS:
            if self.cve_dates_from.get(column) or self.cve_dates_to.get(column):
                active.append(column)
        for stage in ("review", "update"):
            if self.cve_assignees.get(stage):
                active.append(stage)
        return active

    @rx.var
    def cve_view_changed(self) -> bool:
        """A filter or a sort other than the default: "Clear filters"."""
        return bool(self.cve_active_filters) or (
            (self.cve_sort, self.cve_order) != (CVE_DEFAULT_SORT, CVE_DEFAULT_ORDER)
        )

    @rx.var
    def cve_count_label(self) -> str:
        """The title's count: "12 of 340" while filtered."""
        if self.cve_active_filters:
            return f"{self.related_cve_count} of {self.related_cve_total_all}"
        return str(self.related_cve_count)

    async def _put_cve_tracking(
        self,
        advisory_db_id: int,
        cve_id: str,
        payload: dict,
    ):
        """The client's status of the CVE in that advisory only (the row's
        advisory; another advisory with the CVE keeps its own)."""
        client_id = int(
            self.client_id
        )
        payload = {**payload, "advisory_id": int(advisory_db_id)}

        async with api_client(
            state=self,
        ) as client:
            response = await client.put(
                (
                    f"{API_BASE_URL}"
                    f"/api/clients/{client_id}"
                    f"/cves/{cve_id}/tracking"
                ),
                json=payload,
            )

            # Patch scheduling (trial): the change makes an item
            # Scheduled and needs a planned date; nothing was saved.
            detail = planned_date_required(response)
            if detail is not None:
                raise PlannedDateNeeded(detail, f"/api/clients/{client_id}/cves/{cve_id}/tracking", payload)

            # The change makes items Updated and needs the time spent;
            # nothing was saved.
            detail = time_spent_required(response)
            if detail is not None:
                raise TimeSpentNeeded(detail, f"/api/clients/{client_id}/cves/{cve_id}/tracking", payload)

            response.raise_for_status()

        # Reloaded rather than patched: the row may no longer match the
        # filters, and the count and Last change move too.
        await self._load_cves()

    def _schedule_dialog(self, exc: PlannedDateNeeded, advisory_db_id: int, cve_id: str):
        """The scheduling dialog for a change that needs a date."""
        return ScheduleDialogState.open_status_change(
            exc.path, exc.body, int(advisory_db_id), int(self.client_id),
            f"Schedule {self.name} · {cve_id}", "client", exc.detail,
        )

    def _time_dialog(self, exc: TimeSpentNeeded):
        """The time-spent popup for a change that makes items Updated."""
        return TimeSpentDialogState.open_status_change(exc.path, exc.body, "client", exc.detail)

    @rx.event
    async def reload_after_schedule(self):
        await self._load_cves()

    @rx.event
    async def update_client_cve_affected(
        self,
        advisory_db_id: int,
        cve_id: str,
        affected: bool,
    ):
        self.error_message = ""

        try:
            await self._put_cve_tracking(
                advisory_db_id,
                cve_id,
                {
                    "is_affected": affected,
                },
            )

            # Optional note for the newly affected CVE.
            if affected:
                return VersionNoteState.open_after_affected(
                    int(self.client_id), int(advisory_db_id), [cve_id], "client",
                )

        except PlannedDateNeeded as exc:
            return self._schedule_dialog(exc, advisory_db_id, cve_id)
        except TimeSpentNeeded as exc:
            return self._time_dialog(exc)
        except Exception as exc:
            self.error_message = str(exc)

    @rx.event
    async def update_client_cve_not_affected(
        self,
        advisory_db_id: int,
        cve_id: str,
        not_affected: bool,
    ):
        """True: checked, Not affected; False: back to Not checked."""
        self.error_message = ""

        try:
            await self._put_cve_tracking(
                advisory_db_id,
                cve_id,
                {"not_affected": not_affected},
            )
        except Exception as exc:
            self.error_message = str(exc)

    @rx.event
    async def update_client_cve_status(
        self,
        advisory_db_id: int,
        cve_id: str,
        label: str,
    ):
        """A status chosen on a CVE row: the shared status change
        (states/status_change.py), as every other page -- every CVE of that
        advisory for this client (but the Not affected ones), the same
        scheduling dialog / time popup (the confirmation step), then the
        rows reloaded and the note popups."""
        from .status_change import send_status_change

        self.error_message = ""
        status = CLIENT_STATUS_BY_LABEL.get(label)
        if status is None:
            return
        result = await send_status_change(
            self, f"/api/clients/{self.client_id}/cves/{cve_id}/tracking",
            {"status": status, "advisory_id": int(advisory_db_id)}, origin="client",
            heading=f"Schedule {self.name} · {cve_id}", advisory_id=int(advisory_db_id),
            client_id=int(self.client_id),
        )
        if result.error:
            self.error_message = result.error
            return
        if result.response is None:
            return result.events
        await self._load_cves()
        return result.events

    @rx.event
    def start_edit(self):
        self.edit_name = self.name
        self.edit_contract_number = (
            self.contract_number
        )
        self.edit_annual_contract_fee = (
            self.annual_contract_fee
        )
        self.edit_contract_start = (
            self.contract_start
        )
        self.edit_contract_end = (
            self.contract_end
        )
        self.edit_contract_type = (
            self.contract_type
        )
        self.edit_priority = (
            self.priority
        )
        self.edit_notes = self.notes

        self.edit_contacts = [
            {
                "contact_key": index + 1,
                "id": contact["id"],
                "name": contact["name"],
                "email": contact["email"],
                "phone": contact["phone"],
                "is_primary": contact["is_primary"],
            }
            for index, contact
            in enumerate(self.contacts)
        ]

        self.next_contact_key = (
            len(self.edit_contacts) + 1
        )

        current_vendors = {
            vendor["vendor_id"]: vendor
            for vendor in self.vendors
        }

        self.edit_vendors = [
            {
                "vendor_id": option["id"],
                "vendor_name": option["name"],
                "selected": (
                    option["id"]
                    in current_vendors
                ),
                "analysis_enabled": (
                    current_vendors[
                        option["id"]
                    ]["analysis_enabled"]
                    if option["id"]
                    in current_vendors
                    else False
                ),
                "remediation_enabled": (
                    current_vendors[
                        option["id"]
                    ]["remediation_enabled"]
                    if option["id"]
                    in current_vendors
                    else False
                ),
                "remediation_notes": (
                    current_vendors[
                        option["id"]
                    ]["remediation_notes"]
                    if option["id"]
                    in current_vendors
                    else ""
                ),
                "sla_remediation": (
                    current_vendors[
                        option["id"]
                    ]["sla_remediation"]
                    if option["id"]
                    in current_vendors
                    else ""
                ),
            }
            for option in self.vendor_options
        ]

        self.edit_initial = self._edit_snapshot()
        self.error_message = ""
        self.edit_mode = True
    
    
    
    @rx.event
    def cancel_edit(self):
        self.edit_mode = False
        self.save_confirm_open = False
        self.error_message = ""

    @rx.event
    def set_edit_name(
        self,
        value: str,
    ):
        self.edit_name = value

    @rx.event
    def set_edit_contract_number(
        self,
        value: str,
    ):
        self.edit_contract_number = value

    @rx.event
    def set_edit_annual_contract_fee(
        self,
        value: str,
    ):
        self.edit_annual_contract_fee = value

    @rx.event
    def set_edit_contract_start(
        self,
        value: str,
    ):
        self.edit_contract_start = value

    @rx.event
    def set_edit_contract_end(
        self,
        value: str,
    ):
        self.edit_contract_end = value

    @rx.event
    def set_edit_contract_type(
        self,
        value: str,
    ):
        self.edit_contract_type = value

    @rx.event
    def set_edit_priority(
        self,
        value: str,
    ):
        self.edit_priority = value

    @rx.event
    def set_edit_notes(
        self,
        value: str,
    ):
        self.edit_notes = value

    @rx.event
    def add_edit_contact(self):
        self.edit_contacts = [
            *self.edit_contacts,
            {
                "contact_key": (
                    self.next_contact_key
                ),
                "id": 0,
                "name": "",
                "email": "",
                "phone": "",
                # Primary is optional: only "Make primary" sets it.
                "is_primary": False,
            },
        ]

        self.next_contact_key += 1


    @rx.event
    def remove_edit_contact(
        self,
        contact_key: int,
    ):
        # Removing the primary leaves none (never another automatically).
        self.edit_contacts = [
            contact
            for contact in self.edit_contacts
            if contact["contact_key"]
            != contact_key
        ]


    @rx.event
    def set_edit_primary_contact(
        self,
        contact_key: int,
    ):
        self.edit_contacts = [
            {
                **contact,
                "is_primary": (
                    contact["contact_key"]
                    == contact_key
                ),
            }
            for contact in self.edit_contacts
        ]


    @rx.event
    def clear_edit_primary_contact(self):
        self.edit_contacts = [
            {
                **contact,
                "is_primary": False,
            }
            for contact in self.edit_contacts
        ]


    @rx.event
    def set_edit_contact_name(
        self,
        contact_key: int,
        value: str,
    ):
        self.edit_contacts = [
            {
                **contact,
                "name": value,
            }
            if contact["contact_key"]
            == contact_key
            else contact
            for contact in self.edit_contacts
        ]


    @rx.event
    def set_edit_contact_email(
        self,
        contact_key: int,
        value: str,
    ):
        self.edit_contacts = [
            {
                **contact,
                "email": value,
            }
            if contact["contact_key"]
            == contact_key
            else contact
            for contact in self.edit_contacts
        ]


    @rx.event
    def set_edit_contact_phone(
        self,
        contact_key: int,
        value: str,
    ):
        self.edit_contacts = [
            {
                **contact,
                "phone": value,
            }
            if contact["contact_key"]
            == contact_key
            else contact
            for contact in self.edit_contacts
        ]

    # Vendor edits
    @rx.event
    def set_edit_vendor_selected(
        self,
        vendor_id: int,
        selected: bool,
    ):
        self.edit_vendors = [
            {
                **vendor,
                "selected": selected,
            }
            if vendor["vendor_id"]
            == vendor_id
            else vendor
            for vendor in self.edit_vendors
        ]


    @rx.event
    def set_edit_vendor_analysis(
        self,
        vendor_id: int,
        enabled: bool,
    ):
        self.edit_vendors = [
            {
                **vendor,
                "analysis_enabled": enabled,
            }
            if vendor["vendor_id"]
            == vendor_id
            else vendor
            for vendor in self.edit_vendors
        ]


    @rx.event
    def set_edit_vendor_remediation(
        self,
        vendor_id: int,
        enabled: bool,
    ):
        self.edit_vendors = [
            {
                **vendor,
                "remediation_enabled": enabled,
            }
            if vendor["vendor_id"]
            == vendor_id
            else vendor
            for vendor in self.edit_vendors
        ]


    @rx.event
    def set_edit_vendor_sla(
        self,
        vendor_id: int,
        value: str,
    ):
        self.edit_vendors = [
            {
                **vendor,
                "sla_remediation": value,
            }
            if vendor["vendor_id"]
            == vendor_id
            else vendor
            for vendor in self.edit_vendors
        ]


    @rx.event
    def set_edit_vendor_notes(
        self,
        vendor_id: int,
        value: str,
    ):
        self.edit_vendors = [
            {
                **vendor,
                "remediation_notes": value,
            }
            if vendor["vendor_id"]
            == vendor_id
            else vendor
            for vendor in self.edit_vendors
        ] 

    @rx.event
    def open_save_confirmation(self):
        if not self.edit_name.strip():
            self.error_message = (
                "Customer name is required."
            )
            return

        self.error_message = invalid_date_message(**{
            "Contract start": self.edit_contract_start,
            "Contract end": self.edit_contract_end,
        }) or invalid_contact_email_message(
            self.edit_contacts
        )
        if self.error_message:
            return

        self.save_confirm_open = True

    @rx.event
    def close_save_confirmation(self):
        self.save_confirm_open = False

    @rx.event
    async def save_changes(self):
        self.saving = True
        self.error_message = ""

        try:
            client_id = int(self.client_id)

            payload = {
                "name": self.edit_name.strip(),
                "contract_number": (
                    self.edit_contract_number.strip()
                    or None
                ),
                "annual_contract_fee": (
                    self.edit_annual_contract_fee.strip()
                    or None
                ),
                "contract_start": (
                    self.edit_contract_start.strip()
                    or None
                ),
                "contract_end": (
                    self.edit_contract_end.strip()
                    or None
                ),
                "contract_type": (
                    self.edit_contract_type.strip()
                    or None
                ),
                "priority": (
                    self.edit_priority.strip()
                    or None
                ),
                "notes": (
                    self.edit_notes.strip()
                    or None
                ),
                "contacts": contact_payload(
                    self.edit_contacts
                ),

                "vendors": [
                    {
                        "vendor_id": (
                            vendor["vendor_id"]
                        ),
                        "analysis_enabled": (
                            vendor["analysis_enabled"]
                        ),
                        "remediation_enabled": (
                            vendor[
                                "remediation_enabled"
                            ]
                        ),
                        "remediation_notes": (
                            vendor[
                                "remediation_notes"
                            ].strip()
                            or None
                        ),
                        "sla_remediation": (
                            vendor[
                                "sla_remediation"
                            ].strip()
                            or None
                        ),
                    }
                    for vendor in self.edit_vendors
                    if vendor["selected"]
                ],
            }
            
            async with api_client(
                state=self,
                timeout=15.0,
            ) as client:
                response = await client.put(
                    (
                        f"{API_BASE_URL}"
                        f"/api/clients/{client_id}"
                    ),
                    json=payload,
                )

                response.raise_for_status()

            data = response.json()

            self.name = str(
                data.get("name")
                or ""
            )

            self.contract_number = str(
                data.get("contract_number")
                or ""
            )

            self.annual_contract_fee = (
                str(
                    data.get(
                        "annual_contract_fee"
                    )
                )
                if data.get(
                    "annual_contract_fee"
                )
                is not None
                else ""
            )

            self.contract_start = str(
                data.get("contract_start")
                or ""
            )

            self.contract_end = str(
                data.get("contract_end")
                or ""
            )

            self.contract_type = str(
                data.get("contract_type")
                or ""
            )

            self.priority = str(
                data.get("priority")
                or ""
            )

            self.notes = str(
                data.get("notes")
                or ""
            )

            self.contacts = [
                {
                    "id": int(item["id"]),
                    "label": contact_label(item),
                    "name": str(
                        item.get("name")
                        or ""
                    ),
                    "email": str(
                        item.get("email")
                        or ""
                    ),
                    "phone": str(
                        item.get("phone")
                        or ""
                    ),
                    "is_primary": bool(
                        item.get("is_primary")
                    ),
                }
                for item in data.get(
                    "contacts",
                    [],
                )
            ]

            self.vendors = [
                {
                    "vendor_id": int(
                        item["vendor_id"]
                    ),
                    "vendor_name": str(
                        item.get("vendor_name")
                        or ""
                    ),
                    "analysis_enabled": bool(
                        item.get(
                            "analysis_enabled",
                            False,
                        )
                    ),
                    "remediation_enabled": bool(
                        item.get(
                            "remediation_enabled",
                            False,
                        )
                    ),
                    "remediation_notes": str(
                        item.get(
                            "remediation_notes"
                        )
                        or ""
                    ),
                    "sla_remediation": str(
                        item.get(
                            "sla_remediation"
                        )
                        or ""
                    ),
                }
                for item in data.get(
                    "vendors",
                    [],
                )
            ]

            self.save_confirm_open = False
            self.edit_mode = False

        except httpx.HTTPStatusError as exc:
            try:
                detail = exc.response.json().get(
                    "detail"
                )
            except ValueError:
                detail = None

            self.error_message = (
                str(detail)
                if detail
                else str(exc)
            )

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.error_message = str(exc)

        finally:
            self.saving = False

    @rx.event
    def open_delete_confirmation(self):
        self.error_message = ""
        self.delete_confirm_open = True

    @rx.event
    def close_delete_confirmation(self):
        self.delete_confirm_open = False

    @rx.event
    async def delete_client(self):
        self.deleting = True
        self.error_message = ""

        try:
            client_id = int(self.client_id)

            # DELETE /api/clients/{id} requires a logged-in user, and this
            # request is made by the Reflex backend, not the browser -- so
            # the browser's session cookie has to be forwarded explicitly,
            # like every other authenticated client action does.
            async with api_client(
                state=self,
                timeout=15.0,
            ) as client:
                response = await client.delete(
                    (
                        f"{API_BASE_URL}"
                        f"/api/clients/{client_id}"
                    )
                )

                response.raise_for_status()

            self.delete_confirm_open = False

            return rx.redirect(
                "/clients"
            )

        except httpx.HTTPStatusError as exc:
            try:
                detail = exc.response.json().get(
                    "detail"
                )
            except ValueError:
                detail = None

            self.error_message = (
                str(detail)
                if detail
                else str(exc)
            )

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.error_message = str(exc)

        finally:
            self.deleting = False