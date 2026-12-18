import reflex as rx
from ..config import API_BASE_URL
from ..constants import (
    ADVISORY_DEFAULT_STATUS,
    ADVISORY_STATUS_BY_LABEL,
    CLIENT_STATUS_BY_LABEL,
    advisory_status_label,
    client_status_label,
)
from ..types import (
    AdvisoryClientImpactItem,
    AdvisoryDetailProduct,
    AdvisoryHistoryRow,
    AdvisoryHiddenProduct,
    AdvisoryNoteItem,
    AdvisoryProductOption,
    TimeBreakdownItem,
)
from ..components.back import remember_page_name
from ..components.unsaved import snapshot
from ..utils import (
    api_client, date_label, detected_label, html_to_text, local_datetime_label, not_affected_note, vendor_date_label,
)
from .work import SidebarWorkState, save_assignment, stage_fields
from .item_time import TimeSpentDialogState, TimeSpentNeeded, time_spent_required
from .version_note import VersionNoteState
from .patch_schedule import (
    PlannedDateNeeded,
    ScheduleDialogState,
    planned_date_required,
    planned_dates,
)

# Product statuses: the API's value -> label. Analysts choose from the
# first three (the vendor's data can also say "unknown").
PRODUCT_STATUS_LABELS = {
    "affected": "Affected",
    "not_affected": "Not affected",
    "under_investigation": "Under investigation",
    "unknown": "Unknown",
}
PRODUCT_STATUS_CHOICES = list(PRODUCT_STATUS_LABELS.values())[:3]
PRODUCT_STATUS_BY_LABEL = {
    label: value for value, label in PRODUCT_STATUS_LABELS.items()
}

# The description's and the products' scrolling boxes (the shared box,
# components/list_box.py). BOXES_OVERFLOW_JS tells, for each, whether its
# content is taller than the box -- only the browser knows: it depends on
# the width, and product rows differ in height. Waits until the page shows
# the advisory. Gives [description, products].
# Rows of "Potentially affected clients" shown before the box scrolls
# (the page sizes the box to match; every row is one line).
# What an analyst can set by hand (the API's ManualSeverity).
MANUAL_SEVERITIES = ["Critical", "High", "Medium", "Low", "None"]

CLIENT_IMPACT_ROWS_VISIBLE = 5
# Change history: this many rows, then its box scrolls.
HISTORY_ROWS_VISIBLE = 5

# An event's changed fields (advisory_events.changes), as people call them.
HISTORY_FIELD_LABELS = {
    "advisory_id": "Advisory ID",
    "title": "title",
    "description": "description",
    "cvss": "CVSS",
    "severity": "severity",
    "published_at": "published date",
    "updated_at": "updated date",
    "cves": "CVEs",
    "products": "products",
    "source_data": "vendor raw data",
}


def _history_row(entry: dict) -> dict:
    """One detected change for the Change history table."""
    fields = entry.get("fields") or []
    renamed = entry.get("renamed")
    return {
        "detected": detected_label(entry.get("detected_at")),
        "type": "Created" if entry.get("event_type") == "created" else "Updated",
        "fields": ", ".join(
            # A rename shows both IDs: "Advisory ID: BROADCOM-38288 →
            # VMSA-2026-0007".
            f"Advisory ID: {renamed}"
            if field == "advisory_id" and renamed
            else HISTORY_FIELD_LABELS.get(field, field)
            for field in fields
        ) or "—",
        # False: only the vendor's raw data changed -- recorded, but not
        # a change in Today's CVEs.
        "counted": bool(entry.get("counted", True)),
    }

DESCRIPTION_ID = "advisory-description"
PRODUCTS_BOX_ID = "advisory-products"
BOXES_OVERFLOW_JS = f"""
new Promise(resolve => {{
  let tries = 0;
  const overflows = id => {{
    const el = document.getElementById(id);
    return !!el && el.scrollHeight > el.clientHeight + 2;
  }};
  const check = () => {{
    const description = document.getElementById("{DESCRIPTION_ID}");
    if (description && description.textContent.trim()) {{
      resolve([overflows("{DESCRIPTION_ID}"), overflows("{PRODUCTS_BOX_ID}")]);
    }} else if (tries++ < 40) {{
      setTimeout(check, 50);
    }} else {{
      resolve([false, false]);
    }}
  }};
  requestAnimationFrame(() => requestAnimationFrame(check));
}})
"""


def _status_label(value) -> str:
    return PRODUCT_STATUS_LABELS.get(str(value or "unknown"), str(value))


def _versions_text(values) -> str:
    return ", ".join(values or []) or "—"


def _lines(text: str) -> list[str]:
    """Versions typed one per line (commas also accepted)."""
    return [
        part.strip()
        for line in text.splitlines()
        for part in line.split(",")
        if part.strip()
    ]


def _change_note(source: str, user, when) -> str:
    if source == "vendor" or not user:
        return ""
    verb = "added" if source == "added" else "edited"
    return f"{verb} by {user}, {date_label(when or '')}"


def _product_item(product: dict) -> AdvisoryDetailProduct:
    """One effective product from the API, ready to show."""
    source = str(product.get("source") or "vendor")
    # An added product's note says it all; no per-field marks.
    edited = (
        set(product.get("edited_fields") or [])
        if source == "edited"
        else set()
    )
    vendor = product.get("vendor") or {}
    has_vendor = bool(product.get("vendor"))

    def vendor_text(field: str, render) -> str:
        if not has_vendor:
            return "Not listed by the vendor"
        return "Vendor: " + render(vendor.get(field))

    return {
        "product_id": product["product_id"],
        "product": str(product.get("product", "")),
        "monitored": bool(product.get("monitored", False)),
        "affected_versions": _versions_text(product.get("affected_versions")),
        "not_affected_versions": _versions_text(product.get("not_affected_versions")),
        "remediation": str(product.get("remediation") or "—"),
        "status": str(product.get("status") or "unknown"),
        "status_label": _status_label(product.get("status")),
        "source": source,
        "change_note": _change_note(source, product.get("updated_by"), product.get("updated_at")),
        "has_override": source != "vendor",
        "status_edited": "status" in edited,
        "affected_edited": "affected_versions" in edited,
        "not_affected_edited": "not_affected_versions" in edited,
        "remediation_edited": "remediation" in edited,
        "vendor_status": vendor_text("status", _status_label),
        "vendor_affected": vendor_text("affected_versions", _versions_text),
        "vendor_not_affected": vendor_text("not_affected_versions", _versions_text),
        "vendor_remediation": vendor_text("remediation", lambda v: str(v or "—")),
        # "Unknown" (vendor) isn't a choice: the form only sends a status
        # the analyst picked.
        "status_value": _status_label(product.get("status")),
        "affected_lines": "\n".join(product.get("affected_versions") or []),
        "not_affected_lines": "\n".join(product.get("not_affected_versions") or []),
        "remediation_value": str(product.get("remediation") or ""),
    }



class AdvisoryDetailState(rx.State):
    advisory_db_id: int = 0

    vendor: str = ""
    advisory_id: str = ""
    title: str = ""
    description: str = ""

    new_note: str = ""
    note_error: str = ""

    editing_note_id: int = 0
    editing_note_text: str = ""
    # The note's text when editing started (unsaved changes: different).
    editing_note_initial: str = ""

    delete_note_id: int = 0
    delete_note_dialog_open: bool = False

    cves: list[str] = []
    products: list[AdvisoryDetailProduct] = []
    # False: the products are in their scrolling box; True: "Show all"
    # grows it to the full list.
    products_expanded: bool = False
    # The description: in a scrolling box until "Show all";
    # description_overflows (measured in the browser) says whether it's
    # taller than the box -- a short one shows in full, without the link.
    description_expanded: bool = False
    description_overflows: bool = False
    # Whether the products are taller than their box (measured in the
    # browser, like the description): only then "Show all".
    products_overflow: bool = False
    # Potentially affected clients: about CLIENT_IMPACT_ROWS_VISIBLE rows
    # in their box until "Show all".
    clients_expanded: bool = False
    # Vendor products an analyst hid (listed wrongly).
    hidden_products: list[AdvisoryHiddenProduct] = []

    # Analysts' product corrections: one dialog adds a product or edits
    # one ("add" / "edit"); who and when come from the session (API).
    product_error: str = ""
    product_dialog_open: bool = False
    product_dialog_mode: str = "edit"
    product_dialog_id: int = 0
    product_dialog_name: str = ""
    product_dialog_status: str = "Affected"
    product_dialog_affected: str = ""
    product_dialog_not_affected: str = ""
    product_dialog_remediation: str = ""
    product_dialog_error: str = ""
    # The status the edit form opened with (backend only).
    _product_dialog_initial_status: str = ""
    product_search: str = ""
    # The dialog's values when it opened (unsaved changes: different).
    product_dialog_initial: str = ""
    product_options: list[AdvisoryProductOption] = []
    hide_dialog_open: bool = False
    hide_product_id: int = 0
    hide_product_name: str = ""

    cvss: str = "—"
    severity: str = "Unknown"
    # The vendor's own rating, shown next to ours (the band of the
    # score): "Cisco: Critical", "Microsoft: Important"; "" without one.
    vendor_severity: str = ""
    cvss_is_manual: bool = False
    cvss_override_set_by: str = ""
    cvss_override_set_at: str = ""

    # "CVSS N/A" set by hand (cvss shows "N/A").
    cvss_na: bool = False
    # Vendor's base score when the shown one differs (Palo Alto CVSS-BT).
    cvss_base: str = ""

    editing_cvss: bool = False
    cvss_input: str = ""
    # The value when editing started (unsaved changes: different).
    cvss_input_initial: str = ""
    # "N/A (no score)" ticked in the edit row.
    cvss_na_input: bool = False
    cvss_na_input_initial: bool = False
    cvss_error: str = ""

    # Severity set by hand: wins over the vendor's and the CVSS one.
    severity_is_manual: bool = False
    manual_severity_set_by: str = ""
    manual_severity_set_at: str = ""
    editing_severity: bool = False
    severity_input: str = ""
    severity_input_initial: str = ""
    severity_error: str = ""

    published_at: str = ""
    updated_at: str = ""
    # When our system last detected a change that counts, "13-10-2026 07:32".
    last_detected: str = ""
    # Change history: every change our system detected, latest first.
    change_history: list[AdvisoryHistoryRow] = []
    history_expanded: bool = False

    source_url: str = ""
    source_type: str = ""

    workflow_status: str = ADVISORY_DEFAULT_STATUS
    reviewed_at: str = ""
    # Not applicable set automatically (no client has the vendor).
    auto_closed: bool = False
    # Built from national CERT alerts (VMware while Broadcom blocks
    # automated access); "" otherwise.
    source_note: str = ""

    notes: list[AdvisoryNoteItem] = []

    client_impacts: list[
        AdvisoryClientImpactItem
    ] = []

    # "Updated" asks first: it can complete the advisory.

    @rx.var
    def workflow_status_label(self) -> str:
        return advisory_status_label(
            self.workflow_status
        )

    def _apply_advisory_status_changes(
        self,
        data: dict,
    ):
        """A client change can complete or reopen this advisory by
        itself; the API says which advisories changed."""
        for change in data.get(
            "advisory_status_changes"
        ) or []:
            if (
                change.get("advisory_id")
                == self.advisory_db_id
            ):
                self.workflow_status = str(
                    change.get("new")
                    or self.workflow_status
                )
                self.auto_closed = False

    def _update_impact(
        self,
        client_id: int,
        cve_id: str,
        data: dict,
    ):
        self.client_impacts = [
            {
                **item,
                "is_affected": bool(
                    data.get(
                        "is_affected",
                        item["is_affected"],
                    )
                ),
                "status": client_status_label(
                    data.get("status")
                ),
                "reviewed_at": (
                    date_label(
                        data.get(
                            "reviewed_at"
                        )
                        or ""
                    )
                ),
                **(
                    {
                        "not_affected": bool(data["not_affected"]),
                        "not_affected_note": not_affected_note(data),
                    }
                    if "not_affected" in data
                    else {}
                ),
            }
            if (
                item["client_id"]
                == client_id
                and item["cve_id"]
                == cve_id
            )
            else item
            for item in self.client_impacts
        ]
        self._sort_impacts()

        self._apply_advisory_status_changes(
            data
        )
        self._mark_item_status()
        self._apply_planned()
        self._apply_times()

    def _sort_impacts(self):
        """The API's order: Not affected rows last, otherwise by CVE,
        then client name -- so a row moves down when marked and back up
        when unmarked."""
        self.client_impacts = sorted(
            self.client_impacts,
            key=lambda item: (
                item["not_affected"],
                item["cve_id"],
                str(item["client_name"]).casefold(),
                item["client_id"],
            ),
        )

    # Patch scheduling (trial): planned dates of this advisory's clients
    # ("<advisory id>-<client id>" -> label / overdue).
    _planned: dict[str, dict] = {}

    def _mark_item_status(self):
        """Each client's planned-date state, as the API counts it
        (patch_schedule.schedule_states): "Scheduled" while any affected
        CVE is Scheduled (the date is the whole item's), else "Updated"
        while any is Updated."""
        states: dict[int, str] = {}
        for item in self.client_impacts:
            if item["is_affected"] and item["status"] in ("Scheduled", "Updated"):
                if states.get(item["client_id"]) != "Scheduled":
                    states[item["client_id"]] = item["status"]
        self._item_states = states
        self.client_impacts = [
            {**item, "item_scheduled": states.get(item["client_id"]) == "Scheduled"}
            for item in self.client_impacts
        ]

    _item_states: dict[int, str] = {}

    def _apply_planned(self):
        rows = []
        for item in self.client_impacts:
            planned = self._planned.get(f"{self.advisory_db_id}-{item['client_id']}")
            # Shown while a CVE is Scheduled or Updated (the API clears it
            # otherwise).
            if planned and item["client_id"] in self._item_states:
                rows.append({**item, "planned_label": planned["label"], "planned_overdue": planned["overdue"]})
            else:
                rows.append({**item, "planned_label": "", "planned_overdue": False})
        self.client_impacts = rows

    # Remediation time per client + advisory (the API's
    # /clients/time-spent): client id -> its line, the clients' lines, the
    # Analysis only clients (no time; client id -> Done on info), the
    # total and the hover's breakdown.
    _times: dict[str, dict] = {}
    _time_clients: list[dict] = []
    _analysis_only: dict[str, dict] = {}
    time_total_label: str = ""
    time_completed: bool = False
    time_breakdown: list[TimeBreakdownItem] = []

    @rx.var
    def time_title(self) -> str:
        # The advisory's status as the page shows it now (it can complete
        # by itself after a client change).
        completed = self.time_completed or self.workflow_status == "COMPLETED"
        return "Time spent (total)" if completed else "Time spent so far"

    # The advisory's own work (not tied to one client): part of the total.
    _advisory_work: dict = {}
    advisory_work_minutes: int = 0

    def _set_times(self, data: dict):
        self._time_clients = list(data.get("clients") or [])
        self._times = {str(client["client_id"]): client for client in self._time_clients}
        self._analysis_only = {str(item["client_id"]): item for item in data.get("analysis_only") or []}
        self._advisory_work = data.get("advisory_work") or {}
        self.advisory_work_minutes = int(self._advisory_work.get("minutes") or 0)
        self.time_total_label = str(data.get("total_label") or "")
        self.time_completed = bool(data.get("completed"))

    @rx.event
    def edit_advisory_work(self):
        """The pencil next to "Time spent"."""
        return TimeSpentDialogState.open_advisory_work(
            self.advisory_db_id, self.advisory_id, self.advisory_work_minutes,
        )

    def _apply_times(self):
        """The client's one remediation time, on its first CVE row;
        "recorded earlier" once none of its CVEs is Updated. The pencil:
        an Updated CVE, or a time exists. Analysis only clients: no time;
        the pencil (Done on) while one of its CVEs is Updated and it has
        no planned date."""
        updated_clients = {
            item["client_id"] for item in self.client_impacts
            if item["is_affected"] and item["status"] == "Updated"
        }
        rows = []
        seen: set[int] = set()
        for item in self.client_impacts:
            client_id = item["client_id"]
            first = client_id not in seen
            seen.add(client_id)
            is_updated = client_id in updated_clients
            only = self._analysis_only.get(str(client_id))
            line = None if only is not None else self._times.get(str(client_id))
            if not first:
                time = {"time_label": "", "time_minutes": 0, "time_note": "", "time_editable": False,
                        "time_analysis_only": only is not None}
            elif only is not None:
                time = {"time_label": "", "time_minutes": 0, "time_note": "Analysis only: no remediation time",
                        "time_editable": is_updated and bool(only.get("done_on_allowed", True)),
                        "time_analysis_only": True}
            else:
                time = {
                    "time_label": str(line["label"]) if line else "",
                    "time_minutes": int(line["minutes"]) if line else 0,
                    "time_note": "recorded earlier" if line and not is_updated else "",
                    "time_editable": bool(line) or is_updated,
                    "time_analysis_only": False,
                }
            rows.append({**item, **time})
        self.client_impacts = rows
        work = self._advisory_work
        breakdown: list[TimeBreakdownItem] = []
        # Its own line first ("Advisory work"), when one was recorded.
        if work:
            breakdown.append({
                "client_name": "Advisory work",
                "label": str(work.get("label") or "0m"),
                "recorded_by": str(work.get("recorded_by") or ""),
                "recorded_at": date_label(work.get("recorded_at") or ""),
                "note": "",
                "is_cve": False,
            })
        # One line per client: its remediation time, who entered it and when.
        for client in self._time_clients:
            done = client.get("done_on") or {}
            notes = [n for n in ("recorded earlier" if client.get("recorded_earlier") else "",
                                 f"done on {done['label']}" if done.get("label") else "") if n]
            breakdown.append({
                "client_name": str(client.get("client_name") or ""),
                "label": str(client.get("label") or ""),
                "recorded_by": str(client.get("recorded_by") or ""),
                "recorded_at": date_label(client.get("recorded_at") or ""),
                "note": " · ".join(notes),
                "is_cve": False,
            })
        self.time_breakdown = breakdown

    # The top bar's breakdown: opens on hover, a click toggles it (touch).
    time_breakdown_open: bool = False

    @rx.event
    def set_time_breakdown_open(self, value: bool):
        self.time_breakdown_open = value

    @rx.event
    def toggle_time_breakdown(self):
        self.time_breakdown_open = not self.time_breakdown_open

    @rx.event
    def edit_time(self, client_id: int, cve_id: str, client_name: str, minutes: int):
        """The pencil next to a client's remediation time (and the item's
        Done on, while it has an Updated CVE and no planned date); an
        Analysis only client: only the Done on."""
        only = self._analysis_only.get(str(client_id))
        client = only if only is not None else self._times.get(str(client_id), {})
        has_updated = any(
            item["client_id"] == client_id and item["is_affected"] and item["status"] == "Updated"
            for item in self.client_impacts
        )
        return TimeSpentDialogState.open_edit(
            self.advisory_db_id, client_id, cve_id, client_name, minutes, "advisory",
            client.get("done_on"), bool(client.get("done_on_allowed", True)) and has_updated, only is not None,
        )

    loading: bool = False
    error_message: str = ""

    @rx.event
    async def load_advisory(self):
        self.loading = True
        self.error_message = ""
        # A different advisory: start collapsed. A reload of the same
        # one (after an analyst's change) keeps what the analyst opened.
        advisory_path = self.router.url.path.rstrip("/").split("/")[-1]
        if advisory_path != str(self.advisory_db_id):
            self.products_expanded = False
            self.description_expanded = False
            self.description_overflows = False
            self.products_overflow = False
            self.clients_expanded = False
            self.history_expanded = False

        try:
            path = (
                self.router.url.path
                .rstrip("/")
            )

            advisory_id_text = (
                path.split("/")[-1]
            )

            self.advisory_db_id = int(
                advisory_id_text
            )

            async with api_client(
                state=self,
            ) as client:

                response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}"
                    )
                )

                response.raise_for_status()

                data = response.json()

                notes_response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/notes"
                    )
                )

                notes_response.raise_for_status()

                notes_data = (
                    notes_response.json()
                )
                clients_response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/clients"
                    )
                )

                clients_response.raise_for_status()

                clients_data = (
                    clients_response.json()
                )

                times_response = await client.get(
                    f"{API_BASE_URL}/api/advisories/{self.advisory_db_id}/clients/time-spent"
                )
                times_response.raise_for_status()
                self._set_times(times_response.json())


            self.vendor = str(
                data.get("vendor") or ""
            )

            self.advisory_id = str(
                data.get("advisory_id") or ""
            )

            self.title = str(
                data.get("title") or ""
            )

            self.description = html_to_text(
                data.get("description")
            )

            self.cves = [
                str(cve)
                for cve in data.get(
                    "cves",
                    [],
                )
            ]

            self.cvss_na = bool(data.get("cvss_na"))
            self.cvss_base = (
                str(data["cvss_base"])
                if data.get("cvss_base") is not None
                else ""
            )

            self.cvss = (
                "N/A"
                if self.cvss_na
                else str(data["cvss"])
                if data.get("cvss") is not None
                else "—"
            )

            self.severity_is_manual = (
                data.get("manual_severity") is not None
            )

            self.manual_severity_set_by = str(
                data.get("manual_severity_set_by")
                or ""
            )

            self.manual_severity_set_at = date_label(
                data.get("manual_severity_set_at")
                or ""
            )

            self.severity = str(
                data.get("severity")
                or "Unknown"
            )

            self.vendor_severity = str(
                data.get("vendor_severity")
                or ""
            )

            self.cvss_is_manual = bool(
                data.get("cvss_is_manual")
                or False
            )

            self.cvss_override_set_by = str(
                data.get("cvss_override_set_by")
                or ""
            )

            self.cvss_override_set_at = date_label(
                data.get("cvss_override_set_at")
                or ""
            )

            # Italian time, "12-10-2026 15:26".
            self.published_at = vendor_date_label(
                data.get("published_at")
            )

            self.updated_at = vendor_date_label(
                data.get("updated_at")
            )

            self.last_detected = detected_label(
                data.get("last_detected_at")
            )

            self.change_history = [
                _history_row(entry)
                for entry in data.get("change_history") or []
            ]

            self.source_url = str(
                data.get("source_url")
                or ""
            )

            self.source_type = str(
                data.get("source_type")
                or ""
            )

            self.workflow_status = str(
                data.get("workflow_status")
                or ADVISORY_DEFAULT_STATUS
            )

            self.auto_closed = bool(
                data.get("auto_closed")
            )

            self.source_note = str(
                data.get("source_note")
                or ""
            )

            self.reviewed_at = date_label(
                data.get("reviewed_at")
                or ""
            )

            self.products = [
                _product_item(product)
                for product in data.get(
                    "products",
                    [],
                )
            ]

            self.hidden_products = [
                {
                    "product_id": item["product_id"],
                    "product": str(item.get("product", "")),
                    "change_note": (
                        f"hidden by {item.get('hidden_by')}, "
                        f"{date_label(item.get('hidden_at') or '')}"
                    ),
                }
                for item in data.get(
                    "hidden_products",
                    [],
                )
            ]

            self.notes = [
                {
                    "id": note["id"],

                    "text": str(
                        note.get(
                            "text",
                            "",
                        )
                    ),

                    "created_by": str(
                        note.get(
                            "created_by",
                            "Unknown",
                        )
                    ),

                    "created_at": local_datetime_label(
                        note.get(
                            "created_at",
                            "",
                        )
                    ),

                    "updated_at": local_datetime_label(
                        note.get(
                            "updated_at",
                            "",
                        )
                    ),
                }
                for note in notes_data
            ]

            self.client_impacts = [
                {
                    "cve_id": str(
                        item.get(
                            "cve_id",
                            "",
                        )
                    ),

                    "client_id": int(
                        item["client_id"]
                    ),

                    "client_name": str(
                        item.get(
                            "client_name",
                            "",
                        )
                    ),

                    "client_href": (
                        "/clients/"
                        + str(
                            item["client_id"]
                        )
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

                    "is_affected": bool(
                        item.get(
                            "is_affected",
                            False,
                        )
                    ),

                    # Empty: not affected, no status.
                    "status": client_status_label(
                        item.get("status")
                    ),

                    "reviewed_at": (
                        date_label(
                            item.get(
                                "reviewed_at"
                            )
                            or ""
                        )
                    ),
                    # Checked, not affected (comes last, lighter).
                    "not_affected": bool(item.get("not_affected")),
                    "not_affected_note": not_affected_note(item),
                    "version_note": str(item.get("version_note") or ""),
                    # Who works on this client, per stage.
                    **stage_fields("review", item.get("review")),
                    **stage_fields("update", item.get("update")),
                    "item_scheduled": False,
                    "planned_label": "",
                    "planned_overdue": False,
                    "time_label": "",
                    "time_minutes": 0,
                    "time_note": "",
                    "time_editable": False,
                    "time_analysis_only": False,
                }
                for item in clients_data
            ]
            self._mark_item_status()
            self._planned = await planned_dates(
                self, [(self.advisory_db_id, i["client_id"]) for i in self.client_impacts]
            )
            self._apply_planned()
            self._apply_times()

        except Exception as exc:
            self.error_message = str(
                exc
            )

        finally:
            self.loading = False

        # Measured once the advisory is on the page; its ID names it
        # for the next page's "Back to CTX697096".
        return [
            rx.call_script(
                BOXES_OVERFLOW_JS,
                callback=AdvisoryDetailState.set_boxes_overflow,
            ),
            remember_page_name(self.advisory_id),
        ]

    @rx.event
    def set_boxes_overflow(self, value):
        """[description, products] from BOXES_OVERFLOW_JS. An expanded
        box shows everything, so it can't tell; it keeps "Show less"."""
        description, products = (list(value or []) + [False, False])[:2]
        if not self.description_expanded:
            self.description_overflows = bool(description)
        if not self.products_expanded:
            self.products_overflow = bool(products)

    @rx.event
    def toggle_description(self):
        self.description_expanded = not self.description_expanded

    @rx.event
    def toggle_products_expanded(self):
        self.products_expanded = not self.products_expanded

    @rx.var
    def product_count(self) -> int:
        return len(self.products)

    @rx.var
    def has_more_products(self) -> bool:
        return self.products_overflow

    @rx.event
    async def assign_client(self, client_id: int, stage: str, value: str):
        """Assign (a user id) or unassign ("none") the stage of this
        client's work on the advisory; who/when: the logged-in user."""
        error = await save_assignment(self, self.advisory_db_id, client_id, stage, value)
        if error:
            self.error_message = error
            return
        return [AdvisoryDetailState.load_advisory, SidebarWorkState.load_summary]

    @rx.event
    def toggle_clients_expanded(self):
        self.clients_expanded = not self.clients_expanded

    @rx.var
    def client_count(self) -> int:
        """Distinct clients (a row is one client and one CVE)."""
        return len({item["client_id"] for item in self.client_impacts})

    @rx.var
    def client_rows_note(self) -> str:
        """"N rows" when an advisory's several CVEs make more rows than
        clients."""
        rows = len(self.client_impacts)
        return f"{rows} rows" if rows != self.client_count else ""

    @rx.var
    def has_more_clients(self) -> bool:
        return len(self.client_impacts) > CLIENT_IMPACT_ROWS_VISIBLE

    @rx.event
    def toggle_history_expanded(self):
        self.history_expanded = not self.history_expanded

    @rx.var
    def has_more_history(self) -> bool:
        return len(self.change_history) > HISTORY_ROWS_VISIBLE

    # "Mark all as Not affected" / "Mark all as Affected" (all
    # clients, or one client's "All CVEs …"): the confirmation's counts.
    marking_open: bool = False
    marking_mark: str = ""
    marking_client_id: int = 0
    marking_client_name: str = ""
    marking_rows: int = 0
    marking_clients: int = 0
    marking_switched: int = 0
    marking_switched_automatic: int = 0
    marking_in_work: int = 0
    marking_already: int = 0
    marking_busy: bool = False

    @rx.var
    def marking_switched_text(self) -> str:
        """'27 are currently Affected (Reviewing) and will be changed.'"""
        n = self.marking_switched
        verb = "is" if n == 1 else "are"
        if self.marking_mark == "affected":
            auto = (f" ({self.marking_switched_automatic} of them automatic)"
                    if self.marking_switched_automatic else "")
            return f"{n} {verb} currently Not affected{auto} and will be changed to Affected (Reviewing)."
        return f"{n} {verb} currently Affected (Reviewing) and will be changed."

    @rx.var
    def marking_kept_text(self) -> str:
        """'0 Scheduled / Updated rows stay as they are.' (Not affected);
        rows already carrying the mark."""
        parts = []
        if self.marking_mark == "not_affected":
            n = self.marking_in_work
            parts.append(f"{n} Scheduled / Updated {'row stays' if n == 1 else 'rows stay'} as {'it is' if n == 1 else 'they are'}.")
        if self.marking_already:
            n = self.marking_already
            label = "Affected" if self.marking_mark == "affected" else "Not affected"
            parts.append(f"{n} {'row is' if n == 1 else 'rows are'} already {label}.")
        return " ".join(parts)

    @rx.var
    def marking_label(self) -> str:
        return "Affected" if self.marking_mark == "affected" else "Not affected"

    @rx.event
    async def open_marking(self, mark: str, client_id: int = 0, client_name: str = ""):
        """Ask first, with the counts (no row changes yet)."""
        self.error_message = ""
        params = {"mark": mark, **({"client_id": client_id} if client_id else {})}
        try:
            async with api_client(state=self) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/advisories/{self.advisory_db_id}/clients/marking-preview",
                    params=params,
                )
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            self.error_message = str(exc)
            return
        self.marking_mark = mark
        self.marking_client_id = int(client_id or 0)
        self.marking_client_name = client_name
        self.marking_rows = int(data.get("rows") or 0)
        self.marking_clients = int(data.get("clients") or 0)
        self.marking_switched = int(data.get("switched") or 0)
        self.marking_switched_automatic = int(data.get("switched_automatic") or 0)
        self.marking_in_work = int(data.get("in_work") or 0)
        self.marking_already = int(data.get("already") or 0)
        self.marking_open = True

    @rx.event
    def close_marking(self):
        self.marking_open = False

    @rx.event
    async def confirm_marking(self):
        self.marking_busy = True
        yield
        try:
            async with api_client(state=self, timeout=60.0) as client:
                response = await client.post(
                    f"{API_BASE_URL}/api/advisories/{self.advisory_db_id}/clients/marking",
                    json={"mark": self.marking_mark, "client_id": self.marking_client_id or None},
                )
            response.raise_for_status()
        except Exception as exc:
            self.error_message = str(exc)
            return
        finally:
            self.marking_busy = False
            self.marking_open = False
        # The rows, the client statuses and maybe the advisory status changed.
        yield AdvisoryDetailState.load_advisory

    # Confirmation before Not applicable: the counts from the API.
    na_confirm_open: bool = False
    na_rows_to_mark: int = 0
    na_clients_to_mark: int = 0
    na_clients_with_work: int = 0

    @rx.event
    async def update_workflow_status(
        self,
        label: str,
    ):
        self.error_message = ""

        value = ADVISORY_STATUS_BY_LABEL.get(
            label
        )

        if value is None:
            return

        # Not applicable marks the clients without work Not affected:
        # asked first, with the counts.
        if value == "NOT_APPLICABLE" and self.workflow_status != value:
            try:
                async with api_client(state=self) as client:
                    response = await client.get(
                        f"{API_BASE_URL}/api/advisories/"
                        f"{self.advisory_db_id}/clients/not-applicable-preview"
                    )
                response.raise_for_status()
                data = response.json()
                self.na_rows_to_mark = int(data.get("rows_to_mark") or 0)
                self.na_clients_to_mark = int(data.get("clients_to_mark") or 0)
                self.na_clients_with_work = int(data.get("clients_with_work") or 0)
                self.na_confirm_open = True
            except Exception as exc:
                self.error_message = str(exc)
            return

        return await self._put_workflow_status(value)

    @rx.event
    async def confirm_not_applicable(self):
        self.na_confirm_open = False
        return await self._put_workflow_status("NOT_APPLICABLE")

    @rx.event
    def cancel_not_applicable(self):
        # The select shows the unchanged status again.
        self.na_confirm_open = False

    async def _put_workflow_status(self, value: str):
        old = self.workflow_status
        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.put(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/tracking"
                    ),
                    json={
                        "status": value,
                    },
                )

                response.raise_for_status()

                data = response.json()

            self.workflow_status = str(
                data.get("status")
                or value
            )

            # Any status change clears the auto-close mark.
            self.auto_closed = False

            self.reviewed_at = date_label(
                data.get("reviewed_at")
                or ""
            )

        except Exception as exc:
            self.error_message = str(exc)
            return

        # To or from Not applicable: the clients' statuses changed too.
        if "NOT_APPLICABLE" in (old, self.workflow_status):
            return AdvisoryDetailState.load_advisory

    @rx.event
    def start_edit_cvss(self):
        self.cvss_error = ""
        self.cvss_input = (
            self.cvss
            if self.cvss not in ("—", "N/A")
            else ""
        )
        self.cvss_input_initial = self.cvss_input
        self.cvss_na_input = self.cvss_na
        self.cvss_na_input_initial = self.cvss_na
        self.editing_cvss = True

    @rx.event
    def set_cvss_na_input(
        self,
        value: bool,
    ):
        self.cvss_na_input = bool(value)
        self.cvss_error = ""

    @rx.event
    def set_cvss_input(
        self,
        value: str,
    ):
        self.cvss_input = value

    @rx.event
    def cancel_edit_cvss(self):
        self.editing_cvss = False
        self.cvss_input = ""
        self.cvss_na_input = False
        self.cvss_error = ""

    @rx.event
    async def save_cvss_override(self):
        self.cvss_error = ""

        if self.cvss_na_input:
            body = {"na": True}

        else:
            raw = self.cvss_input.strip()

            try:
                value = float(raw)
            except ValueError:
                self.cvss_error = (
                    "Enter a number between 0 and 10, or tick N/A."
                )
                return

            if not 0 <= value <= 10:
                self.cvss_error = (
                    "CVSS must be between 0 and 10."
                )
                return

            body = {"cvss": value}

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.put(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/cvss-override"
                    ),
                    json=body,
                )

                response.raise_for_status()

            self.editing_cvss = False
            self.cvss_input = ""
            self.cvss_na_input = False

            # The severity depends on it (manual / vendor / CVSS): a fresh
            # load shows what the API decided.
            await self.load_advisory()

        except Exception as exc:
            self.cvss_error = str(exc)

    @rx.event
    def start_edit_severity(self):
        self.severity_error = ""
        self.severity_input = (
            self.severity
            if self.severity_is_manual
            else ""
        )
        self.severity_input_initial = self.severity_input
        self.editing_severity = True

    @rx.event
    def set_severity_input(
        self,
        value: str,
    ):
        self.severity_input = value

    @rx.event
    def cancel_edit_severity(self):
        self.editing_severity = False
        self.severity_input = ""
        self.severity_error = ""

    @rx.event
    async def save_manual_severity(self):
        self.severity_error = ""

        if self.severity_input not in MANUAL_SEVERITIES:
            self.severity_error = "Choose a severity."
            return

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.put(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/manual-severity"
                    ),
                    json={
                        "severity": self.severity_input,
                    },
                )

                response.raise_for_status()

            self.editing_severity = False
            self.severity_input = ""

            await self.load_advisory()

        except Exception as exc:
            self.severity_error = str(exc)

    @rx.event
    async def clear_manual_severity(self):
        self.severity_error = ""

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.delete(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/manual-severity"
                    ),
                )

                response.raise_for_status()

            # Back to the calculated / vendor severity.
            await self.load_advisory()

        except Exception as exc:
            self.severity_error = str(exc)

    @rx.event
    async def clear_cvss_override(self):
        self.cvss_error = ""

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.delete(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/cvss-override"
                    ),
                )

                response.raise_for_status()

            # The automatic (collector) value, not the just-cleared
            # override, so a fresh load is the simplest way back to it.
            await self.load_advisory()

        except Exception as exc:
            self.cvss_error = str(exc)

    @rx.event
    async def update_client_affected(
        self,
        client_id: int,
        cve_id: str,
        affected: bool,
    ):
        self.error_message = ""

        try:
            data = await self._put_client_tracking(
                client_id,
                cve_id,
                {
                    "is_affected": affected,
                },
            )

            self._update_impact(
                client_id,
                cve_id,
                data,
            )

            # Optional note for the newly affected CVE.
            if affected and data.get("is_affected"):
                return VersionNoteState.open_after_affected(
                    client_id, self.advisory_db_id, [cve_id], "advisory",
                )

        except PlannedDateNeeded as exc:
            return self._schedule_dialog(exc, client_id)

        except TimeSpentNeeded as exc:
            return self._time_dialog(exc)

        except Exception as exc:
            self.error_message = str(exc)

    @rx.event
    async def update_client_not_affected(
        self,
        client_id: int,
        cve_id: str,
        not_affected: bool,
    ):
        """True: checked, Not affected; False: back to Not checked."""
        self.error_message = ""

        try:
            data = await self._put_client_tracking(
                client_id,
                cve_id,
                {"not_affected": not_affected},
            )
            self._update_impact(client_id, cve_id, data)

        except Exception as exc:
            self.error_message = str(exc)

    async def _put_client_tracking(
        self,
        client_id: int,
        cve_id: str,
        payload: dict,
    ) -> dict:
        path = f"/api/clients/{client_id}/cves/{cve_id}/tracking"
        # This advisory's status only (a CVE in other advisories keeps
        # its own there).
        payload = {**payload, "advisory_id": self.advisory_db_id}
        async with api_client(
            state=self,
        ) as client:
            response = await client.put(
                f"{API_BASE_URL}{path}",
                json=payload,
            )

            # Patch scheduling (trial): the change makes the client's
            # item Scheduled and needs a planned date; nothing was saved.
            detail = planned_date_required(response)
            if detail is not None:
                raise PlannedDateNeeded(detail, path, payload)

            # The change makes the client's CVE Updated and needs the
            # time spent; nothing was saved.
            detail = time_spent_required(response)
            if detail is not None:
                raise TimeSpentNeeded(detail, path, payload)

            response.raise_for_status()

            return response.json()

    def _time_dialog(self, exc: TimeSpentNeeded):
        """The time-spent popup for a change that makes items Updated."""
        return TimeSpentDialogState.open_status_change(exc.path, exc.body, "advisory", exc.detail)

    def _schedule_dialog(self, exc: PlannedDateNeeded, client_id: int):
        """The scheduling dialog for a change that needs a date."""
        name = next(
            (i["client_name"] for i in self.client_impacts if i["client_id"] == client_id),
            "",
        )
        # One dialog: the date applies to every CVE of the advisory for the
        # client (a status reaches them all; no "Set all affected" choice).
        return ScheduleDialogState.open_status_change(
            exc.path, exc.body, self.advisory_db_id, client_id,
            f"Schedule {self.advisory_id} · {name}", "advisory", exc.detail,
        )


    @rx.event
    async def update_client_cve_status(
        self,
        client_id: int,
        cve_id: str,
        label: str,
    ):
        """A status chosen on a client's CVE row: the shared status change
        (states/status_change.py), as every other page -- every CVE of this
        advisory for the client (but the Not affected ones), the same
        scheduling dialog / time popup (the confirmation step), then every
        row reloaded and the note popups."""
        from .status_change import send_status_change

        self.error_message = ""
        status = CLIENT_STATUS_BY_LABEL.get(label)
        if status is None:
            return
        name = next((i["client_name"] for i in self.client_impacts if i["client_id"] == client_id), "")
        result = await send_status_change(
            self, f"/api/clients/{client_id}/cves/{cve_id}/tracking",
            {"status": status, "advisory_id": self.advisory_db_id}, origin="advisory",
            heading=f"Schedule {self.advisory_id} · {name}", advisory_id=self.advisory_db_id, client_id=client_id,
        )
        if result.error:
            self.error_message = result.error
            return
        if result.response is None:
            return result.events
        return [AdvisoryDetailState.load_advisory, *result.events]

    @rx.event
    def set_new_note(
        self,
        value: str,
    ):
        self.new_note = value

    @rx.event
    async def add_note(self):
        self.note_error = ""

        note_text = (
            self.new_note
            .strip()
        )

        if not note_text:
            self.note_error = (
                "Note cannot be empty."
            )
            return

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.post(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/notes"
                    ),
                    # The API sets the author from the
                    # logged-in user.
                    json={
                        "text": note_text,
                    },
                )

                response.raise_for_status()

                note = response.json()

            self.notes.append(
                {
                    "id": note["id"],
                    "text": str(
                        note.get(
                            "text",
                            "",
                        )
                    ),
                    "created_by": str(
                        note.get(
                            "created_by",
                            "",
                        )
                    ),
                    "created_at": local_datetime_label(
                        note.get(
                            "created_at",
                            "",
                        )
                    ),
                    "updated_at": local_datetime_label(
                        note.get(
                            "updated_at",
                            "",
                        )
                    ),
                }
            )

            self.new_note = ""

        except Exception as exc:
            self.note_error = str(exc)

    @rx.event
    def start_edit_note(
        self,
        note_id: int,
        text: str,
    ):
        self.note_error = ""
        self.editing_note_id = note_id
        self.editing_note_text = text
        self.editing_note_initial = text


    @rx.event
    def set_editing_note_text(
        self,
        value: str,
    ):
        self.editing_note_text = value


    @rx.event
    def cancel_edit_note(self):
        self.editing_note_id = 0
        self.editing_note_text = ""
        self.note_error = ""


    @rx.event
    async def save_edited_note(self):
        self.note_error = ""

        text = (
            self.editing_note_text
            .strip()
        )

        if not text:
            self.note_error = (
                "Note cannot be empty."
            )
            return

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.put(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/notes/"
                        f"{self.editing_note_id}"
                    ),
                    json={
                        "text": text,
                    },
                )

                response.raise_for_status()

                updated = response.json()

            self.notes = [
                {
                    **note,
                    "text": str(
                        updated.get(
                            "text",
                            note["text"],
                        )
                    ),
                    "updated_at": local_datetime_label(
                        updated.get(
                            "updated_at",
                            "",
                        )
                    ),
                }
                if (
                    note["id"]
                    == self.editing_note_id
                )
                else note
                for note in self.notes
            ]

            self.editing_note_id = 0
            self.editing_note_text = ""

        except Exception as exc:
            self.note_error = str(exc)


    @rx.event
    def open_delete_note(
        self,
        note_id: int,
    ):
        self.note_error = ""
        self.delete_note_id = note_id
        self.delete_note_dialog_open = True


    @rx.event
    def close_delete_note_dialog(self):
        self.delete_note_dialog_open = False
        self.delete_note_id = 0


    @rx.event
    def set_delete_note_dialog_open(
        self,
        value: bool,
    ):
        self.delete_note_dialog_open = value


    @rx.event
    async def delete_note(self):
        self.note_error = ""

        note_id = self.delete_note_id

        if not note_id:
            return

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.delete(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                        f"{self.advisory_db_id}/notes/"
                        f"{note_id}"
                    )
                )

                response.raise_for_status()

            self.notes = [
                note
                for note in self.notes
                if note["id"] != note_id
            ]

            self.delete_note_dialog_open = False
            self.delete_note_id = 0

        except Exception as exc:
            self.note_error = str(exc)

    # ------------------------------------------------------------------
    # Analysts' product corrections (app/api/advisory_products.py)
    # ------------------------------------------------------------------

    def _products_url(self, *parts) -> str:
        return "/".join(
            [f"{API_BASE_URL}/api/advisories/{self.advisory_db_id}", *map(str, parts)]
        )

    @staticmethod
    def _api_error(exc: Exception) -> str:
        response = getattr(exc, "response", None)
        if response is not None:
            try:
                return str(response.json().get("detail") or exc)
            except Exception:
                pass
        return str(exc)

    @rx.event
    def open_edit_product(self, product: dict):
        self.product_dialog_mode = "edit"
        self.product_dialog_id = int(product["product_id"])
        self.product_dialog_name = str(product["product"])
        self.product_dialog_status = str(product["status_value"])
        self.product_dialog_affected = str(product["affected_lines"])
        self.product_dialog_not_affected = str(product["not_affected_lines"])
        self.product_dialog_remediation = str(product["remediation_value"])
        self._product_dialog_initial_status = self.product_dialog_status
        self.product_dialog_initial = self._product_dialog_snapshot()
        self.product_dialog_error = ""
        self.product_dialog_open = True

    @rx.event
    async def open_add_product(self):
        self.product_dialog_mode = "add"
        self.product_dialog_id = 0
        self.product_dialog_name = ""
        self.product_dialog_status = "Affected"
        self.product_dialog_affected = ""
        self.product_dialog_not_affected = ""
        self.product_dialog_remediation = ""
        self.product_dialog_error = ""
        self.product_search = ""
        self.product_dialog_initial = self._product_dialog_snapshot()
        self.product_dialog_open = True
        await self._load_product_options()

    def _product_dialog_snapshot(self) -> str:
        return snapshot(
            self.product_dialog_id,
            self.product_dialog_status,
            self.product_dialog_affected,
            self.product_dialog_not_affected,
            self.product_dialog_remediation,
        )

    # ------------------------------------------------------------------
    # Unsaved changes (components/unsaved.py): changed since opened.
    # ------------------------------------------------------------------

    @rx.var
    def product_dialog_dirty(self) -> bool:
        return self.product_dialog_open and (
            self._product_dialog_snapshot() != self.product_dialog_initial
        )

    @rx.var
    def page_edits_dirty(self) -> bool:
        """The note being written, a note, the CVSS or the severity being
    edited."""
        return (
            self.new_note.strip() != ""
            or (
                self.editing_note_id != 0
                and self.editing_note_text != self.editing_note_initial
            )
            or (
                self.editing_cvss
                and (
                    self.cvss_input != self.cvss_input_initial
                    or self.cvss_na_input != self.cvss_na_input_initial
                )
            )
            or (
                self.editing_severity
                and self.severity_input != self.severity_input_initial
            )
        )

    @rx.event
    def discard_drafts(self):
        """On opening the page: nothing half-written from before (leaving
        with unsaved changes was confirmed)."""
        self.new_note = ""
        self.note_error = ""
        self.editing_note_id = 0
        self.editing_note_text = ""
        self.editing_cvss = False
        self.cvss_input = ""
        self.cvss_na_input = False
        self.cvss_error = ""
        self.editing_severity = False
        self.severity_input = ""
        self.severity_error = ""
        self.product_dialog_open = False

    @rx.event
    def set_product_dialog_open(self, value: bool):
        self.product_dialog_open = value

    @rx.event
    def set_product_dialog_status(self, value: str):
        self.product_dialog_status = value

    @rx.event
    def set_product_dialog_affected(self, value: str):
        self.product_dialog_affected = value

    @rx.event
    def set_product_dialog_not_affected(self, value: str):
        self.product_dialog_not_affected = value

    @rx.event
    def set_product_dialog_remediation(self, value: str):
        self.product_dialog_remediation = value

    @rx.event
    async def set_product_search(self, value: str):
        self.product_search = value
        await self._load_product_options()

    async def _load_product_options(self):
        try:
            async with api_client(state=self) as client:
                response = await client.get(
                    self._products_url("product-options"),
                    params={"search": self.product_search.strip(), "limit": 20},
                )
                response.raise_for_status()
            self.product_options = [
                {"product_id": item["product_id"], "product": str(item["product"])}
                for item in response.json()
            ]
        except Exception as exc:
            self.product_dialog_error = self._api_error(exc)

    @rx.event
    def choose_product_option(self, product_id: int, name: str):
        self.product_dialog_id = int(product_id)
        self.product_dialog_name = name

    @rx.event
    async def save_product(self):
        self.product_dialog_error = ""
        if not self.product_dialog_id:
            self.product_dialog_error = "Choose a product."
            return

        body = {
            "affected_versions": _lines(self.product_dialog_affected),
            "not_affected_versions": _lines(self.product_dialog_not_affected),
            "remediation": self.product_dialog_remediation,
        }
        status = PRODUCT_STATUS_BY_LABEL.get(self.product_dialog_status)
        # Only a status the analyst picked (an unchanged "Unknown" from
        # the vendor isn't sent).
        if status in ("affected", "not_affected", "under_investigation") and (
            self.product_dialog_mode == "add"
            or self.product_dialog_status != self._product_dialog_initial_status
        ):
            body["status"] = status

        try:
            async with api_client(state=self) as client:
                response = await client.put(
                    self._products_url("products", self.product_dialog_id),
                    json=body,
                )
                response.raise_for_status()
        except Exception as exc:
            self.product_dialog_error = self._api_error(exc)
            return

        self.product_dialog_open = False
        # The list changed: its box is measured again.
        return await self.load_advisory()

    @rx.event
    def open_hide_product(self, product_id: int, name: str):
        self.hide_product_id = int(product_id)
        self.hide_product_name = name
        self.product_error = ""
        self.hide_dialog_open = True

    @rx.event
    def set_hide_dialog_open(self, value: bool):
        self.hide_dialog_open = value

    @rx.event
    async def confirm_hide_product(self):
        try:
            async with api_client(state=self) as client:
                response = await client.post(
                    self._products_url("products", self.hide_product_id, "hide"),
                )
                response.raise_for_status()
        except Exception as exc:
            self.product_error = self._api_error(exc)
        self.hide_dialog_open = False
        return await self.load_advisory()

    @rx.event
    async def revert_product(self, product_id: int):
        self.product_error = ""
        try:
            async with api_client(state=self) as client:
                response = await client.delete(
                    self._products_url("products", product_id, "override"),
                )
                response.raise_for_status()
        except Exception as exc:
            self.product_error = self._api_error(exc)
        return await self.load_advisory()
