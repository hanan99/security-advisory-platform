from datetime import datetime
from zoneinfo import ZoneInfo

import reflex as rx

from ..config import API_BASE_URL
from ..constants import (
    ADVISORY_STATUS_LABELS,
    CLIENT_STATUS_LABELS,
    LEGACY_STATUS_LABELS,
)
from ..url_state import first, has_any, positive_int, query_values, replace_url
from ..utils import api_client, date_label, iso_date


LOCAL_TIMEZONE = ZoneInfo(
    "Europe/Berlin"
)

# F4: client fields whose values may be shown; same list as
# CLIENT_SAFE_FIELDS in app/services/audit.py (the backend no longer
# stores the others, and this page never shows them for older rows).
SAFE_CLIENT_FIELDS = frozenset({
    "contract_start",
    "contract_end",
    "priority",
    "analysis_enabled",
    "remediation_enabled",
    "is_affected",
    "not_affected",
    "status",
})

CLIENT_FIELD_LABELS = {
    "name": "name",
    "contract_number": "contract number",
    "annual_contract_fee": "fee",
    "contract_type": "contract type",
    "contract_start": "contract start",
    "contract_end": "contract end",
    "priority": "priority",
    "contact_name": "contact name",
    "contact_email": "contact email",
    "contact_phone": "contact phone",
    "notes": "notes",
    "contacts": "contacts",
    "vendors": "technologies",
    "analysis_enabled": "analysis",
    "remediation_enabled": "remediation",
    "remediation_notes": "remediation notes",
    "sla_remediation": "SLA",
}


class ActivityState(rx.State):
    items: list[dict[str, str]] = []

    loading: bool = False
    error_message: str = ""

    entity_filter: str = ""
    username_filter: str = ""
    # A CVE number or part of it: searched by the API (entries about the
    # CVE and about the advisories containing it).
    cve_filter: str = ""

    total: int = 0
    limit: int = 25
    offset: int = 0


    @rx.var
    def current_page(self) -> int:
        if self.limit <= 0:
            return 1

        return (
            self.offset // self.limit
        ) + 1


    @rx.var
    def total_pages(self) -> int:
        if self.total <= 0:
            return 1

        return (
            self.total
            + self.limit
            - 1
        ) // self.limit


    def _format_time(
        self,
        value: str,
    ) -> str:
        if not value:
            return "—"

        try:
            timestamp = (
                datetime.fromisoformat(
                    value.replace(
                        "Z",
                        "+00:00",
                    )
                )
            )

            timestamp = (
                timestamp.astimezone(
                    LOCAL_TIMEZONE
                )
            )

            return timestamp.strftime(
                "%d-%m-%Y %H:%M"
            )

        except ValueError:
            return value


    def _format_value(
        self,
        value,
    ) -> str:
        if value is None:
            return "—"

        if isinstance(
            value,
            bool,
        ):
            return (
                "Yes"
                if value
                else "No"
            )

        # Dates (contract start / end) as everywhere: dd-mm-yyyy.
        if iso_date(value):
            return date_label(value)

        return str(value)


    def _status_label(
        self,
        value,
    ) -> str:
        """A workflow status as shown in the app; older entries keep the
        statuses from before the 2026-10 change."""
        if value is None:
            return "No status"

        value = str(value)

        return (
            ADVISORY_STATUS_LABELS.get(value)
            or CLIENT_STATUS_LABELS.get(value)
            or LEGACY_STATUS_LABELS.get(value)
            or value
        )


    def _field_changes(
        self,
        changes: dict,
        *,
        default: str,
    ) -> str:
        """A client change as "priority: High → Low · changed: fee,
        contract number". Values are shown only for SAFE_CLIENT_FIELDS
        -- also for audit rows written before F4 -- every other field by
        name only."""
        shown = []
        changed = []

        for field, field_change in changes.items():
            if not isinstance(field_change, dict):
                continue
            if "old" not in field_change and "new" not in field_change:
                continue

            label = CLIENT_FIELD_LABELS.get(
                field,
                field.replace("_", " "),
            )
            old = field_change.get("old")
            new = field_change.get("new")

            if field in SAFE_CLIENT_FIELDS and not isinstance(
                old, (list, dict)
            ) and not isinstance(new, (list, dict)):
                shown.append(
                    f"{label}: "
                    f"{self._format_value(old)}"
                    " → "
                    f"{self._format_value(new)}"
                )
            else:
                changed.append(label)

        if changed:
            shown.append(
                "changed: " + ", ".join(changed)
            )

        return (
            " · ".join(shown)
            if shown
            else default
        )


    def _change_summary(
        self,
        item: dict,
    ) -> str:
        action = str(
            item.get("action")
            or ""
        )

        entity_type = str(
            item.get("entity_type")
            or ""
        )

        changes = (
            item.get("changes")
            or {}
        )

        if (
            entity_type
            == "ADVISORY_WORKFLOW"
        ):
            status_change = (
                changes.get("status")
                or {}
            )

            old = self._status_label(
                status_change.get("old")
            )

            new = self._status_label(
                status_change.get("new")
            )

            # Automatic changes (by "system") say why.
            reason = changes.get("reason")

            return (
                f"{old} → {new}"
                + (
                    f" · {reason}"
                    if reason
                    else ""
                )
            )


        # The advisory page's marking of many client + CVE rows at once:
        # "Hanna marked 540 rows of VMSA-2026-0007 as Not affected (9 clients)".
        if entity_type == "ADVISORY_CLIENT_MARKING":
            who = str(item.get("username") or "Someone")
            count = changes.get("count") or 0
            clients = changes.get("clients") or 0
            mark = "Affected" if changes.get("mark") == "affected" else "Not affected"
            switched = changes.get("switched") or 0
            return (
                f"{who} marked {count} {'row' if count == 1 else 'rows'} of "
                f"{changes.get('advisory_ref') or 'the advisory'} as {mark}"
                + (f" ({clients} {'client' if clients == 1 else 'clients'}"
                   + (f", {switched} changed from "
                      f"{'Not affected' if changes.get('mark') == 'affected' else 'Affected'}" if switched else "")
                   + ")")
            )

        # One entry per bulk change on the Advisories page (and per undo).
        if entity_type == "ADVISORY_WORKFLOW_BULK":
            # "Hanna set 85 advisories to Not applicable".
            who = str(item.get("username") or "Someone")
            count = changes.get("count") or 0
            noun = "advisory" if count == 1 else "advisories"
            skipped = changes.get("skipped") or 0
            if action == "BULK_STATUS_UNDO":
                text = (
                    f"{who} undid bulk change #{changes.get('undo_of')}: {count} {noun} set back "
                    f"from {self._status_label((changes.get('status') or {}).get('old'))}"
                )
                if skipped:
                    text += f" · {skipped} changed since, kept"
                return text
            text = (
                f"{who} set {count} {noun} to "
                f"{self._status_label((changes.get('status') or {}).get('new'))}"
            )
            if skipped:
                text += f" · {skipped} with client work not changed"
            return text

        if (
            entity_type
            == "CLIENT_CVE_TRACKING"
        ):
            parts = []

            affected = changes.get(
                "is_affected"
            )

            if affected:
                parts.append(
                    (
                        "Affected: "
                        f"{self._format_value(affected.get('old'))}"
                        " → "
                        f"{self._format_value(affected.get('new'))}"
                    )
                )

            not_affected = changes.get(
                "not_affected"
            )

            if not_affected:
                parts.append(
                    (
                        "Not affected: "
                        f"{self._format_value(not_affected.get('old'))}"
                        " → "
                        f"{self._format_value(not_affected.get('new'))}"
                    )
                )

            status_change = changes.get(
                "status"
            )

            if status_change:
                parts.append(
                    (
                        "Status: "
                        f"{self._status_label(status_change.get('old'))}"
                        " → "
                        f"{self._status_label(status_change.get('new'))}"
                    )
                )

            # The status went to every CVE of the advisory at once.
            if changes.get("cve_count"):
                parts.append(f"{changes['cve_count']} CVEs of the advisory")

            return (
                " · ".join(parts)
                if parts
                else "Client CVE updated"
            )

        # An item's status (Workflow, My Workspace, Calendar): every CVE of
        # the advisory for the client (but the Not affected ones) at once.
        if entity_type == "CLIENT_ITEM_STATUS":
            status_change = changes.get("status") or {}
            old = status_change.get("old")
            old_label = "mixed" if old == "MIXED" else ("Not checked" if old is None
                                                         else self._status_label(old))
            count = changes.get("cve_count") or 0
            return (f"Status: {old_label} → {self._status_label(status_change.get('new'))} · "
                    f"{count} CVE{'s' if count != 1 else ''} of the advisory")


        if entity_type == "CLIENT":
            if action == "CREATE":
                return "Client created"

            if action == "DELETE":
                return "Client deleted"

            return self._field_changes(
                changes,
                default="Client updated",
            )


        if entity_type == "CLIENT_VENDOR":
            if action == "CREATE":
                return (
                    "Client technology added"
                )

            if action == "DELETE":
                return (
                    "Client technology removed"
                )

            return self._field_changes(
                changes,
                default="Client technology settings updated",
            )


        # The monthly product sync (by "system").
        if entity_type == "PRODUCT" and changes.get("automatic"):
            source = (
                f"found in advisory {changes.get('advisory_ref') or changes.get('advisory_id')}"
                if changes.get("source") == "advisory"
                else "from the vendor's product list"
            )
            return (
                "Product added automatically: "
                f"{changes.get('product')} ({changes.get('vendor')}) · {source}"
            )

        # Remediation time of a client + advisory (CLIENT_ITEM_TIME; per CVE
        # before: CLIENT_CVE_TIME), or the advisory's own work: minutes only.
        if entity_type in {"CLIENT_ITEM_TIME", "CLIENT_CVE_TIME", "ADVISORY_WORK_TIME"}:
            from .item_time import format_minutes

            minutes = changes.get("minutes") or {}
            old = format_minutes(minutes.get("old")) or ("0m" if minutes.get("old") == 0 else "")
            new = format_minutes(minutes.get("new")) or "0m"
            what = {"ADVISORY_WORK_TIME": "Advisory work", "CLIENT_ITEM_TIME": "Remediation time"}.get(
                entity_type, "Time spent")
            return f"{what}: {old} → {new}" if old else f"{what} recorded: {new}"

        # "Done on" of a client item (dates only); removed by itself when
        # the item got a planned date or has no Updated CVE left.
        if entity_type == "CLIENT_DONE_ON":
            from .patch_schedule import done_on_label

            def when(side: str) -> str:
                slots = (changes.get("slots") or {}).get(side) or []
                return done_on_label((changes.get("starts_at") or {}).get(side),
                                     (changes.get("ends_at") or {}).get(side), slots)

            old, new = when("old"), when("new")
            reason = f" ({changes['status']})" if changes.get("status") else ""
            if not new:
                return f"Done on removed: {old}{reason}" if old else "Done on removed"
            return f"Done on: {old} → {new}" if old else f"Done on set: {new}"

        # The go-live reset, the nightly retention and settings changed
        # from the command line (by "system").
        if entity_type in {"AUDIT_LOG", "SETTING"} and changes.get("message"):
            return str(changes.get("message"))

        if entity_type == "USER":
            if action == "PASSWORD_CHANGED":
                return "Password changed"

            # From the command line (disable-user, enable-user,
            # reset-password), recorded as "system".
            if action == "DISABLED":
                return "Account disabled"

            if action == "ENABLED":
                return "Account enabled"

            if action == "PASSWORD_RESET":
                return "Password reset by an administrator"

            if action == "ACCOUNT_LOCKED":
                # F7: written by the request that hit the attempt limit.
                return (
                    "Account locked after too many wrong passwords"
                )

            if action == "ROLE_CHANGED":
                role = changes.get("role") or {}
                labels = {"cve": "CVE", "delivery": "Delivery", "control_room": "Control room"}
                return (
                    "Role changed: "
                    + labels.get(role.get("old"), str(role.get("old")))
                    + " → "
                    + labels.get(role.get("new"), str(role.get("new")))
                )


        return (
            entity_type
            .replace("_", " ")
            .title()
            + " "
            + action.lower()
        )


    def _item_label(
        self,
        entity_type: str,
        entity_id: str,
        changes: dict,
        client_names: dict[str, str] | None = None,
        vendor_names: dict[str, str] | None = None,
    ) -> str:
        client_names = client_names or {}
        vendor_names = vendor_names or {}

        def client(client_id: str) -> str:
            # A client that no longer exists: its id.
            return client_names.get(client_id) or f"Client {client_id}"

        def vendor(vendor_id: str) -> str:
            return vendor_names.get(vendor_id) or f"Vendor {vendor_id}"

        if (
            entity_type
            == "ADVISORY_WORKFLOW"
        ):
            return (
                f"Advisory {entity_id}"
            )

        if entity_type == "ADVISORY_WORKFLOW_BULK":
            return f"Bulk change #{entity_id}"

        if entity_type == "ADVISORY_CLIENT_MARKING":
            return f"{changes.get('advisory_ref') or f'Advisory {entity_id}'} · clients"

        if entity_type == "PRODUCT" and changes.get("product"):
            return f"{changes.get('product')} · {changes.get('vendor')}"

        if entity_type == "ADVISORY_WORK_TIME" and entity_id:
            return f"Advisory {entity_id} · advisory work"

        # "<advisory id>:<client id>"
        if entity_type in {"CLIENT_DONE_ON", "CLIENT_ITEM_TIME", "CLIENT_ITEM_STATUS"} and ":" in entity_id:
            advisory_id, client_id = entity_id.split(":", 1)
            return f"Advisory {advisory_id} · {client(client_id)}"

        # "<client id>:<advisory id>:<CVE id>" ("<client id>:<CVE id>"
        # before the status was per advisory)
        if entity_type == "CLIENT_CVE_TIME":
            parts = entity_id.split(":")
            if len(parts) in (2, 3):
                return f"{parts[-1]} · {client(parts[0])}"

        # F4: the audit log has only the client's id; its name is
        # looked up when the page is shown (_client_and_vendor_names).
        if entity_type == "CLIENT":
            return client(entity_id)

        if (
            entity_type
            == "CLIENT_CVE_TRACKING"
        ):
            # "<client id>:<advisory id>:<CVE id>" (before the status
            # was per advisory: "<client id>:<CVE id>")
            parts = entity_id.split(
                ":",
            )

            if len(parts) in (2, 3):
                client_id, cve_id = parts[0], parts[-1]

                return (
                    f"{cve_id} · "
                    f"{client(client_id)}"
                )

        if entity_type == "CLIENT_VENDOR":
            parts = entity_id.split(
                ":",
                1,
            )

            if len(parts) == 2:
                return (
                    f"{client(parts[0])} · "
                    f"{vendor(parts[1])}"
                )

        return entity_id or "—"


    def _item_href(
        self,
        entity_type: str,
        entity_id: str,
    ) -> str:

        if entity_type == "PRODUCT":
            return "/products?show=new"

        if (
            entity_type
            == "ADVISORY_WORKFLOW"
            and entity_id
        ):
            return (
                f"/advisories/{entity_id}"
            )

        if (
            entity_type == "CLIENT"
            and entity_id
        ):
            return (
                f"/clients/{entity_id}"
            )

        if entity_type in {
            "CLIENT_CVE_TRACKING",
            "CLIENT_VENDOR",
        }:
            client_id = (
                entity_id.split(
                    ":",
                    1,
                )[0]
            )

            if client_id:
                return (
                    f"/clients/{client_id}"
                )

        # "<client id>:...": the client's page.
        if entity_type == "CLIENT_CVE_TIME" and ":" in entity_id:
            return f"/clients/{entity_id.split(':', 1)[0]}"

        if entity_type in {"ADVISORY_WORK_TIME", "ADVISORY_CLIENT_MARKING"} and entity_id:
            return f"/advisories/{entity_id}"

        if entity_type in {"CLIENT_DONE_ON", "CLIENT_ITEM_TIME", "CLIENT_ITEM_STATUS"} and ":" in entity_id:
            return f"/advisories/{entity_id.split(':', 1)[0]}"

        return ""


    @staticmethod
    async def _client_and_vendor_names(
        client,
        items: list[dict],
    ) -> tuple[dict[str, str], dict[str, str]]:
        """id -> name of the clients and vendors (as the Clients page
        lists them for this user), only when a row refers to a client.
        Empty when they can't be read: the rows then show the ids."""
        if not any(
            str(item.get("entity_type") or "").startswith("CLIENT")
            for item in items
        ):
            return {}, {}
        try:
            clients_response = await client.get(f"{API_BASE_URL}/api/clients/")
            clients_response.raise_for_status()
            vendors_response = await client.get(f"{API_BASE_URL}/api/vendors/")
            vendors_response.raise_for_status()
            return (
                {str(c["id"]): str(c["name"]) for c in clients_response.json()},
                {str(v["id"]): str(v["name"]) for v in vendors_response.json()},
            )
        except Exception:
            return {}, {}

    async def _fetch_activity(
        self,
    ):
        self.loading = True
        self.error_message = ""

        try:
            params = {
                "limit": self.limit,
                "offset": self.offset,
            }

            if self.entity_filter:
                params["entity_type"] = (
                    self.entity_filter
                )

            if self.username_filter.strip():
                params["username"] = (
                    self.username_filter
                    .strip()
                )

            if self.cve_filter.strip():
                params["cve"] = self.cve_filter.strip()

            async with api_client(
                state=self,
            ) as client:
                response = await client.get(
                    (
                        f"{API_BASE_URL}"
                        "/api/audit-logs/"
                    ),
                    params=params,
                )

                # Not a CVE number (or too broad): the API says why.
                if response.status_code == 400:
                    try:
                        self.error_message = str(response.json().get("detail") or "Invalid search")
                    except ValueError:
                        self.error_message = "Invalid search"
                    self.items, self.total = [], 0
                    return

                response.raise_for_status()

                data = response.json()

                client_names, vendor_names = (
                    await self._client_and_vendor_names(
                        client,
                        data.get("items", []),
                    )
                )

            self.total = int(
                data.get("total")
                or 0
            )

            formatted_items = []

            for item in data.get(
                "items",
                [],
            ):
                entity_type = str(
                    item.get(
                        "entity_type"
                    )
                    or ""
                )

                entity_id = str(
                    item.get(
                        "entity_id"
                    )
                    or ""
                )

                changes = (
                    item.get("changes")
                    or {}
                )

                formatted_items.append(
                    {
                        "id": str(
                            item.get("id")
                            or ""
                        ),
                        "time": (
                            self._format_time(
                                str(
                                    item.get(
                                        "created_at"
                                    )
                                    or ""
                                )
                            )
                        ),
                        "username": str(
                            item.get(
                                "username"
                            )
                            or ""
                        ),
                        "action": str(
                            item.get(
                                "action"
                            )
                            or ""
                        ),
                        "entity_type": (
                            entity_type
                        ),
                        "type_label": (
                            entity_type
                            .replace(
                                "_",
                                " ",
                            )
                            .title()
                        ),
                        "item_label": (
                            self._item_label(
                                entity_type,
                                entity_id,
                                changes,
                                client_names,
                                vendor_names,
                            )
                        ),
                        "summary": (
                            self._change_summary(
                                item
                            )
                        ),
                        "href": (
                            self._item_href(
                                entity_type,
                                entity_id,
                            )
                        ),
                    }
                )

            self.items = (
                formatted_items
            )

        except Exception as exc:
            self.error_message = str(
                exc
            )

        finally:
            self.loading = False

        # What's shown, in the URL (url_state.py): Back returns to it.
        pairs = [
            (key, value)
            for key, value in (("entity", self.entity_filter), ("user", self.username_filter.strip()),
                               ("cve", self.cve_filter.strip()))
            if value
        ]
        if self.offset:
            pairs.append(("page", str(self.offset // self.limit + 1)))
        return replace_url("/activity", pairs)


    @rx.event
    async def load_activity(self):
        # Back, a reload or a link: the filters and page in the URL.
        values = query_values(self)
        if has_any(values, ("entity", "user", "cve", "page")):
            self.entity_filter = first(values, "entity")
            self.username_filter = first(values, "user")
            self.cve_filter = first(values, "cve")
            self.offset = (positive_int(values, "page") - 1) * self.limit
        return await self._fetch_activity()

    @rx.event
    def set_username_filter(
        self,
        value: str,
    ):
        self.username_filter = value


    @rx.event
    def set_cve_filter(self, value: str):
        self.cve_filter = value

    @rx.event
    async def cve_key_down(self, key: str):
        """Enter in the CVE box applies the filters."""
        if key == "Enter":
            self.offset = 0
            return await self._fetch_activity()

    @rx.var
    def empty_title(self) -> str:
        """The message when nothing is listed."""
        if self.cve_filter.strip():
            return "No changes for this CVE in the last 7 days"
        return "No recent changes"

    @rx.event
    async def apply_filters(self):
        self.offset = 0
        return await self._fetch_activity()


    @rx.event
    async def change_entity_filter(
        self,
        value: str,
    ):
        self.entity_filter = value
        self.offset = 0

        return await self._fetch_activity()


    @rx.event
    async def clear_filters(self):
        self.entity_filter = ""
        self.username_filter = ""
        self.cve_filter = ""
        self.offset = 0

        return await self._fetch_activity()


    @rx.event
    async def next_page(self):
        if (
            self.offset
            + self.limit
            < self.total
        ):
            self.offset += self.limit
            return await self._fetch_activity()


    @rx.event
    async def previous_page(self):
        if self.offset >= self.limit:
            self.offset -= self.limit
            return await self._fetch_activity()