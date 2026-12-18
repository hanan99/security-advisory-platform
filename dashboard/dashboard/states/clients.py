import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..url_state import first, has_any, positive_int, query_values, replace_url
from ..components.unsaved import snapshot
from ..utils import (
    LIST_CONTACTS,
    api_client,
    contact_line,
    contact_payload,
    date_label,
    invalid_contact_email_message,
    invalid_date_message,
)
from ..types import (
    ClientListItem,
    VendorOption,
    ClientVendorFormItem,
    ClientContactFormItem,
)

# Rows per page the page offers.
PAGE_SIZES = (25, 50, 100)

# Sorted by the API (names are encrypted in the database): the choice ->
# its ?sort= value, the same in the page's URL and the API's.
SORT_CHOICES = ["Name A→Z", "Name Z→A", "Priority High→Low", "Priority Low→High"]
SORT_URL = {"Name A→Z": "name", "Name Z→A": "name-desc",
            "Priority High→Low": "priority", "Priority Low→High": "priority-low"}


class ClientsState(rx.State):
    clients: list[ClientListItem] = []

    vendor_options: list[VendorOption] = []

    new_client_vendors: list[
        ClientVendorFormItem
    ] = []

    add_client_open: bool = False
    saving_client: bool = False

    new_contract_type: str = ""
    new_priority: str = ""
    new_client_name: str = ""
    new_contract_number: str = ""
    new_annual_contract_fee: str = ""
    new_contract_start: str = ""
    new_contract_end: str = ""

    new_client_contacts: list[ClientContactFormItem] = [
        {
            "contact_key": 1,
            "name": "",
            "email": "",
            "phone": "",
            "is_primary": False,
        }
    ]

    next_contact_key: int = 2

    new_client_notes: str = ""
    # The empty form, as opened (unsaved changes: different).
    new_client_initial: str = ""

    loading: bool = False
    error_message: str = ""

    search_query: str = ""
    sort_by: str = SORT_CHOICES[0]

    current_page: int = 1
    page_size: int = 25
    # The page to show once loaded (load_page); 0 = none.
    _restore_page: int = 0

    @rx.event
    def load_page(self):
        """On opening the page: its search, page size and page from the
        URL when it has them (Back, a reload, a link -- url_state.py)."""
        values = query_values(self)
        if has_any(values, ("q", "sort", "page", "size")):
            self.search_query = first(values, "q")
            sorts = {value: label for label, value in SORT_URL.items()}
            self.sort_by = sorts.get(first(values, "sort"), SORT_CHOICES[0])
            size = positive_int(values, "size", PAGE_SIZES[0])
            self.page_size = size if size in PAGE_SIZES else PAGE_SIZES[0]
            self._restore_page = positive_int(values, "page")
        else:
            self._restore_page = self.current_page
        return ClientsState.load_clients

    def _sync_url(self):
        pairs = []
        if self.search_query.strip():
            pairs.append(("q", self.search_query.strip()))
        if self.sort_by != SORT_CHOICES[0]:
            pairs.append(("sort", SORT_URL.get(self.sort_by, "name")))
        if self.page_size != PAGE_SIZES[0]:
            pairs.append(("size", str(self.page_size)))
        if self.current_page != 1:
            pairs.append(("page", str(self.current_page)))
        return replace_url("/clients", pairs)

    @rx.event
    def set_search_query(
        self,
        value: str,
    ):
        self.search_query = value
        self.current_page = 1
        return self._sync_url()

    @rx.event
    def set_sort_by(
        self,
        value: str,
    ):
        """Reloads from the API in the new order, from page 1."""
        self.sort_by = value if value in SORT_URL else SORT_CHOICES[0]
        self.current_page = 1
        return [self._sync_url(), ClientsState.load_clients]

    @rx.event
    def set_new_contract_type(
        self,
        value: str,
    ):
        self.new_contract_type = value


    @rx.event
    def set_new_priority(
        self,
        value: str,
    ):
        self.new_priority = value

    @rx.var
    def filtered_clients(
        self,
    ) -> list[ClientListItem]:
        query = self.search_query.strip().lower()

        if not query:
            return self.clients

        return [
            client
            for client in self.clients
            if (
                query in client["name"].lower()
                or query
                in client["contract_number"].lower()
            )
        ]

    @rx.var
    def total_pages(self) -> int:
        total = len(self.filtered_clients)

        if total == 0:
            return 1

        return (
            total + self.page_size - 1
        ) // self.page_size

    @rx.var
    def paginated_clients(
        self,
    ) -> list[ClientListItem]:
        start = (
            self.current_page - 1
        ) * self.page_size

        end = start + self.page_size

        return self.filtered_clients[
            start:end
        ]

    @rx.event
    def first_page(self):
        self.current_page = 1
        return self._sync_url()

    @rx.event
    def previous_page(self):
        if self.current_page > 1:
            self.current_page -= 1
        return self._sync_url()

    @rx.event
    def next_page(self):
        if self.current_page < self.total_pages:
            self.current_page += 1
        return self._sync_url()

    @rx.event
    def last_page(self):
        self.current_page = self.total_pages
        return self._sync_url()

    @rx.event
    def set_page_size(
        self,
        value: str,
    ):
        self.page_size = int(value)
        self.current_page = 1
        return self._sync_url()
    
    def _reset_new_client_form(self):
        # Reset basic form fields.
        self.new_client_name = ""
        self.new_contract_number = ""
        self.new_annual_contract_fee = ""
        self.new_contract_start = ""
        self.new_contract_end = ""

        self.new_client_notes = ""
        self.new_contract_type = ""
        self.new_priority = ""

        self.new_client_contacts = [
            {
                "contact_key": 1,
                "name": "",
                "email": "",
                "phone": "",
                "is_primary": False,
            }
        ]

        self.next_contact_key = 2

        # Reset vendor form while keeping
        # the vendor catalog loaded.
        self.new_client_vendors = [
            {
                "vendor_id": item["vendor_id"],
                "vendor_name": item["vendor_name"],
                "selected": False,
                "analysis_enabled": False,
                "remediation_enabled": False,
                "remediation_notes": "",
                "sla_remediation": "",
            }
            for item in self.new_client_vendors
        ]

    def _new_client_snapshot(self) -> str:
        return snapshot(
            self.new_client_name,
            self.new_contract_number,
            self.new_annual_contract_fee,
            self.new_contract_start,
            self.new_contract_end,
            self.new_client_notes,
            self.new_contract_type,
            self.new_priority,
            # The keys only number the form's rows.
            [
                {key: value for key, value in contact.items() if key != "contact_key"}
                for contact in self.new_client_contacts
            ],
            self.new_client_vendors,
        )

    @rx.var
    def new_client_dirty(self) -> bool:
        """Unsaved changes in Add client (components/unsaved.py)."""
        return self.add_client_open and (
            self._new_client_snapshot() != self.new_client_initial
        )

    @rx.event
    def open_add_client(self):
        """A new, empty form (Cancel discarded the last one)."""
        self._reset_new_client_form()
        self.new_client_initial = self._new_client_snapshot()
        self.add_client_open = True
        self.error_message = ""

    @rx.event
    def close_add_client(self):
        self.add_client_open = False

    @rx.event
    def set_new_client_name(
        self,
        value: str,
    ):
        self.new_client_name = value

    @rx.event
    def set_new_contract_number(
        self,
        value: str,
    ):
        self.new_contract_number = value

    @rx.event
    def set_new_annual_contract_fee(
        self,
        value: str,
    ):
        self.new_annual_contract_fee = value

    @rx.event
    def set_new_contract_start(
        self,
        value: str,
    ):
        self.new_contract_start = value

    @rx.event
    def set_new_contract_end(
        self,
        value: str,
    ):
        self.new_contract_end = value

    @rx.event
    def set_new_client_notes(
        self,
        value: str,
    ):
        self.new_client_notes = value

    @rx.event
    def set_new_vendor_selected(
        self,
        vendor_id: int,
        selected: bool,
    ):
        self.new_client_vendors = [
            {
                **item,
                "selected": selected,
            }
            if item["vendor_id"] == vendor_id
            else item
            for item in self.new_client_vendors
        ]


    @rx.event
    def set_new_vendor_analysis(
        self,
        vendor_id: int,
        enabled: bool,
    ):
        self.new_client_vendors = [
            {
                **item,
                "analysis_enabled": enabled,
            }
            if item["vendor_id"] == vendor_id
            else item
            for item in self.new_client_vendors
        ]


    @rx.event
    def set_new_vendor_remediation(
        self,
        vendor_id: int,
        enabled: bool,
    ):
        self.new_client_vendors = [
            {
                **item,
                "remediation_enabled": enabled,
            }
            if item["vendor_id"] == vendor_id
            else item
            for item in self.new_client_vendors
        ]


    @rx.event
    def set_new_vendor_remediation_notes(
        self,
        vendor_id: int,
        value: str,
    ):
        self.new_client_vendors = [
            {
                **item,
                "remediation_notes": value,
            }
            if item["vendor_id"] == vendor_id
            else item
            for item in self.new_client_vendors
        ]

    @rx.event
    def add_new_contact(self):
        self.new_client_contacts = [
            *self.new_client_contacts,
            {
                "contact_key": self.next_contact_key,
                "name": "",
                "email": "",
                "phone": "",
                # Primary is optional: only "Make primary" sets it.
                "is_primary": False,
            },
        ]

        self.next_contact_key += 1


    @rx.event
    def remove_new_contact(
        self,
        contact_key: int,
    ):
        # Removing the primary leaves none (never another automatically).
        self.new_client_contacts = [
            contact
            for contact in self.new_client_contacts
            if contact["contact_key"] != contact_key
        ]


    @rx.event
    def set_new_primary_contact(
        self,
        contact_key: int,
    ):
        self.new_client_contacts = [
            {
                **contact,
                "is_primary": (
                    contact["contact_key"]
                    == contact_key
                ),
            }
            for contact in self.new_client_contacts
        ]


    @rx.event
    def clear_new_primary_contact(self):
        self.new_client_contacts = [
            {
                **contact,
                "is_primary": False,
            }
            for contact in self.new_client_contacts
        ]


    @rx.event
    def set_new_client_contact_name(
        self,
        contact_key: int,
        value: str,
    ):
        self.new_client_contacts = [
            {
                **contact,
                "name": (
                    value
                    if contact["contact_key"]
                    == contact_key
                    else contact["name"]
                ),
            }
            for contact in self.new_client_contacts
        ]


    @rx.event
    def set_new_client_contact_email(
        self,
        contact_key: int,
        value: str,
    ):
        self.new_client_contacts = [
            {
                **contact,
                "email": (
                    value
                    if contact["contact_key"]
                    == contact_key
                    else contact["email"]
                ),
            }
            for contact in self.new_client_contacts
        ]


    @rx.event
    def set_new_client_contact_phone(
        self,
        contact_key: int,
        value: str,
    ):
        self.new_client_contacts = [
            {
                **contact,
                "phone": (
                    value
                    if contact["contact_key"]
                    == contact_key
                    else contact["phone"]
                ),
            }
            for contact in self.new_client_contacts
        ]

    @rx.event
    def set_new_vendor_sla(
        self,
        vendor_id: int,
        value: str,
    ):
        self.new_client_vendors = [
            {
                **item,
                "sla_remediation": value,
            }
            if item["vendor_id"] == vendor_id
            else item
            for item in self.new_client_vendors
        ]

    @rx.event
    async def save_client(self):
        self.error_message = ""

        name = self.new_client_name.strip()

        if not name:
            self.error_message = (
                "Customer name is required."
            )
            return

        self.error_message = invalid_date_message(**{
            "Contract start": self.new_contract_start,
            "Contract end": self.new_contract_end,
        }) or invalid_contact_email_message(
            self.new_client_contacts
        )
        if self.error_message:
            return

        self.saving_client = True

        try:
            vendors = [
                {
                    "vendor_id": item["vendor_id"],
                    "analysis_enabled": (
                        item["analysis_enabled"]
                    ),
                    "remediation_enabled": (
                        item["remediation_enabled"]
                    ),
                    "remediation_notes": (
                        item["remediation_notes"].strip()
                        or None
                    ),
                    "sla_remediation": (
                        item["sla_remediation"].strip()
                        or None
                    ),
                }
                for item in self.new_client_vendors
                if item["selected"]
            ]

            payload = {
                "name": name,
                "contract_number": (
                    self.new_contract_number.strip()
                    or None
                ),
                "annual_contract_fee": (
                    self.new_annual_contract_fee.strip()
                    or None
                ),
                "contract_start": (
                    self.new_contract_start.strip()
                    or None
                ),
                "contract_end": (
                    self.new_contract_end.strip()
                    or None
                ),
                "notes": (
                    self.new_client_notes.strip()
                    or None
                ),
                "vendors": vendors,
                "contract_type": (
                    self.new_contract_type.strip()
                    or None
                ),
                "priority": (
                    self.new_priority.strip()
                    or None
                ),
                "contacts": contact_payload(
                    self.new_client_contacts
                ),
            }
            async with api_client(
                state=self,
                timeout=15.0,
            ) as client:
                response = await client.post(
                    f"{API_BASE_URL}/api/clients/",
                    json=payload,
                )

                response.raise_for_status()

            saved = response.json()

            self.clients = [
                *self.clients,
                {
                    "id": int(saved["id"]),
                    "name": str(
                        saved.get("name")
                        or ""
                    ),
                    "contract_number": str(
                        saved.get("contract_number")
                        or ""
                    ),
                    "technologies": [
                        str(name)
                        for name in saved.get(
                            "technologies",
                            [],
                        )
                    ],
                    "contract_start": date_label(
                        saved.get("contract_start")
                    ),
                    "contract_end": date_label(
                        saved.get("contract_end")
                    ),
                    "annual_contract_fee": (
                        str(
                            saved.get(
                                "annual_contract_fee"
                            )
                        )
                        if saved.get(
                            "annual_contract_fee"
                        )
                        is not None
                        else ""
                    ),
                    "contract_type": str(
                        saved.get("contract_type")
                        or ""
                    ),
                    "priority": str(
                        saved.get("priority")
                        or ""
                    ),
                    "contacts": [
                        contact_line(contact)
                        for contact in saved.get(
                            "contacts",
                            [],
                        )[:LIST_CONTACTS]
                    ],
                    "more_contacts": max(
                        len(saved.get("contacts", []))
                        - LIST_CONTACTS,
                        0,
                    ),
                    "notes": str(
                        saved.get("notes")
                        or ""
                    ),
                    "href": (
                        f"/clients/{saved['id']}"
                    ),
                },
            ]

            self._reset_new_client_form()

            self.current_page = 1
            self.add_client_open = False

            # In the chosen order (the API sorts by the decrypted name).
            return ClientsState.load_clients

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
            self.saving_client = False

    @rx.event
    async def load_clients(self):
        self.loading = True
        self.error_message = ""
        self.clients = []
        self.vendor_options = []
        self.new_client_vendors = []
        self.current_page = 1

        try:
            async with api_client(
                state=self,
            ) as client:
                clients_response = await client.get(
                    f"{API_BASE_URL}/api/clients/",
                    params={"sort": SORT_URL.get(self.sort_by, "name")},
                )

                vendors_response = await client.get(
                    f"{API_BASE_URL}/api/vendors/"
                )

                clients_response.raise_for_status()
                vendors_response.raise_for_status()

            data = clients_response.json()
            vendors_data = vendors_response.json()

            self.clients = [
                {
                    "id": int(item["id"]),
                    "name": str(
                        item.get("name")
                        or ""
                    ),
                    "contract_number": str(
                        item.get("contract_number")
                        or ""
                    ),
                    "technologies": [
                        str(name)
                        for name in item.get(
                            "technologies",
                            [],
                        )
                    ],
                    "contract_start": date_label(
                        item.get("contract_start")
                    ),
                    "contract_end": date_label(
                        item.get("contract_end")
                    ),
                    "annual_contract_fee": (
                        str(
                            item.get(
                                "annual_contract_fee"
                            )
                        )
                        if item.get(
                            "annual_contract_fee"
                        )
                        is not None
                        else ""
                    ),
                    "contract_type": str(
                        item.get("contract_type")
                        or ""
                    ),
                    "priority": str(
                        item.get("priority")
                        or ""
                    ),
                    "contacts": [
                        contact_line(contact)
                        for contact in item.get(
                            "contacts",
                            [],
                        )[:LIST_CONTACTS]
                    ],
                    "more_contacts": max(
                        len(item.get("contacts", []))
                        - LIST_CONTACTS,
                        0,
                    ),
                    "notes": str(
                        item.get("notes")
                        or ""
                    ),
                    "href": (
                        f"/clients/{item['id']}"
                    ),
                }
                for item in data
            ]
            
            self.vendor_options = [
                {
                    "id": int(item["id"]),
                    "name": str(item["name"]),
                }
                for item in vendors_data
            ]

            self.new_client_vendors = [
                {
                    "vendor_id": int(item["id"]),
                    "vendor_name": str(item["name"]),
                    "selected": False,
                    "analysis_enabled": False,
                    "remediation_enabled": False,
                    "remediation_notes": "",
                    "sla_remediation": "",
                }
                for item in vendors_data
            ]

        except (
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            self.error_message = str(exc)

        finally:
            self.loading = False

        # Opening the page (load_page): the page it was on.
        if self._restore_page:
            self.current_page = min(self._restore_page, self.total_pages)
            self._restore_page = 0
            return self._sync_url()
