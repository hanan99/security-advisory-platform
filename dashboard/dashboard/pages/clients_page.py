import reflex as rx

from ..components.date_field import date_field
from ..components.permissions import editable
from ..components.sidebar import sidebar
from ..components.unsaved import cancel_attrs, leave_attrs, unsaved_marker
from ..constants import CONTRACT_TYPES
from ..states.clients import SORT_CHOICES, ClientsState


def pagination_controls() -> rx.Component:
    return rx.hstack(
        rx.button(
            "<<",
            on_click=ClientsState.first_page,
            disabled=(
                ClientsState.current_page <= 1
            ),
            variant="soft",
        ),

        rx.button(
            "<",
            on_click=ClientsState.previous_page,
            disabled=(
                ClientsState.current_page <= 1
            ),
            variant="soft",
        ),

        rx.text(
            "Page ",
            ClientsState.current_page,
            " of ",
            ClientsState.total_pages,
            color="var(--gray-9)",
        ),

        rx.button(
            ">",
            on_click=ClientsState.next_page,
            disabled=(
                ClientsState.current_page
                >= ClientsState.total_pages
            ),
            variant="soft",
        ),

        rx.button(
            ">>",
            on_click=ClientsState.last_page,
            disabled=(
                ClientsState.current_page
                >= ClientsState.total_pages
            ),
            variant="soft",
        ),

        spacing="2",
        align="center",
    )

def client_row(
    client,
) -> rx.Component:
    return rx.table.row(
        rx.table.cell(
            rx.text(
                client["name"],
                weight="medium",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["contract_number"] != "",
                client["contract_number"],
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["technologies"].length() > 0,
                rx.text(
                    client["technologies"].join(", ")
                ),
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["contract_start"] != "",
                client["contract_start"],
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["contract_end"] != "",
                client["contract_end"],
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["annual_contract_fee"] != "",
                client["annual_contract_fee"],
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["contract_type"] != "",
                client["contract_type"],
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["priority"] != "",
                client["priority"],
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["contacts"].length() > 0,
                rx.vstack(
                    rx.foreach(
                        client["contacts"],
                        contact_line,
                    ),
                    rx.cond(
                        client["more_contacts"] > 0,
                        rx.text(
                            "+",
                            client["more_contacts"],
                            " more",
                            size="1",
                            color="var(--gray-9)",
                        ),
                        rx.fragment(),
                    ),
                    spacing="1",
                    align="start",
                ),
                "—",
            )
        ),

        rx.table.cell(
            rx.cond(
                client["notes"] != "",
                client["notes"],
                "—",
            )
        ),

        on_click=rx.redirect(
            client["href"]
        ),
        cursor="pointer",
        _hover={
            "background": "var(--gray-2)",
        },
    )

def contact_line(
    contact,
) -> rx.Component:
    """One contact of the Clients list: label, other details, badge."""
    return rx.hstack(
        rx.text(
            contact["label"],
            size="2",
        ),

        rx.cond(
            contact["details"] != "",
            rx.text(
                contact["details"],
                size="1",
                color="var(--gray-9)",
            ),
            rx.fragment(),
        ),

        rx.cond(
            contact["is_primary"],
            rx.badge(
                "Primary",
                color_scheme="green",
                size="1",
            ),
            rx.fragment(),
        ),

        spacing="2",
        align="center",
        wrap="wrap",
    )


def vendor_form_item(
    vendor,
) -> rx.Component:
    return rx.box(
        rx.vstack(
            rx.hstack(
                rx.text(
                    vendor["vendor_name"],
                    weight="bold",
                    size="3",
                ),

                rx.hstack(
                    rx.text(
                        "Include",
                        size="2",
                    ),

                    rx.switch(
                        checked=vendor["selected"],
                        on_change=lambda value: (
                            ClientsState
                            .set_new_vendor_selected(
                                vendor["vendor_id"],
                                value,
                            )
                        ),
                    ),

                    spacing="2",
                    align="center",
                ),

                justify="between",
                align="center",
                width="100%",
            ),

            rx.cond(
                vendor["selected"],

                rx.vstack(
                    rx.hstack(
                        rx.hstack(
                            rx.text(
                                "Analysis",
                                size="2",
                            ),

                            rx.switch(
                                checked=(
                                    vendor[
                                        "analysis_enabled"
                                    ]
                                ),
                                on_change=lambda value: (
                                    ClientsState
                                    .set_new_vendor_analysis(
                                        vendor[
                                            "vendor_id"
                                        ],
                                        value,
                                    )
                                ),
                            ),

                            spacing="2",
                            align="center",
                        ),

                        rx.hstack(
                            rx.text(
                                "Remediation",
                                size="2",
                            ),

                            rx.switch(
                                checked=(
                                    vendor[
                                        "remediation_enabled"
                                    ]
                                ),
                                on_change=lambda value: (
                                    ClientsState
                                    .set_new_vendor_remediation(
                                        vendor[
                                            "vendor_id"
                                        ],
                                        value,
                                    )
                                ),
                            ),

                            spacing="2",
                            align="center",
                        ),

                        spacing="5",
                        align="center",
                    ),

                    rx.grid(
                        rx.vstack(
                            rx.text(
                                "SLA remediation",
                                weight="medium",
                                size="2",
                            ),

                            rx.input(
                                placeholder=(
                                    "e.g. 48h only if "
                                    "CVSS > 9.0"
                                ),
                                value=(
                                    vendor[
                                        "sla_remediation"
                                    ]
                                ),
                                on_change=lambda value: (
                                    ClientsState
                                    .set_new_vendor_sla(
                                        vendor[
                                            "vendor_id"
                                        ],
                                        value,
                                    )
                                ),
                                width="100%",
                            ),

                            spacing="1",
                            width="100%",
                        ),

                        rx.vstack(
                            rx.text(
                                "Remediation notes",
                                weight="medium",
                                size="2",
                            ),

                            rx.input(
                                placeholder=(
                                    "e.g. Use service days"
                                ),
                                value=(
                                    vendor[
                                        "remediation_notes"
                                    ]
                                ),
                                on_change=lambda value: (
                                    ClientsState
                                    .set_new_vendor_remediation_notes(
                                        vendor[
                                            "vendor_id"
                                        ],
                                        value,
                                    )
                                ),
                                width="100%",
                            ),

                            spacing="1",
                            width="100%",
                        ),

                        columns="2",
                        spacing="4",
                        width="100%",
                    ),

                    spacing="3",
                    width="100%",
                ),

                rx.fragment(),
            ),

            spacing="3",
            width="100%",
        ),

        padding="14px",
        border="1px solid var(--gray-5)",
        border_radius="8px",
        width="100%",
    )


def contact_form_item(
    contact,
) -> rx.Component:
    return rx.box(
        rx.vstack(
            rx.hstack(
                rx.hstack(
                    rx.text(
                        "Contact",
                        weight="bold",
                        size="3",
                    ),

                    rx.cond(
                        contact["is_primary"],
                        rx.badge(
                            "Primary",
                            color_scheme="green",
                        ),
                        rx.fragment(),
                    ),

                    spacing="2",
                    align="center",
                ),

                rx.hstack(
                    rx.cond(
                        contact["is_primary"],
                        rx.button(
                            "Remove primary",
                            variant="soft",
                            color_scheme="gray",
                            on_click=(
                                ClientsState.clear_new_primary_contact
                            ),
                        ),
                        rx.button(
                            "Make primary",
                            variant="soft",
                            on_click=(
                                ClientsState.set_new_primary_contact(
                                    contact["contact_key"]
                                )
                            ),
                        ),
                    ),

                    rx.button(
                        "Remove",
                        variant="soft",
                        color_scheme="red",
                        on_click=(
                            ClientsState.remove_new_contact(
                                contact["contact_key"]
                            )
                        ),
                    ),

                    spacing="2",
                ),

                justify="between",
                align="center",
                width="100%",
            ),

            rx.grid(
                rx.vstack(
                    rx.text(
                        "Contact name",
                        weight="medium",
                    ),

                    rx.input(
                        placeholder="Contact name",
                        value=contact["name"],
                        on_change=lambda value: (
                            ClientsState
                            .set_new_client_contact_name(
                                contact["contact_key"],
                                value,
                            )
                        ),
                        width="100%",
                    ),

                    spacing="1",
                    width="100%",
                ),

                rx.vstack(
                    rx.text(
                        "Email",
                        weight="medium",
                    ),

                    rx.input(
                        placeholder="name@company.com",
                        type="email",
                        value=contact["email"],
                        on_change=lambda value: (
                            ClientsState
                            .set_new_client_contact_email(
                                contact["contact_key"],
                                value,
                            )
                        ),
                        width="100%",
                    ),

                    spacing="1",
                    width="100%",
                ),

                rx.vstack(
                    rx.text(
                        "Phone",
                        weight="medium",
                    ),

                    rx.input(
                        placeholder="+39 ...",
                        value=contact["phone"],
                        on_change=lambda value: (
                            ClientsState
                            .set_new_client_contact_phone(
                                contact["contact_key"],
                                value,
                            )
                        ),
                        width="100%",
                    ),

                    spacing="1",
                    width="100%",
                ),

                columns="3",
                spacing="4",
                width="100%",
            ),

            spacing="3",
            width="100%",
        ),

        padding="14px",
        border="1px solid var(--gray-5)",
        border_radius="8px",
        width="100%",
    )

    
def add_client_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            unsaved_marker(ClientsState.new_client_dirty),
            rx.vstack(
                rx.hstack(
                    rx.heading(
                        "Add client",
                        size="5",
                    ),

                    rx.button(
                        "×",
                        variant="ghost",
                        on_click=ClientsState.close_add_client,
                        # Closing: asks first, like Escape.
                        custom_attrs=leave_attrs(),
                    ),

                    justify="between",
                    align="center",
                    width="100%",
                ),

                rx.text(
                    "Customer information",
                    weight="bold",
                    size="3",
                ),

                rx.grid(
                    rx.vstack(
                        rx.text(
                            "Customer name *",
                            weight="medium",
                        ),
                        rx.input(
                            placeholder="Customer name",
                            value=ClientsState.new_client_name,
                            on_change=(
                                ClientsState.set_new_client_name
                            ),
                            width="100%",
                        ),
                        spacing="1",
                        width="100%",
                    ),

                    rx.vstack(
                        rx.text(
                            "Contract number",
                            weight="medium",
                        ),
                        rx.input(
                            placeholder="Contract number",
                            value=(
                                ClientsState
                                .new_contract_number
                            ),
                            on_change=(
                                ClientsState
                                .set_new_contract_number
                            ),
                            width="100%",
                        ),
                        spacing="1",
                        width="100%",
                    ),

                    rx.vstack(
                        rx.text(
                            "Contract type",
                            weight="medium",
                        ),

                        rx.select(
                            CONTRACT_TYPES,
                            placeholder="Select contract type",
                            value=ClientsState.new_contract_type,
                            on_change=ClientsState.set_new_contract_type,
                            width="100%",
                        ),

                        spacing="1",
                        width="100%",
                    ),

                    rx.vstack(
                        rx.text(
                            "Priority",
                            weight="medium",
                        ),

                        rx.select(
                            [
                                "High",
                                "Medium",
                                "Low",
                            ],
                            placeholder="Select priority",
                            value=ClientsState.new_priority,
                            on_change=ClientsState.set_new_priority,
                            width="100%",
                        ),

                        spacing="1",
                        width="100%",
                    ),

                    rx.vstack(
                        rx.text(
                            "Annual contract fee",
                            weight="medium",
                        ),
                        rx.input(
                            placeholder="e.g. 12000.00",
                            value=(
                                ClientsState
                                .new_annual_contract_fee
                            ),
                            on_change=(
                                ClientsState
                                .set_new_annual_contract_fee
                            ),
                            type="number",
                            width="100%",
                        ),
                        spacing="1",
                        width="100%",
                    ),

                    columns="3",
                    spacing="4",
                    width="100%",
                ),

                rx.grid(
                    rx.vstack(
                        rx.text(
                            "Contract start",
                            weight="medium",
                        ),
                        date_field(
                            ClientsState.new_contract_start,
                            ClientsState.set_new_contract_start,
                            label="Contract start",
                            width="100%",
                        ),
                        spacing="1",
                        width="100%",
                    ),

                    rx.vstack(
                        rx.text(
                            "Contract end",
                            weight="medium",
                        ),
                        date_field(
                            ClientsState.new_contract_end,
                            ClientsState.set_new_contract_end,
                            label="Contract end",
                            width="100%",
                        ),
                        spacing="1",
                        width="100%",
                    ),

                    columns="2",
                    spacing="4",
                    width="100%",
                ),

                rx.separator(
                    width="100%",
                ),


                rx.vstack(
                    rx.hstack(
                        rx.text(
                            "Customer contacts",
                            weight="bold",
                            size="3",
                        ),

                        rx.button(
                            "+ Add contact",
                            variant="soft",
                            on_click=ClientsState.add_new_contact,
                        ),

                        justify="between",
                        align="center",
                        width="100%",
                    ),

                    rx.text(
                        "Fill in at least one of name, email or phone.",
                        size="2",
                        color="var(--gray-9)",
                    ),

                    rx.vstack(
                        rx.foreach(
                            ClientsState.new_client_contacts,
                            contact_form_item,
                        ),

                        spacing="3",
                        width="100%",
                    ),

                    spacing="3",
                    width="100%",
                ),

                rx.separator(
                    width="100%",
                ),

                rx.vstack(
                    rx.text(
                        "Managed vendor services",
                        weight="bold",
                        size="3",
                    ),

                    rx.text(
                        (
                            "Select the vendors managed for this "
                            "customer and configure Analysis, "
                            "Remediation and SLA."
                        ),
                        size="2",
                        color="var(--gray-9)",
                    ),

                    rx.vstack(
                        rx.foreach(
                            ClientsState.new_client_vendors,
                            vendor_form_item,
                        ),

                        spacing="3",
                        width="100%",
                    ),

                    spacing="2",
                    width="100%",
                ),

                rx.vstack(
                    rx.text(
                        "Notes",
                        weight="medium",
                    ),

                    rx.text_area(
                        placeholder=(
                            "General notes about "
                            "the customer or contract..."
                        ),
                        value=ClientsState.new_client_notes,
                        on_change=(
                            ClientsState.set_new_client_notes
                        ),
                        width="100%",
                        min_height="110px",
                    ),

                    spacing="1",
                    width="100%",
                ),

                # Why Save was refused (name, a date that isn't one),
                # where the user is looking.
                rx.cond(
                    ClientsState.error_message != "",
                    rx.callout(
                        ClientsState.error_message,
                        icon="triangle_alert",
                        color_scheme="red",
                        width="100%",
                    ),
                    rx.fragment(),
                ),

                rx.hstack(
                    rx.button(
                        "Cancel",
                        variant="soft",
                        color_scheme="gray",
                        on_click=ClientsState.close_add_client,
                        custom_attrs=cancel_attrs(),
                    ),

                    # Save button will become active
                    # after we add the vendor section.
                    rx.button(
                        "Save client",
                        on_click=ClientsState.save_client,
                        loading=ClientsState.saving_client,
                    ),

                    justify="end",
                    spacing="3",
                    width="100%",
                ),

                spacing="4",
                width="100%",
            ),

            max_width="950px",
            width="95vw",
            max_height="90vh",
            overflow_y="auto",
        ),

        open=ClientsState.add_client_open,
    )
    
def clients_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.vstack(
                rx.hstack(
                    rx.box(
                        rx.heading(
                            "Clients",
                            size="7",
                        ),

                        rx.text(
                            (
                                "CVE customers, contracts and "
                                "managed vendor services."
                            ),
                            color="var(--gray-9)",
                        ),
                    ),

                    editable(
                        rx.button(
                            "+ Add client",
                            on_click=ClientsState.open_add_client,
                        ),
                    ),

                    justify="between",
                    align="center",
                    width="100%",
                ),

                rx.hstack(
                    rx.input(
                        placeholder=(
                            "Search clients or "
                            "contract numbers..."
                        ),
                        value=ClientsState.search_query,
                        on_change=(
                            ClientsState.set_search_query
                        ),
                        width="340px",
                    ),

                    rx.hstack(
                        rx.text(
                            "Sort by",
                            color="var(--gray-9)",
                        ),

                        rx.select(
                            SORT_CHOICES,
                            value=ClientsState.sort_by,
                            on_change=ClientsState.set_sort_by,
                            width="190px",
                        ),

                        spacing="2",
                        align="center",
                    ),

                    rx.hstack(
                        rx.text(
                            "Rows per page:",
                            color="var(--gray-9)",
                        ),

                        rx.select(
                            [
                                "25",
                                "50",
                                "100",
                            ],
                            value=(
                                ClientsState.page_size
                                .to_string()
                            ),
                            on_change=(
                                ClientsState.set_page_size
                            ),
                            width="90px",
                        ),

                        pagination_controls(),

                        spacing="3",
                        align="center",
                    ),

                    justify="between",
                    align="center",
                    width="100%",
                ),

                rx.cond(
                    ClientsState.error_message != "",
                    rx.callout(
                        ClientsState.error_message,
                        icon="triangle_alert",
                        color_scheme="red",
                        width="100%",
                    ),
                    rx.fragment(),
                ),

                rx.cond(
                    ClientsState.loading,
                    rx.center(
                        rx.spinner(),
                        width="100%",
                        padding="32px",
                    ),

                    rx.cond(
                        ClientsState.filtered_clients.length()
                        == 0,

                        rx.callout(
                            "No clients found.",
                            icon="info",
                        ),

                        rx.vstack(
                            rx.box(
                                rx.table.root(
                                    rx.table.header(
                                        rx.table.row(
                                            rx.table.column_header_cell(
                                                "Customer"
                                            ),
                                            rx.table.column_header_cell(
                                                "Contract"
                                            ),
                                            rx.table.column_header_cell(
                                                "Technologies"
                                            ),
                                            rx.table.column_header_cell(
                                                "Contract start"
                                            ),
                                            rx.table.column_header_cell(
                                                "Contract end"
                                            ),
                                            rx.table.column_header_cell(
                                                "Annual fee"
                                            ),
                                            rx.table.column_header_cell(
                                                "Contract type"
                                            ),
                                            rx.table.column_header_cell(
                                                "Priority"
                                            ),
                                            rx.table.column_header_cell(
                                                "Contacts"
                                            ),
                                            rx.table.column_header_cell(
                                                "Notes"
                                            ),
                                        )
                                    ),

                                    rx.table.body(
                                        rx.foreach(
                                            ClientsState.paginated_clients,
                                            client_row,
                                        )
                                    ),

                                    width="100%",
                                    min_width="1500px",
                                ),

                                width="100%",
                                overflow_x="auto",
                            ),

                            rx.center(
                                pagination_controls(),
                                width="100%",
                            ),

                            spacing="4",
                            width="100%",
                        ),
                    ),
                ),

                spacing="5",
                align="start",
                width="100%",
            ),

            class_name="app-content",
            padding="32px",
            box_sizing="border-box",
            min_height="100vh",
        ),
        add_client_dialog(),

        width="100%",
    )