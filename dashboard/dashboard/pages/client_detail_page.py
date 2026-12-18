import reflex as rx

from ..components.client_report import client_report_section
from ..components.back import back_link

from ..components.date_field import date_field
from ..components.list_box import list_card_header, scroll_table
from ..components.not_affected import affected_cell, row_opacity
from ..components.schedule_dialog import schedule_dialog
from ..components.time_dialog import confirm_updated_dialog, time_dialog
from ..components.version_note import version_note_dialog, version_note_icon
from ..components.sidebar import sidebar
from ..states.account import AccountState
from ..components.unsaved import leave_attrs, unsaved_marker
from ..constants import CLIENT_STATUS_LABELS, CONTRACT_TYPES
from ..states.client_detail import CVE_STATUS_FILTERS, ClientDetailState
from ..states.work import UsersState


def value_or_dash(value) -> rx.Component:
    return rx.cond(
        value != "",
        rx.text(value),
        rx.text(
            "—",
            color="var(--gray-10)",
        ),
    )


def info_item(
    label: str,
    value,
) -> rx.Component:
    return rx.vstack(
        rx.text(
            label,
            size="2",
            color="var(--gray-9)",
        ),
        value_or_dash(value),
        spacing="1",
        align="start",
    )


def contact_item(
    contact,
) -> rx.Component:
    """One contact as a row: name (else email or phone), email, phone,
    Primary badge."""
    return rx.table.row(
        rx.table.cell(
            rx.text(
                contact["label"],
                weight="bold",
            ),
        ),

        rx.table.cell(
            value_or_dash(contact["email"]),
        ),

        rx.table.cell(
            value_or_dash(contact["phone"]),
        ),

        rx.table.cell(
            rx.cond(
                contact["is_primary"],
                rx.badge(
                    "Primary",
                    color_scheme="green",
                ),
                rx.fragment(),
            ),
        ),
    )


def vendor_item(
    vendor,
) -> rx.Component:
    return rx.box(
        rx.vstack(
            rx.hstack(
                rx.text(
                    vendor["vendor_name"],
                    weight="bold",
                ),

                rx.hstack(
                    rx.badge(
                        rx.cond(
                            vendor[
                                "analysis_enabled"
                            ],
                            "Analysis",
                            "No analysis",
                        ),
                        color_scheme=rx.cond(
                            vendor[
                                "analysis_enabled"
                            ],
                            "green",
                            "gray",
                        ),
                    ),

                    rx.badge(
                        rx.cond(
                            vendor[
                                "remediation_enabled"
                            ],
                            "Remediation",
                            "No remediation",
                        ),
                        color_scheme=rx.cond(
                            vendor[
                                "remediation_enabled"
                            ],
                            "green",
                            "gray",
                        ),
                    ),

                    spacing="2",
                ),

                justify="between",
                align="center",
                width="100%",
            ),

            rx.cond(
                vendor["sla_remediation"] != "",
                rx.vstack(
                    rx.text(
                        "SLA remediation",
                        size="2",
                        color="var(--gray-9)",
                    ),
                    rx.text(
                        vendor["sla_remediation"],
                        size="2",
                    ),
                    spacing="1",
                    align="start",
                ),
                rx.fragment(),
            ),

            rx.cond(
                vendor["remediation_notes"] != "",
                rx.vstack(
                    rx.text(
                        "Remediation notes",
                        size="2",
                        color="var(--gray-9)",
                    ),
                    rx.text(
                        vendor[
                            "remediation_notes"
                        ],
                        size="2",
                    ),
                    spacing="1",
                    align="start",
                ),
                rx.fragment(),
            ),

            spacing="3",
            align="start",
            width="100%",
        ),

        padding="14px",
        border="1px solid var(--gray-5)",
        border_radius="8px",
        width="100%",
    )


def related_cve_row(
    cve,
) -> rx.Component:
    return rx.table.row(
        rx.table.cell(
            rx.text(
                cve["cve_id"],
                weight="medium",
                white_space="nowrap",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),

        rx.table.cell(
            rx.text(
                cve["vendor_name"]
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),

        rx.table.cell(
            rx.text(
                rx.cond(
                    cve["cvss"] != "",
                    cve["cvss"],
                    "—",
                )
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),

        rx.table.cell(
            rx.badge(
                rx.cond(
                    cve["severity"] != "",
                    cve["severity"],
                    "Unknown",
                ),
                variant="soft",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),

        # Do NOT redirect from these cells.
        # The analyst needs the checkbox and dropdown.
        rx.table.cell(
            affected_cell(
                cve["is_affected"],
                cve["not_affected"],
                cve["not_affected_note"],
                on_affected=lambda value: (
                    ClientDetailState
                    .update_client_cve_affected(
                        cve["advisory_db_id"],
                        cve["cve_id"],
                        value,
                    )
                ),
                on_not_affected=lambda value: (
                    ClientDetailState
                    .update_client_cve_not_affected(
                        cve["advisory_db_id"],
                        cve["cve_id"],
                        value,
                    )
                ),
                note_icon=version_note_icon(
                    cve["version_note"],
                    ClientDetailState.client_number,
                    cve["advisory_db_id"],
                    cve["cve_id"],
                    "client",
                ),
            )
        ),

        # Only an affected client has a status.
        rx.table.cell(
            rx.select(
                list(
                    CLIENT_STATUS_LABELS.values()
                ),
                value=(
                    cve["client_status"]
                ),
                placeholder="No status",
                on_change=lambda value: (
                    ClientDetailState
                    .update_client_cve_status(
                        cve["advisory_db_id"],
                        cve["cve_id"],
                        value,
                    )
                ),
                disabled=rx.cond(
                    cve["is_affected"],
                    AccountState.read_only,
                    True,
                ),
                width="180px",
            )
        ),

        rx.table.cell(
            rx.text(
                rx.cond(
                    cve["published_at"] != "",
                    cve["published_at"],
                    "—",
                ),
                white_space="nowrap",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),
        rx.table.cell(
            rx.text(
                rx.cond(
                    cve["updated_at"] != "",
                    cve["updated_at"],
                    "—",
                ),
                white_space="nowrap",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),
        rx.table.cell(
            rx.text(
                rx.cond(
                    cve["last_change"] != "",
                    cve["last_change"],
                    "—",
                ),
                white_space="nowrap",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),
        rx.table.cell(
            rx.text(
                rx.cond(
                    cve["review_assignee"] != "",
                    cve["review_assignee"],
                    "—",
                ),
                white_space="nowrap",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),
        rx.table.cell(
            rx.text(
                rx.cond(
                    cve["update_assignee"] != "",
                    cve["update_assignee"],
                    "—",
                ),
                white_space="nowrap",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
        ),

        rx.table.cell(
            rx.vstack(
                rx.text(
                    cve[
                        "advisory_reference"
                    ],
                    weight="medium",
                ),

                rx.text(
                    cve[
                        "advisory_title"
                    ],
                    size="1",
                    color="var(--gray-9)",
                ),

                spacing="1",
                align="start",
            ),
            on_click=rx.redirect(
                cve["href"]
            ),
            cursor="pointer",
            custom_attrs=leave_attrs(),
            # Room for the title, so rows stay short; the table
            # scrolls sideways instead.
            min_width="280px",
        ),
        # Not affected rows: last (the API's order) and lighter.
        opacity=row_opacity(cve["not_affected"]),
    )

def edit_contact_item(
    contact,
) -> rx.Component:
    return rx.box(
        rx.vstack(
            rx.hstack(
                rx.hstack(
                    rx.text(
                        "Contact",
                        weight="bold",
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
                                ClientDetailState
                                .clear_edit_primary_contact
                            ),
                        ),
                        rx.button(
                            "Make primary",
                            variant="soft",
                            on_click=(
                                ClientDetailState
                                .set_edit_primary_contact(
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
                            ClientDetailState
                            .remove_edit_contact(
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
                        value=contact["name"],
                        placeholder="Contact name",
                        on_change=lambda value: (
                            ClientDetailState
                            .set_edit_contact_name(
                                contact[
                                    "contact_key"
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
                        "Email",
                        weight="medium",
                    ),

                    rx.input(
                        value=contact["email"],
                        placeholder="name@company.com",
                        type="email",
                        on_change=lambda value: (
                            ClientDetailState
                            .set_edit_contact_email(
                                contact[
                                    "contact_key"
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
                        "Phone",
                        weight="medium",
                    ),

                    rx.input(
                        value=contact["phone"],
                        placeholder="+39 ...",
                        on_change=lambda value: (
                            ClientDetailState
                            .set_edit_contact_phone(
                                contact[
                                    "contact_key"
                                ],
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


def edit_vendor_item(
    vendor,
) -> rx.Component:
    return rx.box(
        rx.vstack(
            rx.hstack(
                rx.text(
                    vendor["vendor_name"],
                    weight="bold",
                ),

                rx.hstack(
                    rx.text(
                        "Include",
                        size="2",
                    ),

                    rx.switch(
                        checked=vendor["selected"],
                        on_change=lambda value: (
                            ClientDetailState
                            .set_edit_vendor_selected(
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
                                    ClientDetailState
                                    .set_edit_vendor_analysis(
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
                                    ClientDetailState
                                    .set_edit_vendor_remediation(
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
                                value=(
                                    vendor[
                                        "sla_remediation"
                                    ]
                                ),
                                placeholder=(
                                    "e.g. 48h only if "
                                    "CVSS > 9.0"
                                ),
                                on_change=lambda value: (
                                    ClientDetailState
                                    .set_edit_vendor_sla(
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
                                value=(
                                    vendor[
                                        "remediation_notes"
                                    ]
                                ),
                                placeholder=(
                                    "e.g. Use service days"
                                ),
                                on_change=lambda value: (
                                    ClientDetailState
                                    .set_edit_vendor_notes(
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


def display_client_information() -> rx.Component:
    return rx.vstack(
        rx.text(
            "Contract information",
            weight="bold",
            size="4",
        ),

        rx.grid(
            info_item(
                "Customer name",
                ClientDetailState.name,
            ),
            info_item(
                "Contract number",
                ClientDetailState.contract_number,
            ),
            info_item(
                "Annual contract fee",
                ClientDetailState.annual_contract_fee,
            ),
            info_item(
                "Contract type",
                ClientDetailState.contract_type,
            ),
            info_item(
                "Priority",
                ClientDetailState.priority,
            ),
            info_item(
                "Contract start",
                ClientDetailState.contract_start_label,
            ),
            info_item(
                "Contract end",
                ClientDetailState.contract_end_label,
            ),

            columns="3",
            spacing="5",
            width="100%",
        ),

        spacing="4",
        align="start",
        width="100%",
    )

def edit_client_information() -> rx.Component:
    return rx.vstack(
        unsaved_marker(ClientDetailState.edit_dirty),
        rx.text(
            "Edit client",
            weight="bold",
            size="4",
        ),

        rx.grid(
            rx.vstack(
                rx.text(
                    "Customer name *",
                    weight="medium",
                ),
                rx.input(
                    value=ClientDetailState.edit_name,
                    on_change=(
                        ClientDetailState
                        .set_edit_name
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
                    value=(
                        ClientDetailState
                        .edit_contract_number
                    ),
                    on_change=(
                        ClientDetailState
                        .set_edit_contract_number
                    ),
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
                    type="number",
                    value=(
                        ClientDetailState
                        .edit_annual_contract_fee
                    ),
                    on_change=(
                        ClientDetailState
                        .set_edit_annual_contract_fee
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
                    value=(
                        ClientDetailState
                        .edit_contract_type
                    ),
                    on_change=(
                        ClientDetailState
                        .set_edit_contract_type
                    ),
                    placeholder=(
                        "Select contract type"
                    ),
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
                    value=(
                        ClientDetailState
                        .edit_priority
                    ),
                    on_change=(
                        ClientDetailState
                        .set_edit_priority
                    ),
                    placeholder="Select priority",
                    width="100%",
                ),
                spacing="1",
                width="100%",
            ),

            rx.vstack(
                rx.text(
                    "Contract start",
                    weight="medium",
                ),
                date_field(
                    ClientDetailState.edit_contract_start,
                    ClientDetailState.set_edit_contract_start,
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
                    ClientDetailState.edit_contract_end,
                    ClientDetailState.set_edit_contract_end,
                    label="Contract end",
                    width="100%",
                ),
                spacing="1",
                width="100%",
            ),

            columns="3",
            spacing="4",
            width="100%",
        ),

        rx.separator(
            width="100%",
        ),

        rx.vstack(
            rx.hstack(
                rx.text(
                    "Contacts",
                    weight="bold",
                    size="4",
                ),

                rx.button(
                    "+ Add contact",
                    variant="soft",
                    on_click=(
                        ClientDetailState
                        .add_edit_contact
                    ),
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

            rx.cond(
                ClientDetailState.edit_contacts.length()
                > 0,

                rx.vstack(
                    rx.foreach(
                        ClientDetailState
                        .edit_contacts,
                        edit_contact_item,
                    ),

                    spacing="3",
                    width="100%",
                ),

                rx.text(
                    (
                        "No contacts. Click "
                        "\"+ Add contact\" to add one."
                    ),
                    color="var(--gray-9)",
                ),
            ),

            spacing="3",
            width="100%",
        ),

        rx.separator(
            width="100%",
        ),

        rx.vstack(
            rx.text(
                "Managed technologies",
                weight="bold",
                size="4",
            ),

            rx.text(
                (
                    "Select technologies and configure "
                    "Analysis, Remediation and SLA."
                ),
                size="2",
                color="var(--gray-9)",
            ),

            rx.vstack(
                rx.foreach(
                    ClientDetailState.edit_vendors,
                    edit_vendor_item,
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
                "Notes",
                weight="medium",
            ),

            rx.text_area(
                value=ClientDetailState.edit_notes,
                on_change=(
                    ClientDetailState
                    .set_edit_notes
                ),
                min_height="120px",
                width="100%",
            ),

            spacing="1",
            width="100%",
        ),

        rx.hstack(
            rx.button(
                "Cancel",
                variant="soft",
                color_scheme="gray",
                on_click=(
                    ClientDetailState.cancel_edit
                ),
            ),

            rx.button(
                "Save changes",
                on_click=(
                    ClientDetailState
                    .open_save_confirmation
                ),
            ),

            justify="end",
            spacing="3",
            width="100%",
        ),

        spacing="4",
        align="start",
        width="100%",
    )

def save_confirmation_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            rx.vstack(
                rx.heading(
                    "Save changes?",
                    size="5",
                ),

                rx.text(
                    (
                        "Are you sure you want to save "
                        "these changes to this client?"
                    )
                ),

                rx.hstack(
                    rx.button(
                        "Cancel",
                        variant="soft",
                        color_scheme="gray",
                        on_click=(
                            ClientDetailState
                            .close_save_confirmation
                        ),
                    ),

                    rx.button(
                        "Yes, save changes",
                        on_click=(
                            ClientDetailState.save_changes
                        ),
                        loading=(
                            ClientDetailState.saving
                        ),
                    ),

                    justify="end",
                    spacing="3",
                    width="100%",
                ),

                spacing="4",
                width="100%",
            ),

            max_width="500px",
        ),

        open=(
            ClientDetailState
            .save_confirm_open
        ),
    )


def delete_confirmation_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            rx.vstack(
                rx.heading(
                    "Delete client?",
                    size="5",
                ),

                rx.callout(
                    (
                        "This will permanently delete "
                        "the client and its associated "
                        "contacts and vendor assignments."
                    ),
                    icon="triangle_alert",
                    color_scheme="red",
                    width="100%",
                ),

                rx.text(
                    (
                        "Are you sure you want to "
                        "delete this client?"
                    )
                ),

                rx.hstack(
                    rx.button(
                        "Cancel",
                        variant="soft",
                        color_scheme="gray",
                        on_click=(
                            ClientDetailState
                            .close_delete_confirmation
                        ),
                    ),

                    rx.button(
                        "Yes, delete client",
                        color_scheme="red",
                        on_click=(
                            ClientDetailState
                            .delete_client
                        ),
                        loading=(
                            ClientDetailState.deleting
                        ),
                    ),

                    justify="end",
                    spacing="3",
                    width="100%",
                ),

                spacing="4",
                width="100%",
            ),

            max_width="520px",
        ),

        open=(
            ClientDetailState
            .delete_confirm_open
        ),
    )


def _menu_title(text: str) -> rx.Component:
    return rx.text(
        text,
        size="1",
        weight="medium",
        color="var(--gray-10)",
    )


def _sort_option(column: str, order: str, label: str, icon: str) -> rx.Component:
    current = (
        (ClientDetailState.cve_sort == column)
        & (ClientDetailState.cve_order == order)
    )
    return rx.button(
        rx.icon(icon, size=14),
        label,
        on_click=ClientDetailState.set_cve_sort(column, order),
        variant=rx.cond(current, "soft", "ghost"),
        color_scheme=rx.cond(current, "indigo", "gray"),
        size="1",
        width="100%",
        justify_content="flex-start",
    )


def _checklist(options, selected, on_toggle, label=lambda value: value) -> rx.Component:
    return rx.vstack(
        rx.foreach(
            options,
            lambda value: rx.checkbox(
                label(value),
                checked=selected.contains(value),
                on_change=lambda checked: on_toggle(value, checked),
                size="1",
            ),
        ),
        spacing="2",
        align="start",
        max_height="240px",
        overflow_y="auto",
        width="100%",
    )


def status_filter() -> rx.Component:
    return rx.vstack(
        *[
            rx.checkbox(
                label,
                checked=ClientDetailState.cve_statuses.contains(value),
                on_change=lambda checked, value=value: (
                    ClientDetailState.toggle_cve_status(value, checked)
                ),
                size="1",
            )
            for value, label in CVE_STATUS_FILTERS.items()
        ],
        spacing="2",
        align="start",
    )


def affected_filter() -> rx.Component:
    return rx.radio(
        ["Any", "Yes", "No"],
        value=rx.match(
            ClientDetailState.cve_affected,
            ("yes", "Yes"),
            ("no", "No"),
            "Any",
        ),
        on_change=ClientDetailState.set_cve_affected,
        direction="row",
        size="1",
    )


def vendor_filter() -> rx.Component:
    return _checklist(
        ClientDetailState.cve_vendor_options,
        ClientDetailState.cve_vendors,
        ClientDetailState.toggle_cve_vendor,
    )


def severity_filter() -> rx.Component:
    return _checklist(
        ClientDetailState.cve_severity_options,
        ClientDetailState.cve_severities,
        ClientDetailState.toggle_cve_severity,
        label=lambda value: rx.cond(value == "UNKNOWN", "Unknown", value),
    )


def cvss_filter() -> rx.Component:
    return rx.input(
        value=ClientDetailState.cve_min_cvss,
        on_change=ClientDetailState.set_cve_min_cvss,
        debounce_timeout=400,
        type="number",
        min=0,
        max=10,
        step=0.1,
        placeholder="Minimum, e.g. 7.0",
        size="1",
        width="100%",
        aria_label="Minimum CVSS",
    )


def date_filter(column: str) -> rx.Component:
    def field(label: str, value, on_change) -> rx.Component:
        return rx.hstack(
            rx.text(label, size="1", width="36px"),
            date_field(value, on_change, label=label, size="1", width="140px"),
            align="center",
        )

    return rx.vstack(
        field(
            "From",
            ClientDetailState.cve_dates_from[column],
            lambda value: ClientDetailState.set_cve_date_from(column, value),
        ),
        field(
            "To",
            ClientDetailState.cve_dates_to[column],
            lambda value: ClientDetailState.set_cve_date_to(column, value),
        ),
        spacing="2",
        align="start",
    )


def assignee_filter(stage: str) -> rx.Component:
    return rx.select.root(
        rx.select.trigger(
            width="100%",
            aria_label="Assigned",
        ),
        rx.select.content(
            rx.select.item("Anyone", value="anyone"),
            rx.select.item("Unassigned", value="unassigned"),
            rx.foreach(
                UsersState.users,
                lambda user: rx.select.item(user["name"], value=user["id"]),
            ),
        ),
        value=rx.cond(
            ClientDetailState.cve_assignees[stage] != "",
            ClientDetailState.cve_assignees[stage],
            "anyone",
        ),
        on_change=lambda value: ClientDetailState.set_cve_assignee(stage, value),
        size="1",
    )


def cve_column_header(
    label: str,
    column: str,
    filter_menu: rx.Component | None = None,
) -> rx.Component:
    """A column header that opens its menu: sort both ways and, for most
    columns, a filter. The sorted column shows its arrow; a filtered one
    is highlighted with a funnel."""
    sorted_here = ClientDetailState.cve_sort == column
    filtered = ClientDetailState.cve_active_filters.contains(column)

    return rx.popover.root(
        rx.popover.trigger(
            rx.button(
                label,
                rx.cond(
                    sorted_here,
                    rx.cond(
                        ClientDetailState.cve_order == "asc",
                        rx.icon("arrow-up", size=13),
                        rx.icon("arrow-down", size=13),
                    ),
                    rx.fragment(),
                ),
                rx.cond(
                    filtered,
                    rx.icon("funnel", size=13),
                    rx.fragment(),
                ),
                rx.icon("chevron-down", size=12, color="var(--gray-9)"),
                variant=rx.cond(filtered, "soft", "ghost"),
                color_scheme=rx.cond(filtered, "indigo", "gray"),
                size="1",
                font_weight="bold",
                white_space="nowrap",
                aria_label=f"{label}: sort and filter",
            ),
        ),
        rx.popover.content(
            rx.vstack(
                _menu_title("Sort"),
                _sort_option(column, "asc", "Ascending", "arrow-up"),
                _sort_option(column, "desc", "Descending", "arrow-down"),
                *(
                    (
                        rx.separator(size="4"),
                        _menu_title("Filter"),
                        filter_menu,
                    )
                    if filter_menu is not None
                    else ()
                ),
                spacing="2",
                align="start",
                width="100%",
            ),
            width="220px",
            max_height="min(440px, 70vh)",
            overflow_y="auto",
        ),
    )


def related_cves_pager() -> rx.Component:
    return rx.cond(
        ClientDetailState.cve_total_pages > 1,
        rx.hstack(
            rx.icon_button(
                rx.icon("chevron-left", size=16),
                on_click=ClientDetailState.go_cve_page(ClientDetailState.cve_page - 1),
                disabled=ClientDetailState.cve_page <= 1,
                variant="soft",
                size="1",
                aria_label="Previous page",
            ),
            rx.text(
                "Page ", ClientDetailState.cve_page, " of ", ClientDetailState.cve_total_pages,
                size="2",
                color="var(--gray-10)",
            ),
            rx.icon_button(
                rx.icon("chevron-right", size=16),
                on_click=ClientDetailState.go_cve_page(ClientDetailState.cve_page + 1),
                disabled=ClientDetailState.cve_page >= ClientDetailState.cve_total_pages,
                variant="soft",
                size="1",
                aria_label="Next page",
            ),
            align="center",
            spacing="3",
        ),
        rx.fragment(),
    )


def related_cves_card() -> rx.Component:
    """All the client's related CVEs, newest first, in the shared list
    box; the column headers sort and filter (in the API, over all of
    them, so the list, the count and the pages agree)."""
    return rx.box(
        rx.vstack(
            list_card_header(
                "Recent related CVEs",
                ClientDetailState.cve_count_label,
                ClientDetailState.has_more_cves,
                ClientDetailState.cves_expanded,
                ClientDetailState.toggle_cves_expanded,
            ),

            rx.cond(
                ClientDetailState.cve_view_changed,
                rx.link(
                    "Clear filters",
                    on_click=ClientDetailState.clear_cve_filters,
                    size="2",
                    cursor="pointer",
                ),
                rx.fragment(),
            ),

            rx.cond(
                ClientDetailState.related_cves.length() > 0,

                # A fixed height only when rows are hidden, so a short
                # list doesn't leave an empty box.
                scroll_table(
                    [
                        cve_column_header("CVE", "cve"),
                        cve_column_header("Vendor", "vendor", vendor_filter()),
                        cve_column_header("CVSS", "cvss", cvss_filter()),
                        cve_column_header("Severity", "severity", severity_filter()),
                        cve_column_header("Affected", "affected", affected_filter()),
                        cve_column_header("Client status", "status", status_filter()),
                        cve_column_header("Published", "published", date_filter("published")),
                        cve_column_header("Updated", "updated", date_filter("updated")),
                        cve_column_header("Last change", "last_change", date_filter("last_change")),
                        cve_column_header("Review", "review", assignee_filter("review")),
                        cve_column_header("Scheduled", "update", assignee_filter("update")),
                        cve_column_header("Advisory", "advisory"),
                    ],
                    rx.foreach(
                        ClientDetailState.related_cves,
                        related_cve_row,
                    ),
                    scroll=(
                        ClientDetailState.has_more_cves
                        & ~ClientDetailState.cves_expanded
                    ),
                ),

                rx.text(
                    rx.cond(
                        ClientDetailState.cve_active_filters.length() > 0,
                        "No related CVEs match these filters.",
                        (
                            "No related CVEs found "
                            "for this client's "
                            "managed technologies."
                        ),
                    ),
                    color="var(--gray-9)",
                ),
            ),

            related_cves_pager(),

            spacing="3",
            align="start",
            width="100%",
        ),

        padding="20px",
        border="1px solid var(--gray-5)",
        border_radius="10px",
        width="100%",
        min_width="0",
    )


def client_detail_content() -> rx.Component:
    return rx.vstack(
        rx.hstack(
            rx.vstack(
                back_link(),

                rx.heading(
                    ClientDetailState.name,
                    size="7",
                ),

                align="start",
                spacing="2",
            ),

            rx.cond(
                ClientDetailState.edit_mode | AccountState.read_only,

                rx.fragment(),

                rx.hstack(
                    rx.button(
                        "Edit client",
                        variant="soft",
                        on_click=(
                            ClientDetailState
                            .start_edit
                        ),
                    ),

                    rx.button(
                        "Delete client",
                        color_scheme="red",
                        variant="soft",
                        on_click=(
                            ClientDetailState
                            .open_delete_confirmation
                        ),
                    ),

                    spacing="3",
                ),
            ),

            justify="between",
            align="start",
            width="100%",
        ),

        rx.cond(
            ClientDetailState.error_message != "",
            rx.callout(
                ClientDetailState.error_message,
                icon="triangle_alert",
                color_scheme="red",
                width="100%",
            ),
            rx.fragment(),
        ),

        rx.box(
            rx.cond(
                ClientDetailState.edit_mode,
                edit_client_information(),
                display_client_information(),
            ),

            padding="20px",
            border="1px solid var(--gray-5)",
            border_radius="10px",
            width="100%",
        ),

        rx.box(
            rx.vstack(
                rx.text(
                    "Contacts",
                    weight="bold",
                    size="4",
                ),

                rx.cond(
                    ClientDetailState.contacts.length()
                    > 0,

                    rx.table.root(
                        rx.table.header(
                            rx.table.row(
                                rx.table.column_header_cell("Name"),
                                rx.table.column_header_cell("Email"),
                                rx.table.column_header_cell("Phone"),
                                rx.table.column_header_cell(""),
                            )
                        ),
                        rx.table.body(
                            rx.foreach(
                                ClientDetailState.contacts,
                                contact_item,
                            )
                        ),
                        width="100%",
                    ),

                    rx.text(
                        "No contacts.",
                        color="var(--gray-9)",
                    ),
                ),

                spacing="4",
                align="start",
                width="100%",
            ),

            padding="20px",
            border="1px solid var(--gray-5)",
            border_radius="10px",
            width="100%",
        ),

        rx.box(
            rx.vstack(
                rx.text(
                    "Managed technologies",
                    weight="bold",
                    size="4",
                ),

                rx.cond(
                    ClientDetailState.vendors.length()
                    > 0,

                    rx.vstack(
                        rx.foreach(
                            ClientDetailState.vendors,
                            vendor_item,
                        ),
                        spacing="3",
                        width="100%",
                    ),

                    rx.text(
                        "No managed technologies.",
                        color="var(--gray-9)",
                    ),
                ),

                spacing="4",
                align="start",
                width="100%",
            ),

            padding="20px",
            border="1px solid var(--gray-5)",
            border_radius="10px",
            width="100%",
        ),

        rx.box(
            rx.vstack(
                rx.text(
                    "Notes",
                    weight="bold",
                    size="4",
                ),

                value_or_dash(
                    ClientDetailState.notes
                ),

                spacing="3",
                align="start",
            ),

            padding="20px",
            border="1px solid var(--gray-5)",
            border_radius="10px",
            width="100%",
        ),

        # The report for this client (collapsed), before the related CVEs.
        client_report_section(),

        related_cves_card(),

        spacing="5",
        align="start",
        width="100%",
    )


def client_detail_page() -> rx.Component:
    return rx.box(
        sidebar(),

        rx.box(
            rx.cond(
                ClientDetailState.loading,

                rx.center(
                    rx.spinner(),
                    width="100%",
                    padding="60px",
                ),

                rx.cond(
                    ClientDetailState.not_found,

                    rx.vstack(
                        rx.heading(
                            "Client not found",
                            size="6",
                        ),

                        back_link(),

                        spacing="4",
                        align="start",
                    ),

                    client_detail_content(),
                ),
            ),

            class_name="app-content",
            padding="32px",
            box_sizing="border-box",
            min_height="100vh",
        ),

        save_confirmation_dialog(),
        delete_confirmation_dialog(),
        schedule_dialog(),
        time_dialog(),
        confirm_updated_dialog(),
        version_note_dialog(),

        width="100%",
    )