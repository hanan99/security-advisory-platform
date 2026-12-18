from typing import TypedDict



class SavedSearchListItem(TypedDict):
    id: int
    name: str
    created_by: str
    summary: str
    href: str


class AdvisoryListItem(TypedDict):
    id: int
    vendor: str
    advisory_id: str
    title: str
    cves: str
    cvss: str
    severity: str
    status: str
    published_date: str
    updated_date: str
    href: str


class AdvisoriesPageItem(AdvisoryListItem):
    # With "Detected today": when our system detected today's change,
    # "13-10-2026 07:32"; empty otherwise.
    detected: str


class ReviewQueueItem(AdvisoryListItem):
    # The first CVEs shown in the table; the rest as "+N more".
    cve_preview: list[str]
    cves_more: int


class ReviewQueueClientItem(ReviewQueueItem):
    # ReviewQueueItem's keys, plus the client and who works on it.
    client_id: int
    client_name: str
    client_status: str
    review_id: str
    review_name: str
    review_note: str
    update_id: str
    update_name: str
    update_note: str
    # Patch scheduling (trial): planned date ("" = none) and overdue.
    planned_label: str
    planned_overdue: bool


class ClientOption(TypedDict):
    # id as text: the select's item values are strings.
    id: str
    name: str


class ProductSearchResult(TypedDict):
    id: int
    product: str
    vendor: str
    href: str


class AdvisoryDetailProduct(TypedDict):
    product_id: int
    product: str
    monitored: bool
    # Effective values (the analyst's where set, else the vendor's), for
    # display.
    affected_versions: str
    not_affected_versions: str
    remediation: str
    status: str
    status_label: str
    # "vendor", "edited" or "added"; "edited by <user>, <date>" or "".
    source: str
    change_note: str
    has_override: bool
    # Which fields an analyst set, and the vendor's value for each (the
    # hover text).
    status_edited: bool
    affected_edited: bool
    not_affected_edited: bool
    remediation_edited: bool
    vendor_status: str
    vendor_affected: str
    vendor_not_affected: str
    vendor_remediation: str
    # The effective values as the edit form takes them.
    status_value: str
    affected_lines: str
    not_affected_lines: str
    remediation_value: str


class AdvisoryHiddenProduct(TypedDict):
    product_id: int
    product: str
    change_note: str


class AdvisoryProductOption(TypedDict):
    product_id: int
    product: str


class AdvisoryNoteItem(TypedDict):
    id: int
    text: str
    created_by: str
    created_at: str
    updated_at: str


class VendorProduct(TypedDict):
    id: int
    name: str
    monitored: bool

class ProductListItem(TypedDict):
    id: int
    # The vendor's display name (constants.VENDORS) and its page; href ""
    # for a vendor without one.
    vendor: str
    vendor_href: str
    product: str
    monitored: bool
    # Added by the monthly product sync: "new" = by its latest run;
    # added_label "Vendor list" / the advisory's ID, added_href its page.
    new: bool
    added_label: str
    added_href: str
    added_date: str

class ClientContactLine(TypedDict):
    label: str
    details: str
    is_primary: bool


class ClientListItem(TypedDict):
    id: int
    name: str
    contract_number: str
    technologies: list[str]
    contract_start: str
    contract_end: str
    annual_contract_fee: str
    contract_type: str
    priority: str
    # The first LIST_CONTACTS contacts (primary first); the rest counted.
    contacts: list[ClientContactLine]
    more_contacts: int
    notes: str
    href: str


class VendorOption(TypedDict):
    id: int
    name: str


class ClientVendorFormItem(TypedDict):
    vendor_id: int
    vendor_name: str
    selected: bool
    analysis_enabled: bool
    remediation_enabled: bool
    remediation_notes: str
    sla_remediation: str


class ClientContactFormItem(TypedDict):
    contact_key: int
    name: str
    email: str
    phone: str
    is_primary: bool

class ClientContactItem(TypedDict):
    id: int
    # The name, else the email, else the phone.
    label: str
    name: str
    email: str
    phone: str
    is_primary: bool


class ClientVendorDetailItem(TypedDict):
    vendor_id: int
    vendor_name: str
    analysis_enabled: bool
    remediation_enabled: bool
    remediation_notes: str
    sla_remediation: str

class ClientContactEditItem(TypedDict):
    contact_key: int
    id: int
    name: str
    email: str
    phone: str
    is_primary: bool


class ClientVendorEditItem(TypedDict):
    vendor_id: int
    vendor_name: str
    selected: bool
    analysis_enabled: bool
    remediation_enabled: bool
    remediation_notes: str
    sla_remediation: str

class VendorClientItem(TypedDict):
    client_id: int
    client_name: str
    analysis_enabled: bool
    remediation_enabled: bool
    sla_remediation: str
    remediation_notes: str
    href: str

    
class ClientCVEItem(TypedDict):
    cve_id: str
    advisory_db_id: int
    advisory_reference: str
    advisory_title: str
    vendor_name: str
    cvss: str
    severity: str
    published_at: str
    analysis_enabled: bool
    remediation_enabled: bool

    updated_at: str
    # Latest of the status change and the two assignments.
    last_change: str
    is_affected: bool
    # Label; empty when not affected (no status).
    client_status: str
    reviewed_at: str
    # Marked Not affected (checked); its "by Marco, 27-10-2026".
    not_affected: bool
    not_affected_note: str
    # The note's hover text, its first ~60 characters ("" = none, or not Affected).
    version_note: str
    # The advisory's work for this client; empty: unassigned.
    review_assignee: str
    update_assignee: str

    href: str


class AdvisoryClientImpactItem(TypedDict):
    cve_id: str

    client_id: int
    client_name: str
    client_href: str

    analysis_enabled: bool
    remediation_enabled: bool

    is_affected: bool
    status: str
    reviewed_at: str
    # Marked Not affected (checked); its "by Marco, 27-10-2026".
    not_affected: bool
    not_affected_note: str
    # The note's hover text, its first ~60 characters ("" = none, or not Affected).
    version_note: str

    # Who works on it, per stage (states/work.py stage_fields): the
    # assignee's id as text ("none" = unassigned), name, "by X, 12-10-2026".
    review_id: str
    review_name: str
    review_note: str
    update_id: str
    update_name: str
    update_note: str

    # Patch scheduling (trial), per client for the whole advisory: the
    # item is Scheduled now; its planned date ("" = none) and overdue.
    item_scheduled: bool
    planned_label: str
    planned_overdue: bool

    # The client's one remediation time on this advisory, shown on its
    # first CVE row: "1h 20m" ("" = none recorded), the minutes (to
    # pre-fill the pencil), "recorded earlier" when no CVE is Updated any
    # more (Analysis only clients: "Analysis only: no remediation time"),
    # and whether the pencil is offered (an Updated CVE or a time; Analysis
    # only: the Done on).
    time_label: str
    time_minutes: int
    time_note: str
    time_editable: bool
    time_analysis_only: bool


class TimeBreakdownItem(TypedDict):
    """One line of the advisory page's "Time spent" hover: the advisory
    work or a client (its one remediation time). is_cve: always False now
    (no per-CVE lines since one time per client + advisory)."""
    client_name: str
    label: str
    recorded_by: str
    recorded_at: str
    note: str
    is_cve: bool


class UserOption(TypedDict):
    # id as text: the select's item values are strings.
    id: str
    name: str


class CveNoteChip(TypedDict):
    """A Workflow / My Workspace item's CVE marked Affected: its version
    note's hover text ("" = none yet)."""
    cve_id: str
    summary: str


class CveNoteRow(TypedDict):
    """One CVE of a Workflow / My Workspace item, shown once: its id and,
    when it's marked Affected, its note icon (noted) and the note's
    hover text ("" = none yet)."""
    cve_id: str
    noted: bool
    summary: str


class WorkItem(TypedDict):
    """A Workflow / My Workspace row, ready to show."""
    key: str
    advisory_id: int
    client_id: int
    vendor_advisory_id: str
    title: str
    advisory_href: str
    vendor: str
    cves: str
    client_name: str
    status: str
    status_label: str
    # "review" / "update" (stored values) and "Review" / "Scheduled".
    stage: str
    stage_label: str
    review_id: str
    review_name: str
    review_note: str
    update_id: str
    update_name: str
    update_note: str
    # The current stage's person (group heading), "Unassigned" or "Done".
    current_name: str
    last_change: str
    # "assigned to you by Hanna, 12-10-2026" (My Workspace).
    assigned_note: str
    # My Workspace "show done": "Done: Review" / "Done: Scheduled" (else
    # "") and "now with Marco, moved on 12-10-2026".
    done_label: str
    done_note: str
    # Grouping by employee: the first row of a group shows its heading.
    group_heading: str
    # Patch scheduling (trial): "15-10-2026 09:30–10:30" or "".
    planned_label: str
    planned_overdue: bool
    # Notes, one per CVE marked Affected.
    version_notes: list[CveNoteChip]
    # Every CVE once, in order, with its note icon if any.
    cve_rows: list[CveNoteRow]

# System Health page: every value pre-formatted for display.
class HealthWindowVendor(TypedDict):
    vendor: str
    status: str
    color: str
    result: str
    duration: str
    counts: str
    error_message: str
    info_message: str  # grey note, not a problem


class HealthWindow(TypedDict):
    id: int
    kind: str
    started: str
    duration: str
    status: str
    color: str
    summary: str
    vendors: list[HealthWindowVendor]


class HealthVendor(TypedDict):
    vendor: str
    site_url: str  # the vendor's own advisory list; "" = no link
    status: str
    color: str
    overdue: bool
    last_run: str
    last_success: str
    error_message: str
    info_message: str  # grey note, not a problem


class AdvisoryHistoryRow(TypedDict):
    # One change our system detected (advisory page, Change history).
    detected: str  # "13-10-2026 07:32", Italian time
    type: str  # "Created" / "Updated"
    fields: str  # "updated date, vendor raw data"
    counted: bool  # counts in Today's CVEs
