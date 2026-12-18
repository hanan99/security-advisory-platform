VENDORS = [
    {"name": "Cisco", "slug": "cisco", "api_vendor": "Cisco"},
    {"name": "Citrix", "slug": "citrix", "api_vendor": "CITRIX"},
    {"name": "Commvault", "slug": "commvault", "api_vendor": "Commvault"},
    {"name": "Fortinet", "slug": "fortinet", "api_vendor": "Fortinet"},
    {"name": "HPE", "slug": "hpe", "api_vendor": "HPE"},
    {"name": "Ivanti", "slug": "ivanti", "api_vendor": "Ivanti"},
    {"name": "ManageEngine", "slug": "manageengine", "api_vendor": "ManageEngine"},
    {"name": "Microsoft", "slug": "microsoft", "api_vendor": "Microsoft"},
    {"name": "Nutanix", "slug": "nutanix", "api_vendor": "Nutanix"},
    {"name": "Palo Alto", "slug": "palo-alto", "api_vendor": "Palo Alto Networks"},
    {"name": "QNAP", "slug": "qnap", "api_vendor": "QNAP"},
    {"name": "Rubrik", "slug": "rubrik", "api_vendor": "Rubrik"},
    {"name": "Ruckus", "slug": "ruckus", "api_vendor": "Ruckus"},
    {"name": "Trend Micro", "slug": "trend-micro", "api_vendor": "Trend Micro"},
    {"name": "Veeam", "slug": "veeam", "api_vendor": "Veeam"},
    {"name": "VMware", "slug": "vmware", "api_vendor": "VMware"},
]


# Advisory workflow: API value -> label. The dropdowns show the labels.
# A client's contract type (Clients page, client detail page).
# "Nessun contratto" replaced "Proposizione" (no client had it).
CONTRACT_TYPES = [
    "Analisi",
    "Analisi+Remediation",
    "Nessun contratto",
    "Non rinnovato",
    "PatchingManagement",
]

ADVISORY_STATUS_LABELS = {
    "NEW": "New",
    "REVIEWING": "Reviewing",
    "APPLICABLE": "Applicable",
    "NOT_APPLICABLE": "Not applicable",
    "COMPLETED": "Completed",
}
ADVISORY_STATUS_BY_LABEL = {
    label: status for status, label in ADVISORY_STATUS_LABELS.items()
}
ADVISORY_DEFAULT_STATUS = "NEW"

# Per-client CVE workflow, only for clients marked affected (a
# not-affected client has no status).
CLIENT_STATUS_LABELS = {
    "REVIEWING": "Reviewing",
    "SCHEDULED": "Scheduled",
    "UPDATED": "Updated",
}
CLIENT_STATUS_BY_LABEL = {
    label: status for status, label in CLIENT_STATUS_LABELS.items()
}

# Statuses before the 2026-10 workflow change, still in older Activity
# entries.
LEGACY_STATUS_LABELS = {
    "PENDING_REVIEW": "Pending review",
    "REVIEWING": "Reviewing",
    "ACTION_REQUIRED": "Action required",
    "RESOLVED": "Resolved",
    "NOT_APPLICABLE": "Not applicable",
}


def advisory_status_label(status: str | None) -> str:
    status = status or ADVISORY_DEFAULT_STATUS
    return ADVISORY_STATUS_LABELS.get(status, status)


def client_status_label(status: str | None) -> str:
    """Empty for no status (a not-affected client)."""
    return CLIENT_STATUS_LABELS.get(status, status) if status else ""
