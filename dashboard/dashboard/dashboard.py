import reflex as rx
from .components.back import NAV_TRACKER_JS, BackState
from .components.unsaved import UNSAVED_GUARD_JS

from .utils import html_to_text

from .states.advisories import AdvisoriesState
from .states.advisory_detail import AdvisoryDetailState
from .states.dashboard_state import DashboardState
from .states.saved_searches import SavedSearchesState
from .states.patch_schedule import PatchWeekState
from .states.vendors import (
    VendorState,
    VendorsState,
)

from .pages.dashboard_page import index
from .pages.vendors_page import (
    vendor_detail_page,
    vendors_page,
)
from .pages.advisories_page import advisories_page
from .pages.advisory_detail_page import (
    advisory_detail_page,
)

from .states.products import ProductsState
from .states.clients import ClientsState
from .states.client_detail import ClientDetailState
from .states.reports import ClientReportState
from .states.review_queue import ReviewQueueState
from .states.activity import ActivityState

from .pages.activity_page import activity_page
from .pages.review_queue_page import review_queue_page
from .pages.products_page import products_page
from .pages.clients_page import clients_page
from .pages.clients_page import clients_page
from .pages.client_detail_page import client_detail_page
from .pages.settings_page import settings_page
from .states.settings import SettingsState
from .pages.system_health_page import system_health_page
from .states.system_health import SystemHealthState
from .pages.workflow_page import workflow_page
from .pages.workspace_page import workspace_page
from .states.work import UsersState
from .states.workflow_page import WorkflowState, WorkspaceState
from .pages.guide_page import SCROLL_TO_HASH_JS, guide_page
from .states.guide import GuideState

# --------------------------------------------------
# Main dashboard
# --------------------------------------------------
app = rx.App(
    # Accessible colours (WCAG AA) in light and dark mode: Radix theme
    # tokens overridden centrally, focus ring (assets/theme.css).
    stylesheets=["/theme.css"],
    head_components=[
        rx.el.link(
            rel="icon",
            href="/favicon.ico",
            type="image/x-icon",
        ),
        # Which page each history entry holds, for the detail pages'
        # "Back" (components/back.py).
        rx.el.script(UNSAVED_GUARD_JS),
        rx.el.script(NAV_TRACKER_JS),
    ],
)

app.add_page(
    index,
    route="/",
    title="Security Advisory Monitor",
    on_load=[DashboardState.load_dashboard, PatchWeekState.load_summary],
)

app.add_page(
    vendor_detail_page,
    route="/vendors/[vendor_slug]",
    title="Vendor | Security Advisory Monitor",
    on_load=[BackState.init("/vendors", "Vendors"), VendorState.load_vendor],
)

app.add_page(
    vendors_page,
    route="/vendors",
    title="Vendors | Security Advisory Monitor",
    on_load=VendorsState.load_products,
)

app.add_page(
    advisories_page,
    route="/advisories",
    title="Advisories | Security Advisory Monitor",
    on_load=[AdvisoriesState.load_advisories_page, SavedSearchesState.load_saved_searches],
)

app.add_page(
    advisory_detail_page,
    route="/advisories/[detail_id]",
    title="Advisory | Security Advisory Monitor",
    on_load=[
        BackState.init("/advisories", "Advisories"),
        AdvisoryDetailState.discard_drafts,
        AdvisoryDetailState.load_advisory,
        UsersState.load_users,
    ],
)

app.add_page(
    review_queue_page,
    route="/review-queue",
    title="Review Queue",
    on_load=[ReviewQueueState.load_page, UsersState.load_users],
)

app.add_page(
    activity_page,
    route="/activity",
    title=(
        "Recent Changes | "
        "Security Advisory Monitor"
    ),
    on_load=(
        ActivityState.load_activity
    ),
)

app.add_page(
    clients_page,
    route="/clients",
    title="Clients | Security Advisory Monitor",
    on_load=ClientsState.load_page,
)

app.add_page(
    client_detail_page,
    route="/clients/[client_id]",
    title="Client | Security Advisory Monitor",
    # The users: the Review / Scheduled column filters.
    on_load=[
        BackState.init("/clients", "Clients"),
        ClientDetailState.load_client,
        # The "Report" section starts collapsed, empty, for this client.
        ClientReportState.reset_section,
        UsersState.load_users,
    ],
)

app.add_page(
    products_page,
    route="/products",
    title="Products | Security Advisory Monitor",
    on_load=ProductsState.load_page,
)

app.add_page(
    workflow_page,
    route="/workflow",
    title="Workflow | Security Advisory Monitor",
    on_load=WorkflowState.load_page,
)

app.add_page(
    workspace_page,
    route="/workspace",
    title="My Workspace | Security Advisory Monitor",
    on_load=WorkspaceState.load_page,
)

app.add_page(
    settings_page,
    route="/settings",
    title="Settings | Security Advisory Monitor",
    on_load=SettingsState.load_settings,
)

app.add_page(
    system_health_page,
    route="/system-health",
    title="System Health | Security Advisory Monitor",
    on_load=SystemHealthState.load_health,
)

app.add_page(
    guide_page,
    route="/guide",
    title="Guide | Security Advisory Monitor",
    on_load=[GuideState.load_page, rx.call_script(SCROLL_TO_HASH_JS)],
)

# Reports (every role; read-only, exports audited by the API).
from .pages.reports_page import reports_page
from .states.reports import ReportsState

app.add_page(
    reports_page,
    route="/reports",
    title="Reports | Security Advisory Monitor",
    on_load=ReportsState.load_page,
)

# Patch scheduling (TRIAL, docs/patch-calendar-trial.md). While it's
# switched off the API answers 404 and the page says "Not found".
from .pages.calendar_page import calendar_page
from .states.patch_schedule import CalendarState

app.add_page(
    calendar_page,
    route="/calendar",
    title="Calendar | Security Advisory Monitor",
    on_load=[CalendarState.load_page, UsersState.load_users],
)
