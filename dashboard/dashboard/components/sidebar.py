import reflex as rx

from ..states.account import AccountState
from ..states.patch_schedule import PatchFeatureState
from ..states.system_health import SidebarHealthState
from ..states.work import SidebarWorkState
from .permissions import role_badge


def sidebar_item(
    label: str,
    href: str,
    indicator: rx.Component | None = None,
    icon: str = "",
) -> rx.Component:
    return rx.link(
        rx.box(
            rx.hstack(
                rx.hstack(
                    rx.icon(icon, size=16) if icon else rx.fragment(),
                    rx.text(
                        label,
                        size="3",
                        weight="medium",
                    ),
                    spacing="2",
                    align="center",
                ),
                indicator or rx.fragment(),
                justify="between",
                align="center",
                width="100%",
            ),
            padding="10px 14px",
            border_radius="8px",
            width="100%",
            cursor="pointer",
            _hover={
                "background": "var(--gray-3)",
            },
        ),
        href=href,
        width="100%",
        color="inherit",
        text_decoration="none",
    )


def health_indicator() -> rx.Component:
    """A small warning badge with the number of problems; nothing when
    there are none."""
    return rx.cond(
        SidebarHealthState.problem_count > 0,
        rx.badge(
            rx.icon(
                "triangle_alert",
                size=12,
            ),
            SidebarHealthState.problem_count,
            color_scheme="red",
            variant="solid",
            radius="full",
            title="System Health: problems found",
        ),
        rx.fragment(),
    )


def my_items_badge() -> rx.Component:
    """My open items: where I'm the current stage's assignee (the My
    Workspace page's default list); nothing when there are none."""
    return rx.cond(
        SidebarWorkState.my_open > 0,
        rx.badge(
            SidebarWorkState.my_open,
            color_scheme="blue",
            variant="solid",
            radius="full",
            title="Items waiting for you",
        ),
        rx.fragment(),
    )


def color_mode_toggle() -> rx.Component:
    """Sun / moon: light or dark. Until it's used the system setting
    decides; the choice is kept in this browser (localStorage "theme",
    also read by the login page, app/api/auth.py)."""
    return rx.color_mode.button(
        size="2",
        variant="ghost",
        aria_label="Switch between light and dark mode",
        title="Light / dark mode",
    )


# Narrow screens: open / close the sidebar in the browser itself (no
# round trip to the Reflex backend, which can be busy loading the page's
# data right after a page opens). Each page renders a new sidebar, so the
# menu starts closed after a link.
_SET_MENU_OPEN_JS = """(open => {{
  document.querySelectorAll('.app-sidebar, .app-sidebar-backdrop')
    .forEach(element => {{ element.dataset.open = open; }});
  document.querySelector('.app-menu-bar button')?.setAttribute('aria-expanded', open);
}})({})"""
TOGGLE_MENU = rx.call_script(_SET_MENU_OPEN_JS.format(
    "document.querySelector('.app-sidebar')?.dataset.open === 'true' ? 'false' : 'true'"
))
CLOSE_MENU = rx.call_script(_SET_MENU_OPEN_JS.format("'false'"))


def menu_bar() -> rx.Component:
    """Narrow screens only (assets/theme.css, "Sidebar layout"): the
    menu button that opens the sidebar over the page."""
    return rx.hstack(
        rx.icon_button(
            rx.icon("menu", size=20),
            on_click=TOGGLE_MENU,
            variant="ghost",
            size="3",
            aria_label="Open the menu",
            title="Menu",
            custom_attrs={"aria-expanded": "false"},
        ),
        rx.heading("Security Monitor", size="4"),
        class_name="app-menu-bar",
        align="center",
        spacing="3",
    )


def sidebar() -> rx.Component:
    """The sidebar, plus (narrow screens) its menu bar and the backdrop
    behind it while it's open. Page content goes in a box with
    class_name="app-content", which leaves room for it on wide screens."""
    return rx.fragment(
        menu_bar(),
        rx.box(
            on_click=CLOSE_MENU,
            class_name="app-sidebar-backdrop",
            custom_attrs={"data-open": "false"},
        ),
        sidebar_panel(),
    )


def sidebar_panel() -> rx.Component:
    return rx.box(
        rx.vstack(
            rx.box(
                rx.hstack(
                    rx.heading(
                        "Security Monitor",
                        size="5",
                    ),
                    rx.hstack(
                        color_mode_toggle(),
                        rx.icon_button(
                            rx.icon("x", size=18),
                            on_click=CLOSE_MENU,
                            variant="ghost",
                            size="2",
                            aria_label="Close the menu",
                            title="Close",
                            class_name="app-sidebar-close",
                        ),
                        spacing="1",
                        align="center",
                    ),
                    justify="between",
                    align="center",
                    width="100%",
                ),
                rx.text(
                    "Advisory & CVE Platform",
                    size="2",
                    color="var(--gray-9)",
                ),
                # Who is logged in; Delivery users also get their badge.
                rx.hstack(
                    rx.text(
                        "Welcome, ",
                        AccountState.username,
                        "!",
                        size="2",
                        weight="medium",
                        color="var(--cyan-9)",
                    ),
                    role_badge(),
                    spacing="2",
                    align="center",
                    margin_top="12px",
                ),
                margin_bottom="24px",
            ),

            sidebar_item(
                "Dashboard",
                "/",
            ),

            sidebar_item(
                "Advisories",
                "/advisories",
            ),

            sidebar_item(
                "Vendors",
                "/vendors",
            ),
            
            sidebar_item(
                "Clients",
                "/clients",
            ),

            sidebar_item(
                "Products",
                "/products",
            ),

           sidebar_item(
                "Review Queue",
                "/review-queue",
            ),

            sidebar_item(
                "Workflow",
                "/workflow",
            ),

            # Control room users are never assigned anything.
            rx.cond(
                AccountState.can_be_assigned,
                sidebar_item(
                    "My Workspace",
                    "/workspace",
                    indicator=my_items_badge(),
                ),
                rx.fragment(),
            ),

            # Patch scheduling (trial): only while it's switched on.
            rx.cond(
                PatchFeatureState.enabled,
                sidebar_item(
                    "Calendar",
                    "/calendar",
                ),
                rx.fragment(),
            ),

            sidebar_item(
                "Reports",
                "/reports",
            ),

            sidebar_item(
                "Recent Changes",
                "/activity",
            ),

            sidebar_item(
                "System Health",
                "/system-health",
                indicator=health_indicator(),
            ),

            # How to use the app (dashboard/docs/in-app-guide.md).
            sidebar_item(
                "Guide",
                "/guide",
                icon="circle-help",
            ),

            sidebar_item(
                "Settings",
                "/settings",
            ),
            align="start",
            spacing="2",
            width="100%",
        ),

        # Every page has the sidebar, so the indicator is refreshed on
        # each page load.
        on_mount=[
            AccountState.load_account,
            PatchFeatureState.load_feature,
            SidebarHealthState.load_summary,
            SidebarWorkState.load_summary,
        ],

        width="250px",
        min_width="250px",
        height="100vh",
        # Scroll inside the sidebar when the screen is too short.
        overflow_y="auto",
        padding="24px 16px",
        border_right=(
            "1px solid var(--gray-5)"
        ),
        background="var(--gray-2)",
        position="fixed",
        left="0",
        top="0",
        # Narrow screens: hidden off-screen until opened (theme.css).
        class_name="app-sidebar",
        custom_attrs={"data-open": "false"},
    )