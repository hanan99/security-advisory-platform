import reflex as rx

from ..components.permissions import role_badge
from ..components.sidebar import sidebar
from ..components.unsaved import dirty_inputs_attrs
from ..states.settings import LOGOUT_SCRIPT, SettingsState


def settings_section(
    *,
    title: str,
    description: str,
    children: list[rx.Component],
) -> rx.Component:
    """One card on the Settings page. New settings (e.g. change password)
    are added as another section function and listed in settings_page()."""
    return rx.card(
        rx.vstack(
            rx.heading(
                title,
                size="4",
            ),
            rx.text(
                description,
                size="2",
                color="var(--gray-9)",
            ),
            rx.divider(),
            *children,
            align="start",
            spacing="3",
            width="100%",
        ),
        width="100%",
        max_width="640px",
    )


def account_section() -> rx.Component:
    return settings_section(
        title="Account",
        description="The user you are signed in as.",
        children=[
            rx.hstack(
                rx.text(
                    "Username",
                    size="2",
                    weight="medium",
                    width="120px",
                ),
                rx.cond(
                    SettingsState.loading,
                    rx.spinner(size="2"),
                    rx.hstack(
                        rx.text(
                            SettingsState.username,
                            size="2",
                        ),
                        role_badge(),
                        spacing="2",
                        align="center",
                    ),
                ),
                align="center",
            ),
            rx.button(
                rx.icon(
                    "log-out",
                    size=16,
                ),
                "Log out",
                # Runs in the browser, not in the Reflex backend: only a
                # request made by the browser can clear the HttpOnly
                # session cookie (see LOGOUT_SCRIPT).
                on_click=rx.call_script(
                    LOGOUT_SCRIPT
                ),
                color_scheme="red",
                variant="soft",
            ),
        ],
    )


def password_field(
    *,
    label: str,
    name: str,
    auto_complete: str,
) -> rx.Component:
    # Uncontrolled input (no value= bound to state): the typed password
    # stays in the browser until submit and is never stored in state.
    return rx.vstack(
        rx.text(
            label,
            size="2",
            weight="medium",
        ),
        rx.input(
            name=name,
            type="password",
            required=True,
            width="100%",
            # Reflex's auto_complete prop only takes True/False; the
            # standard values ("current-password", "new-password") let
            # password managers fill and save the right field.
            custom_attrs={
                "autoComplete": auto_complete,
            },
        ),
        spacing="1",
        width="100%",
    )


def change_password_section() -> rx.Component:
    return settings_section(
        title="Change password",
        description=(
            "At least 12 characters and different from your current "
            "password. Your other sessions are signed out; this one "
            "stays signed in."
        ),
        children=[
            rx.form(
                rx.vstack(
                    password_field(
                        label="Current password",
                        name="current_password",
                        auto_complete="current-password",
                    ),
                    password_field(
                        label="New password",
                        name="new_password",
                        auto_complete="new-password",
                    ),
                    password_field(
                        label="Confirm new password",
                        name="new_password_confirm",
                        auto_complete="new-password",
                    ),

                    rx.cond(
                        SettingsState.password_error != "",
                        rx.callout(
                            SettingsState.password_error,
                            icon="triangle_alert",
                            color_scheme="red",
                            width="100%",
                        ),
                        rx.fragment(),
                    ),

                    rx.cond(
                        SettingsState.password_message != "",
                        rx.callout(
                            SettingsState.password_message,
                            icon="circle_check",
                            color_scheme="green",
                            width="100%",
                        ),
                        rx.fragment(),
                    ),

                    rx.button(
                        "Change password",
                        type="submit",
                        loading=SettingsState.password_saving,
                    ),
                    align="start",
                    spacing="3",
                    width="100%",
                ),
                on_submit=SettingsState.change_password,
                # Typed and not submitted: unsaved (components/unsaved.py).
                custom_attrs=dirty_inputs_attrs(),
                # Clears all three fields in the browser after every
                # submit, whether the change succeeded or not.
                reset_on_submit=True,
                width="100%",
            ),
        ],
    )


def settings_page() -> rx.Component:
    return rx.box(
        sidebar(),
        rx.box(
            rx.vstack(
                rx.heading(
                    "Settings",
                    size="7",
                ),
                rx.text(
                    "Your account and dashboard settings.",
                ),

                rx.cond(
                    SettingsState.error_message != "",
                    rx.callout(
                        SettingsState.error_message,
                        icon="triangle_alert",
                        color_scheme="red",
                        width="100%",
                        max_width="640px",
                    ),
                    rx.fragment(),
                ),

                # One entry per settings section.
                account_section(),
                change_password_section(),

                align="start",
                spacing="4",
                width="100%",
            ),
            class_name="app-content",
            padding="32px",
            box_sizing="border-box",
        ),
    )
