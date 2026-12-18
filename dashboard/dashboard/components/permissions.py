import reflex as rx

from ..states.account import AccountState


def editable(*children: rx.Component) -> rx.Component:
    """Shown only to users who can change things (not Delivery)."""
    return rx.cond(
        AccountState.read_only,
        rx.fragment(),
        rx.fragment(*children),
    )


def role_badge() -> rx.Component:
    """The small role badge ("Delivery", "Control room") next to a
    read-only user's name."""
    return rx.cond(
        AccountState.read_only,
        rx.badge(
            AccountState.role_label,
            color_scheme="gray",
            variant="soft",
            size="1",
            title="Read-only account",
        ),
        rx.fragment(),
    )
