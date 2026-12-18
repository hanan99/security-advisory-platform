"""The Advisories page's "Saved searches" menu: the user's saved searches
(open one, or delete it with the bin: CVE users), and the delete
confirmation. states/saved_searches.py."""

import reflex as rx

from ..states.saved_searches import SavedSearchesState as S
from .permissions import editable


def _row(saved) -> rx.Component:
    return rx.hstack(
        rx.link(
            rx.vstack(
                rx.text(saved["name"], size="2", weight="medium"),
                rx.text(saved["summary"], size="1", color="var(--gray-10)"),
                align="start",
                spacing="0",
                min_width="0",
            ),
            href=saved["href"],
            color="inherit",
            underline="none",
            flex="1",
            min_width="0",
        ),
        editable(
            rx.icon_button(
                rx.icon("trash-2", size=14),
                variant="ghost",
                size="1",
                aria_label="Delete saved search",
                title="Delete saved search",
                on_click=S.open_delete_saved_search(saved["id"], saved["name"]),
            ),
        ),
        width="100%",
        align="center",
        padding="6px 8px",
        border_radius="6px",
        _hover={"background": "var(--gray-3)"},
    )


def saved_searches_menu() -> rx.Component:
    return rx.popover.root(
        rx.popover.trigger(
            rx.button(
                rx.icon("bookmark", size=16),
                "Saved searches",
                rx.cond(S.saved_searches.length() > 0,
                        rx.badge(S.saved_searches.length(), variant="soft", size="1"), rx.fragment()),
                variant="outline",
                on_click=S.load_saved_searches,
            ),
        ),
        rx.popover.content(
            rx.vstack(
                rx.text("Your saved searches", weight="bold", size="2"),
                rx.cond(S.load_error != "", rx.text(S.load_error, size="1", color="var(--red-11)"), rx.fragment()),
                rx.cond(
                    S.saved_searches.length() == 0,
                    rx.text("No saved searches yet. Set the filters, then Save search.", size="2",
                            color="var(--gray-10)"),
                    rx.box(rx.foreach(S.saved_searches, _row), max_height="320px", overflow_y="auto", width="100%"),
                ),
                spacing="2",
                width="100%",
            ),
            width="min(420px, calc(100vw - 32px))",
        ),
    )


def delete_saved_search_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title("Delete saved search"),
            rx.dialog.description(
                rx.text("Are you sure you want to delete ",
                        rx.text(S.delete_saved_search_name, weight="bold", as_="span"),
                        "? This cannot be undone."),
            ),
            rx.cond(S.delete_saved_search_error != "",
                    rx.text(S.delete_saved_search_error, size="2", color="var(--red-9)"), rx.fragment()),
            rx.hstack(
                rx.button("Cancel", variant="outline", on_click=S.close_delete_dialog),
                rx.button("Delete", color_scheme="red", on_click=S.delete_saved_search),
                justify="end",
                spacing="3",
                width="100%",
                margin_top="20px",
            ),
            max_width="450px",
        ),
        open=S.delete_dialog_open,
        on_open_change=S.set_delete_dialog_open,
    )
