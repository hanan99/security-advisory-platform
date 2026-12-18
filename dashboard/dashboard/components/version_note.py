"""The note per client + advisory + CVE (states/version_note.py): a
small icon on a client + CVE row (filled when there's a note, its first
~60 characters on hover) and the popup. Put version_note_dialog() once
on every page with the icon."""

import reflex as rx

from ..states.account import AccountState
from ..states.version_note import VersionNoteState as V


def version_note_icon(summary, client_id, advisory_id, cve_id, origin: str, label=None) -> rx.Component:
    """The row's icon; summary "" means no note yet. label (Workflow / My
    Workspace: the CVE id, already shown next to it): only in the
    tooltip, "Note for CVE-…" and the note's start."""
    hover = rx.cond(summary != "", summary, "Note: none yet")
    if label is not None:
        hover = rx.cond(summary != "", "Note for " + label + ": " + summary, "Note for " + label)
    return rx.tooltip(
        rx.icon_button(
            # Filled when there's a note, outline when not.
            rx.icon(rx.cond(summary != "", "file-check", "file-plus"), size=13),
            size="1",
            variant=rx.cond(summary != "", "soft", "ghost"),
            color_scheme=rx.cond(summary != "", "blue", "gray"),
            on_click=V.open_note(client_id, advisory_id, cve_id, origin),
            aria_label=("Note for " + label) if label is not None else "Note",
            cursor="pointer",
            flex_shrink="0",
        ),
        content=hover,
    )


# Collapsed CVE list: the CVEs shown before "+N more".
COLLAPSED_SHOWN = 3


def cve_note_list(item, origin: str, expanded, on_toggle) -> rx.Component:
    """Workflow / My Workspace CVEs column: one CVE per line, its note
    icon (CVEs marked Affected) right after it; an ID never breaks.
    Collapsed: the first 3, then "+N more" on a 4th line (only when there
    are more); expanded: all of them, then "Show less". expanded: a bool
    Var; on_toggle: the event."""
    rows = item["cve_rows"]

    def one(row):
        return rx.hstack(
            rx.text(row["cve_id"], size="1", white_space="nowrap"),
            rx.cond(
                row["noted"],
                version_note_icon(
                    row["summary"], item["client_id"], item["advisory_id"], row["cve_id"], origin,
                    label=row["cve_id"],
                ),
                rx.fragment(),
            ),
            spacing="1",
            align="center",
            wrap="nowrap",
            min_height="24px",
        )

    def link(*label, aria_expanded: str, aria_label: str):
        return rx.button(
            *label, variant="ghost", size="1", white_space="nowrap", cursor="pointer",
            on_click=on_toggle, aria_expanded=aria_expanded, aria_label=aria_label,
        )

    collapsed = rx.vstack(
        rx.foreach(rows[:COLLAPSED_SHOWN], one),
        rx.cond(
            rows.length() > COLLAPSED_SHOWN,
            link("+", rows.length() - COLLAPSED_SHOWN, " more",
                 aria_expanded="false", aria_label="Show all CVEs"),
            rx.fragment(),
        ),
        spacing="0",
        align="start",
    )
    full = rx.vstack(
        rx.foreach(rows, one),
        link("Show less", aria_expanded="true", aria_label="Show fewer CVEs"),
        spacing="0",
        align="start",
    )
    return rx.cond(expanded, full, collapsed)


def version_note_dialog() -> rx.Component:
    return rx.dialog.root(
        rx.dialog.content(
            rx.dialog.title("Note"),
            rx.dialog.description(V.heading, size="2", color="var(--gray-10)"),
            rx.cond(
                V.kind == "after_affected",
                rx.text(
                    "Marked Affected. Optional: add a note now, or Skip.",
                    size="1", color_scheme="gray", margin_top="4px",
                ),
                rx.fragment(),
            ),
            rx.vstack(
                rx.text_area(
                    value=V.note, on_change=V.set_note, max_length=2000, rows="5",
                    placeholder="e.g. running ESXi 8.0U2, update to 8.0U3e in the Friday window",
                    read_only=AccountState.read_only, width="100%", aria_label="Note",
                ),
                rx.cond(
                    V.updated_note != "",
                    rx.text(V.updated_note, size="1", color_scheme="gray"),
                    rx.fragment(),
                ),
                spacing="3",
                margin_top="12px",
                width="100%",
            ),
            rx.cond(
                V.error != "",
                rx.callout(V.error, icon="triangle_alert", color_scheme="red", size="1", margin_top="12px"),
                rx.fragment(),
            ),
            rx.hstack(
                rx.cond(
                    V.exists & ~AccountState.read_only,
                    rx.button("Clear", variant="soft", color_scheme="red", on_click=V.clear, disabled=V.saving),
                    rx.fragment(),
                ),
                rx.spacer(),
                rx.button(
                    rx.cond(V.kind == "after_affected", "Skip", "Close"),
                    variant="outline",
                    on_click=V.skip,
                ),
                rx.cond(
                    AccountState.read_only,
                    rx.fragment(),
                    rx.button(
                        "Save", on_click=V.save, loading=V.saving,
                        disabled=V.loading | (V.is_affected == False),  # noqa: E712
                        title=rx.cond(V.is_affected, "", "Only for a client marked Affected"),
                    ),
                ),
                spacing="3",
                margin_top="16px",
                width="100%",
            ),
            max_width="min(480px, calc(100vw - 32px))",
        ),
        open=V.open,
        on_open_change=V.set_open,
    )
