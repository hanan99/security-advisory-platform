"""A planned patch's status (Calendar, the dashboard's "Patches this
week"): Scheduled (planned, not done yet) blue, Updated (done; shown on
its planned date) green with a check mark, Overdue (planned day passed,
not Updated) red. Never colour alone: each has its icon and label.

Radix colour steps, so light and dark mode both work: step 12 text on a
step 2 / 3 background (WCAG AA: at least 4.5:1 in both modes; step 11
falls just short in light mode), step 11 icons (non-text, 3:1), step 7
border, step 9 for a card's side bar.
"""

import reflex as rx

# kind (states/patch_schedule.event_kind) -> (label, icon, Radix colour)
KINDS = {
    "scheduled": ("Scheduled", "calendar-clock", "blue"),
    "updated": ("Updated", "circle-check", "green"),
    "overdue": ("Overdue", "triangle-alert", "red"),
}


def _by_kind(kind, template: str) -> rx.Var:
    """The template ("var(--{c}-2)") filled with the kind's colour (kind:
    a state var)."""
    return rx.match(
        kind,
        *[(name, template.format(c=colour)) for name, (_, _, colour) in KINDS.items()],
        template.format(c="blue"),
    )


def background(kind) -> rx.Var:
    return _by_kind(kind, "var(--{c}-2)")


def border(kind) -> rx.Var:
    """A chip's border."""
    return _by_kind(kind, "1px solid var(--{c}-7)")


def bar(kind) -> rx.Var:
    """A card's side bar (border-left)."""
    return _by_kind(kind, "3px solid var(--{c}-9)")


def text_color(kind) -> rx.Var:
    return _by_kind(kind, "var(--{c}-12)")


def status_icon(kind, size: int = 12) -> rx.Component:
    """The kind's icon in its colour (decorative: the label says it)."""
    return rx.match(
        kind,
        *[
            (name, rx.icon(icon, size=size, color=f"var(--{colour}-11)", flex_shrink="0", aria_hidden="true"))
            for name, (_, icon, colour) in KINDS.items()
        ],
        rx.icon("calendar-clock", size=size, color="var(--blue-11)", flex_shrink="0", aria_hidden="true"),
    )


def status_tag(kind, size: str = "1") -> rx.Component:
    """Icon + label, e.g. "✓ Updated" in green (high contrast text)."""
    return rx.match(
        kind,
        *[
            (name, rx.badge(rx.icon(icon, size=12, aria_hidden="true"), label, color_scheme=colour,
                            variant="soft", high_contrast=True, size=size, flex_shrink="0"))
            for name, (label, icon, colour) in KINDS.items()
        ],
        rx.badge(rx.icon("calendar-clock", size=12, aria_hidden="true"), "Scheduled", color_scheme="blue",
                 variant="soft", high_contrast=True, size=size, flex_shrink="0"),
    )


def legend() -> rx.Component:
    """The three statuses, as the events show them."""
    return rx.flex(
        rx.text("Legend:", size="1", color="var(--gray-11)"),
        *[
            rx.flex(
                rx.icon(icon, size=12, color=f"var(--{colour}-11)", aria_hidden="true"),
                rx.text(label, size="1", color=f"var(--{colour}-12)", weight="medium"),
                align="center",
                gap="4px",
                padding="1px 8px",
                border_radius="4px",
                background=f"var(--{colour}-2)",
                border=f"1px solid var(--{colour}-7)",
            )
            for label, icon, colour in (
                ("Scheduled: planned, not done yet", "calendar-clock", "blue"),
                ("Updated: done (on its planned date)", "circle-check", "green"),
                ("Overdue: planned day passed, not Updated", "triangle-alert", "red"),
            )
        ],
        wrap="wrap",
        gap="8px",
        align="center",
        role="list",
        aria_label="Legend",
    )
