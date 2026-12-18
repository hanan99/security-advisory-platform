import reflex as rx


def help_link(section_id: str, topic: str) -> rx.Component:
    """The small "?" next to a page's heading: opens the Guide at the
    matching section (an id in dashboard/docs/in-app-guide.md)."""
    return rx.link(
        rx.icon("circle-help", size=18),
        href=f"/guide#{section_id}",
        color="var(--gray-10)",
        aria_label=f"Guide: {topic}",
        title=f"Guide: {topic}",
        display="inline-flex",
        align_items="center",
        _hover={"color": "var(--accent-11)"},
    )
