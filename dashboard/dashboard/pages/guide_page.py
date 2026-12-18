"""The Guide (/guide): how to use the app, for every user. The text is
dashboard/docs/in-app-guide.md, or in-app-guide.it.md with the
"Italiano" switch (guide.py); this page lays it out with a table of
contents and a search box that filters the sections. Both languages are
compiled in; the switch shows one (the same section ids, so "?" links
work in either)."""

import reflex as rx

from ..components.sidebar import sidebar
from ..guide import SECTIONS_BY_LANGUAGE
from ..states.guide import GuideState
from ..states.patch_schedule import PatchFeatureState

# Opening /guide#<id> from another page ("?" links): the router doesn't
# scroll to the section, so do it once it's rendered (a Calendar section
# waits for the sidebar's trial switch). The Calendar parts can appear
# just after, above the section: for 2 seconds it's put back at the top,
# unless the user has scrolled in the meantime.
SCROLL_TO_HASH_JS = """(() => {
  const id = decodeURIComponent(window.location.hash.slice(1));
  if (!id) return;
  let tries = 0, scrolledTo = null;
  const go = () => {
    const element = document.getElementById(id);
    if (scrolledTo !== null && Math.abs(window.scrollY - scrolledTo) > 2) return;
    if (element) {
      element.scrollIntoView();
      scrolledTo = window.scrollY;
    }
    if (tries++ < 20) setTimeout(go, 100);
  };
  setTimeout(go, 50);
})()"""


def _status(label: str, color: str, client: bool = False) -> rx.Component:
    return rx.badge(
        label,
        color_scheme=color,
        variant="outline" if client else "soft",
        size="2",
        radius="full",
    )


def _arrow() -> rx.Component:
    return rx.icon("arrow-right", size=16, color="var(--gray-9)", flex_shrink="0")


def _t(en: str, it: str):
    """A page text in the chosen language (the Guide's own words; UI
    labels stay in English)."""
    return rx.cond(GuideState.italian, it, en)


def flow_diagram() -> rx.Component:
    """New -> Reviewing -> Applicable -> clients Scheduled -> Updated ->
    Completed, and the Not applicable branch."""
    return rx.card(
        rx.vstack(
            rx.flex(
                _status("New", "gray"),
                _arrow(),
                _status("Reviewing", "violet"),
                _arrow(),
                _status("Applicable", "orange"),
                _arrow(),
                _status("Client: Scheduled", "blue", client=True),
                _arrow(),
                _status("Client: Updated", "green", client=True),
                _arrow(),
                _status("Completed", "green"),
                wrap="wrap",
                align="center",
                spacing="2",
            ),
            rx.flex(
                rx.text(_t("No client affected?", "Nessun cliente coinvolto?"), size="2", color="var(--gray-10)"),
                _status("Reviewing", "violet"),
                _arrow(),
                _status("Not applicable", "gray"),
                wrap="wrap",
                align="center",
                spacing="2",
            ),
            rx.text(
                _t(
                    "Filled badges: the advisory's status. Outlined: each affected client's status. "
                    "Completed is set automatically when every affected client is Updated.",
                    "Badge pieni: lo stato dell'advisory. Bordati: lo stato di ogni cliente coinvolto. "
                    "Completed viene impostato automaticamente quando ogni cliente coinvolto è Updated.",
                ),
                size="1",
                color="var(--gray-10)",
            ),
            spacing="3",
            align="start",
        ),
        width="100%",
        aria_label="Status flow",
    )


def _chunk(kind: str, text: str) -> rx.Component:
    if kind == "flow":
        return flow_diagram()
    body = rx.box(
        rx.markdown(text, use_math=False, use_katex=False, use_raw=False),
        class_name="guide-text",
        width="100%",
    )
    if kind == "calendar":
        return rx.cond(PatchFeatureState.enabled, body, rx.fragment())
    return body


def _when_calendar(section: dict, component: rx.Component) -> rx.Component:
    if section["calendar_only"]:
        return rx.cond(PatchFeatureState.enabled, component, rx.fragment())
    return component


def guide_section(section: dict) -> rx.Component:
    """One section: its heading (also when only a "###" inside it
    matches the search) and, when it matches, its text."""
    level2 = section["level"] == 2
    heading = rx.heading(
        section["title"],
        as_="h2" if level2 else "h3",
        size="6" if level2 else "4",
        margin_top="8px" if level2 else "0",
    )
    shown = GuideState.matching.contains(section["id"])
    return _when_calendar(
        section,
        rx.cond(
            shown | GuideState.heading_only.contains(section["id"]),
            rx.vstack(
                heading,
                rx.cond(
                    shown,
                    rx.vstack(
                        *[_chunk(kind, text) for kind, text in section["chunks"]],
                        spacing="3",
                        width="100%",
                    ),
                    rx.fragment(),
                ),
                id=section["id"],
                class_name="guide-section",
                spacing="2",
                width="100%",
                padding_left="0" if level2 else "4px",
            ),
            rx.fragment(),
        ),
    )


def _toc_link(section: dict) -> rx.Component:
    level2 = section["level"] == 2
    return _when_calendar(
        section,
        rx.el.a(
            rx.text(
                section["title"],
                size="2" if level2 else "1",
                weight="medium" if level2 else "regular",
            ),
            href=f"#{section['id']}",
            class_name="guide-toc-link",
            style={"paddingLeft": "0" if level2 else "16px"},
        ),
    )


def table_of_contents(sections: list[dict]) -> rx.Component:
    return rx.card(
        rx.vstack(
            rx.text(_t("Contents", "Indice"), size="2", weight="bold", color="var(--gray-10)"),
            *[_toc_link(section) for section in sections],
            spacing="1",
            align="start",
        ),
        width="100%",
    )


def search_box() -> rx.Component:
    return rx.vstack(
        rx.hstack(
            rx.input(
                rx.input.slot(rx.icon("search", size=16)),
                value=GuideState.query,
                on_change=GuideState.set_query,
                debounce_timeout=250,
                placeholder=_t(
                    "Search the guide, e.g. time spent, Scheduled, Delivery...",
                    "Cerca nella guida, ad es. tempo impiegato, Scheduled, Delivery...",
                ),
                aria_label=_t("Search the guide", "Cerca nella guida"),
                width="100%",
                max_width="480px",
            ),
            rx.cond(
                GuideState.query != "",
                rx.button(_t("Clear", "Cancella"), on_click=GuideState.clear_query, variant="soft", size="2"),
                rx.fragment(),
            ),
            width="100%",
            spacing="2",
            align="center",
        ),
        rx.cond(
            GuideState.query != "",
            rx.text(
                rx.cond(
                    GuideState.match_count == 0,
                    _t("No section matches. Try another word.", "Nessuna sezione corrisponde. Provate un'altra parola."),
                    rx.cond(
                        GuideState.match_count == 1,
                        _t("1 section matches.", "1 sezione corrisponde."),
                        GuideState.match_count.to_string()
                        + _t(" sections match.", " sezioni corrispondono."),
                    ),
                ),
                size="2",
                color="var(--gray-10)",
            ),
            rx.fragment(),
        ),
        spacing="2",
        width="100%",
    )


def language_switch() -> rx.Component:
    """"English | Italiano": remembered in this browser (GuideState)."""
    def option(label: str, value: str) -> rx.Component:
        chosen = GuideState.language == value
        return rx.button(
            label,
            on_click=GuideState.set_language(value),
            variant=rx.cond(chosen, "soft", "ghost"),
            color_scheme=rx.cond(chosen, "blue", "gray"),
            size="1",
            aria_pressed=chosen,
        )

    return rx.hstack(
        option("English", "en"),
        rx.text("|", size="2", color="var(--gray-8)"),
        option("Italiano", "it"),
        spacing="2",
        align="center",
        aria_label="Guide language",
    )


def _guide_body(sections: list[dict]) -> rx.Component:
    return rx.fragment(
        rx.cond(GuideState.query == "", table_of_contents(sections), rx.fragment()),
        *[guide_section(section) for section in sections],
    )


def guide_page() -> rx.Component:
    return rx.box(
        sidebar(),
        rx.box(
            rx.vstack(
                rx.hstack(
                    rx.icon("circle-help", size=28, color="var(--accent-11)"),
                    rx.heading("Guide", size="7"),
                    rx.spacer(),
                    language_switch(),
                    spacing="2",
                    align="center",
                    width="100%",
                ),
                rx.text(
                    _t(
                        "How we work with the Security Monitor, step by step, and what every page does. "
                        "The \"?\" next to a page's title opens its part of this guide.",
                        "Come lavoriamo con il Security Monitor, passo per passo, e cosa fa ogni pagina. "
                        "Il \"?\" accanto al titolo di una pagina apre la sua parte di questa guida.",
                    ),
                    size="2",
                    color="var(--gray-9)",
                ),
                search_box(),
                # One language at a time: the same section ids in both.
                rx.cond(
                    GuideState.italian,
                    _guide_body(SECTIONS_BY_LANGUAGE["it"]),
                    _guide_body(SECTIONS_BY_LANGUAGE["en"]),
                ),
                spacing="4",
                align="start",
                width="100%",
                max_width="900px",
            ),
            class_name="app-content",
            padding="32px",
            box_sizing="border-box",
            min_height="100vh",
        ),
        width="100%",
    )
