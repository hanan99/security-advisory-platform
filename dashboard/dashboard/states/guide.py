"""The Guide page's search: which sections match what was typed. The
text itself is compiled into the page (guide.py), nothing is loaded."""

import reflex as rx

from ..config import API_BASE_URL
from ..guide import LANGUAGES, SECTIONS_BY_LANGUAGE
from ..utils import api_client


class GuideState(rx.State):
    query: str = ""
    # "en" (default) or "it": the "English | Italiano" switch, kept in
    # this browser.
    language: str = rx.LocalStorage("en", name="guide_language")
    # The Patch Calendar trial (as PatchFeatureState, which the sidebar
    # loads on mount): its sections don't count as matches while it's off.
    calendar_on: bool = False

    @rx.event
    async def load_page(self):
        self.query = ""
        try:
            async with api_client(state=self, timeout=10.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/features")
            self.calendar_on = response.status_code == 200 and bool(response.json().get("patch_calendar"))
        except Exception:
            self.calendar_on = False

    @rx.event
    def set_query(self, value: str):
        self.query = value

    @rx.event
    def clear_query(self):
        self.query = ""

    @rx.event
    def set_language(self, value: str):
        self.language = value if value in LANGUAGES else "en"

    @rx.var
    def italian(self) -> bool:
        return self.language == "it"

    def _found(self) -> list[dict]:
        """The sections containing every typed word (all of them when
        nothing is typed)."""
        words = self.query.lower().split()
        sections = SECTIONS_BY_LANGUAGE.get(self.language, SECTIONS_BY_LANGUAGE["en"])
        return [
            s for s in sections
            if (self.calendar_on or not s["calendar_only"])
            and all(word in s["text"] for word in words)
        ]

    @rx.var
    def matching(self) -> list[str]:
        """Ids of the matching sections: shown with their text."""
        return [s["id"] for s in self._found()]

    @rx.var
    def heading_only(self) -> list[str]:
        """The "##" sections of matching "###" ones that don't match
        themselves: only their heading is shown."""
        found = self._found()
        own = {s["id"] for s in found}
        return [s["parent"] for s in found if s["parent"] not in own]

    @rx.var
    def match_count(self) -> int:
        return len(self._found())
