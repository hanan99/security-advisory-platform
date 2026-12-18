"""The user's saved Advisories searches (personal: the API returns only
the user's own), listed on the Advisories page ("Saved searches" menu;
until 2026-11-17 a dashboard card, now the Reports block). Opening one
loads /advisories?saved_search_id=…; the bin deletes one (CVE users)."""

import reflex as rx

from ..config import API_BASE_URL
from ..types import SavedSearchListItem
from ..constants import advisory_status_label
from ..utils import api_client


def summary(filters: dict) -> str:
    """The filters in a few words: "Search: x · Cisco · High · CVSS ≥ 7"."""
    parts: list[str] = []
    if filters.get("search_query"):
        parts.append(f'Search: {filters["search_query"]}')
    # One vendor (older searches) or several.
    if filters.get("vendor"):
        vendor = filters["vendor"]
        parts.append(vendor if isinstance(vendor, str) else ", ".join(vendor))
    if filters.get("severity"):
        parts.append(filters["severity"])
    if filters.get("min_cvss") is not None:
        parts.append(f'CVSS ≥ {filters["min_cvss"]}')
    if filters.get("workflow_status"):
        parts.append(advisory_status_label(filters["workflow_status"]))
    if filters.get("product"):
        parts.append(filters["product"])
    if filters.get("relevant_only"):
        parts.append("Monitoring products")
    if filters.get("detected_today"):
        parts.append("Detected today")
    if filters.get("priority"):
        parts.append("Priority queue")
    if filters.get("published_from"):
        parts.append(f'From {filters["published_from"]}')
    if filters.get("published_to"):
        parts.append(f'To {filters["published_to"]}')
    # With a published range too, the search matches published OR updated.
    if filters.get("updated_from"):
        parts.append(f'Updated from {filters["updated_from"]}')
    if filters.get("updated_to"):
        parts.append(f'Updated to {filters["updated_to"]}')
    return " · ".join(parts) if parts else "No filters"


class SavedSearchesState(rx.State):
    saved_searches: list[SavedSearchListItem] = []
    load_error: str = ""

    delete_saved_search_id: int = 0
    delete_saved_search_name: str = ""
    delete_dialog_open: bool = False
    delete_saved_search_error: str = ""

    @rx.event
    async def load_saved_searches(self):
        try:
            async with api_client(state=self) as client:
                response = await client.get(f"{API_BASE_URL}/api/saved-searches/")
            response.raise_for_status()
            self.saved_searches = [
                {
                    "id": item["id"],
                    "name": item["name"],
                    "created_by": item["created_by"],
                    "summary": summary(item.get("filters") or {}),
                    "href": f'/advisories?saved_search_id={item["id"]}',
                }
                for item in response.json()
            ]
            self.load_error = ""
        except Exception as exc:
            self.load_error = f"Couldn't load your saved searches: {exc}"

    @rx.event
    def open_delete_saved_search(self, saved_search_id: int, saved_search_name: str):
        self.delete_saved_search_id = saved_search_id
        self.delete_saved_search_name = saved_search_name
        self.delete_saved_search_error = ""
        self.delete_dialog_open = True

    @rx.event
    def close_delete_dialog(self):
        self.delete_dialog_open = False
        self.delete_saved_search_error = ""

    @rx.event
    def set_delete_dialog_open(self, value: bool):
        self.delete_dialog_open = value

    @rx.event
    async def delete_saved_search(self):
        self.delete_saved_search_error = ""
        saved_search_id = self.delete_saved_search_id
        if not saved_search_id:
            return
        try:
            async with api_client(state=self) as client:
                response = await client.delete(f"{API_BASE_URL}/api/saved-searches/{saved_search_id}")
            response.raise_for_status()
            self.saved_searches = [s for s in self.saved_searches if s["id"] != saved_search_id]
            self.delete_dialog_open = False
            self.delete_saved_search_id = 0
            self.delete_saved_search_name = ""
        except Exception as exc:
            self.delete_saved_search_error = str(exc)
