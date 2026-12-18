"""Shared by the pages that assign client work (advisory page, Review
Queue, Workflow, My Workspace) and the sidebar's "my items" badge."""

from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..types import UserOption
from ..utils import DATE_FORMAT, api_client

LOCAL_TZ = ZoneInfo("Europe/Rome")

ITEM_STATUS_LABELS = {
    "NOT_CHECKED": "Not checked",
    "REVIEWING": "Reviewing",
    "SCHEDULED": "Scheduled",
    "UPDATED": "Updated",
    "NOT_AFFECTED": "Not affected",
}

UNASSIGNED = "none"

# The assignment stages as people see them. The stored values stay
# "review" / "update" (database, API); only the second one's name changed.
STAGE_LABELS = {
    "review": "Review",
    "update": "Scheduled",
}


def short_date(value) -> str:
    """"12-10-2026" (Europe/Rome) from the API's ISO date-time."""
    if not value:
        return ""
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return ""
    return when.astimezone(LOCAL_TZ).strftime(DATE_FORMAT)


def stage_fields(prefix: str, stage: dict | None) -> dict:
    """{review_id, review_name, review_note} (or update_*) from the API's
    stage object."""
    stage = stage or {}
    assignee_id = stage.get("assignee_id")
    note = ""
    if stage.get("assigned_at"):
        note = f"by {stage.get('assigned_by') or 'former user'}, {short_date(stage['assigned_at'])}"
    return {
        f"{prefix}_id": str(assignee_id) if assignee_id is not None else UNASSIGNED,
        f"{prefix}_name": str(stage.get("assignee") or ""),
        f"{prefix}_note": note,
    }


async def save_assignment(state: rx.State, advisory_id: int, client_id: int, stage: str, value: str) -> str:
    """Assign (value = a user id) or unassign ("none"); "" or an error."""
    url = f"{API_BASE_URL}/api/assignments/{advisory_id}/{client_id}/{stage}"
    try:
        async with api_client(state=state) as client:
            if value == UNASSIGNED:
                response = await client.delete(url)
                if response.status_code == 404:
                    return ""  # nobody was assigned
            else:
                response = await client.put(url, json={"assignee_id": int(value)})
            response.raise_for_status()
        return ""
    except (httpx.HTTPError, ValueError) as exc:
        return f"Couldn't save the assignment: {exc}"


class UsersState(rx.State):
    """The users for the assignment dropdowns (id and name only)."""

    users: list[UserOption] = []

    @rx.event
    async def load_users(self):
        try:
            async with api_client(state=self) as client:
                response = await client.get(f"{API_BASE_URL}/api/users/")
            response.raise_for_status()
            self.users = [{"id": str(u["id"]), "name": str(u["name"])} for u in response.json()]
        except (httpx.HTTPError, ValueError, KeyError):
            self.users = []


class SidebarWorkState(rx.State):
    """The sidebar's "My Workspace" badge: items where I'm the current
    stage's assignee and that are open (the Workspace's default list)."""

    my_open: int = 0

    @rx.event
    async def load_summary(self):
        try:
            async with api_client(state=self, timeout=10.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/workflow/summary")
            response.raise_for_status()
            self.my_open = int(response.json().get("my_open") or 0)
        except Exception:
            # A hint only; the pages show their own errors.
            pass
