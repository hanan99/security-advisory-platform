"""The logged-in user's name and role, loaded when the sidebar mounts
(every page): the sidebar shows them, and the pages hide or disable edit
controls for read-only (Delivery) users.

Only the dashboard's look: the API refuses every change from a read-only
user (403), and any assignment to a Control room user (400), whatever the
browser sends."""

import reflex as rx

from ..config import API_BASE_URL
from ..utils import api_client


class AccountState(rx.State):
    username: str = ""
    role_label: str = ""
    read_only: bool = False
    # Status of the items assigned to me (My Workspace); Delivery users
    # get it when their role is given "set_own_item_status".
    can_set_own_item_status: bool = True
    # Control room users are never assigned: no My Workspace link / badge.
    can_be_assigned: bool = True

    @rx.event
    async def load_account(self):
        try:
            async with api_client(state=self, timeout=10.0) as client:
                response = await client.get(f"{API_BASE_URL}/api/auth/me")
            response.raise_for_status()
            data = response.json()
            self.username = str(data.get("username") or "")
            self.role_label = str(data.get("role_label") or "")
            self.read_only = bool(data.get("read_only"))
            self.can_set_own_item_status = bool(data.get("can_set_own_item_status"))
            self.can_be_assigned = bool(data.get("can_be_assigned", True))
        except Exception:
            # The pages show their own errors (and send a logged-out
            # browser to the login page).
            pass

