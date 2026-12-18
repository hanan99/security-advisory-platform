"""Note per client + advisory + CVE ("Note"; a free text): the popup
(app/services/version_notes.py).

Opens by itself for each CVE a change marked Affected, one after the
other: the "Affected" tick (advisory page, client page) and any status
change that reached Not checked CVEs -- from every page (advisory page,
client page, Workflow, My Workspace, Calendar), the same way. Skip saves
nothing. The small icon on the row opens it again any time; it shows the
note's first ~60 characters on hover. Read-only users (Delivery, Control
room) see the note without the buttons.

The text is client data: it is only held in this state while the popup
is open, never logged.
"""

import re

import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..utils import api_client, date_label

# Every page that can change a client status has this popup.
STATUS_ORIGINS = ("advisory", "client", "workspace", "workflow", "calendar")

# The two status routes: the item route and the per-CVE route.
_ITEM_PATH = re.compile(r"^/api/workflow/(?P<advisory>\d+)/(?P<client>\d+)/status$")
_CVE_PATH = re.compile(r"^/api/clients/(?P<client>\d+)/cves/[^/]+/tracking$")


def after_item_change(path: str, response: httpx.Response, origin: str, body: dict | None = None) -> list:
    """After a status change from any page (either route, also when a
    popup sent it): the note popup for each CVE it marked Affected (the
    API's newly_affected). body: the request's (the per-CVE route's
    advisory_id)."""
    if origin not in STATUS_ORIGINS:
        return []
    match = _ITEM_PATH.match(path) or _CVE_PATH.match(path)
    if match is None:
        return []
    try:
        data = response.json()
        cve_ids = list(data.get("newly_affected") or [])
        advisory_id = int(match.groupdict().get("advisory") or (body or {}).get("advisory_id")
                          or data.get("advisory_id") or 0)
    except (ValueError, AttributeError, TypeError):
        return []
    if not cve_ids or not advisory_id:
        return []
    return [VersionNoteState.open_after_affected(int(match["client"]), advisory_id, cve_ids, origin)]


class VersionNoteState(rx.State):
    open: bool = False
    # "after_affected": opened by marking Affected (Skip / Save);
    # "view": the row's icon (Close / Save / Clear).
    kind: str = ""
    # note_*: plain names would clash with the pages' route args.
    note_client_id: int = 0
    note_advisory_id: int = 0
    note_cve_id: str = ""
    heading: str = ""
    exists: bool = False
    is_affected: bool = False
    updated_note: str = ""
    note: str = ""
    error: str = ""
    saving: bool = False
    loading: bool = False
    # The other CVEs still to ask about (item changes).
    queue: list[str] = []
    # The page to reload afterwards (see patch_schedule._after_save).
    origin: str = ""
    changed: bool = False

    async def _load(self, client_id: int, advisory_id: int, cve_id: str) -> None:
        self.note_client_id, self.note_advisory_id, self.note_cve_id = int(client_id), int(advisory_id), str(cve_id)
        self.error, self.saving, self.loading = "", False, True
        self.heading, self.updated_note = cve_id, ""
        self.note = ""
        self.exists = False
        self.open = True
        try:
            async with api_client(state=self) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/clients/{self.note_client_id}/cves/{self.note_cve_id}/version-note",
                    params={"advisory_id": self.note_advisory_id},
                )
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            self.error = f"Couldn't load the note: {exc}"
            return
        finally:
            self.loading = False

        self.heading = f"{data['cve_id']} · {data['advisory_reference']} · {data['client_name']}"
        self.is_affected = bool(data.get("is_affected"))
        self.exists = bool(data.get("exists"))
        if self.exists:
            self.note = str(data.get("note") or "")
            if data.get("updated_at"):
                self.updated_note = (
                    f"Last changed by {data.get('updated_by') or 'former user'}, {date_label(data['updated_at'])}"
                )

    @rx.event
    async def open_note(self, client_id: int, advisory_id: int, cve_id: str, origin: str):
        """The row's icon."""
        self.kind, self.origin, self.queue, self.changed = "view", origin, [], False
        await self._load(client_id, advisory_id, cve_id)

    @rx.event
    async def open_after_affected(self, client_id: int, advisory_id: int, cve_ids: list[str], origin: str):
        """After marking Affected: one CVE after the other."""
        cve_ids = [str(cve) for cve in cve_ids or []]
        if not cve_ids:
            return
        # Reloaded on close even after Skip: a note kept from before
        # shows again on the row.
        self.kind, self.origin, self.changed = "after_affected", origin, True
        self.queue = cve_ids[1:]
        await self._load(client_id, advisory_id, cve_ids[0])

    @rx.event
    def set_note(self, value: str):
        self.note = value

    async def _next(self):
        """The next CVE in the queue, or close (and reload the page when
        something was saved)."""
        if self.queue:
            following, self.queue = self.queue[0], self.queue[1:]
            await self._load(self.note_client_id, self.note_advisory_id, following)
            return None
        self.open = False
        if self.changed:
            from .patch_schedule import _after_save
            return _after_save(self.origin, "Note saved.")
        return None

    @rx.event
    async def skip(self):
        """Nothing is sent."""
        return await self._next()

    @rx.event
    async def set_open(self, value: bool):
        if not value:
            self.queue = []
            return await self._next()

    @rx.event
    async def save(self):
        self.saving, self.error = True, ""
        body = {"advisory_id": self.note_advisory_id, "note": self.note}
        try:
            async with api_client(state=self) as client:
                response = await client.put(
                    f"{API_BASE_URL}/api/clients/{self.note_client_id}/cves/{self.note_cve_id}/version-note", json=body,
                )
            if response.status_code >= 400:
                from .patch_schedule import _error_text
                self.error = _error_text(response)
                return
        except httpx.HTTPError as exc:
            self.error = str(exc)
            return
        finally:
            self.saving = False
        self.changed = True
        return await self._next()

    @rx.event
    async def clear(self):
        self.saving, self.error = True, ""
        try:
            async with api_client(state=self) as client:
                response = await client.delete(
                    f"{API_BASE_URL}/api/clients/{self.note_client_id}/cves/{self.note_cve_id}/version-note",
                    params={"advisory_id": self.note_advisory_id},
                )
            if response.status_code >= 400:
                from .patch_schedule import _error_text
                self.error = _error_text(response)
                return
        except httpx.HTTPError as exc:
            self.error = str(exc)
            return
        finally:
            self.saving = False
        self.changed = True
        return await self._next()
