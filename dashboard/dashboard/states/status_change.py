"""The ONE way every page changes a client status (advisory page, client
page, Workflow, My Workspace, Calendar): send_status_change sends the
change, and on the API's 409 opens the SAME popups -- the scheduling
dialog (planned date), the time popup (remediation time, 0 default,
Done on) or, for an Analysis only client, the small "Mark as Updated?"
confirmation -- which send it again with the answer and reload the page
(patch_schedule._after_save). Once saved, the version-note popup opens
for each CVE the change marked Affected (version_note.after_item_change).
The rules themselves are the API's (app/services/item_status.py): every
CVE of the advisory for the client but the Not affected ones, Delivery
optional time, Analysis only no time."""

from dataclasses import dataclass, field

import httpx

from ..config import API_BASE_URL
from ..utils import api_client


@dataclass
class StatusChange:
    # Events to return (a popup, or the note popups after a save); the
    # saved response (None: a popup took over, or an error); the error.
    events: list = field(default_factory=list)
    response: httpx.Response | None = None
    error: str = ""
    # The popup that took over: ("schedule" | "time" | "confirm", the API's
    # 409 detail).
    popup: tuple[str, dict] | None = None


def _error_text(response: httpx.Response) -> str:
    try:
        detail = response.json().get("detail")
    except ValueError:
        detail = None
    return str(detail or f"HTTP {response.status_code}")


async def send_status_change(state, path: str, body: dict, *, origin: str, heading: str, advisory_id: int,
                             client_id: int) -> StatusChange:
    """path: /api/workflow/{a}/{c}/status (item) or
    /api/clients/{c}/cves/{cve}/tracking (per CVE, body with advisory_id);
    origin: the page to reload after a popup; heading: the scheduling
    dialog's."""
    from .item_time import ConfirmUpdatedState, TimeSpentDialogState, time_spent_required, updated_confirm_required
    from .patch_schedule import ScheduleDialogState, planned_date_required
    from .version_note import after_item_change

    try:
        async with api_client(state=state) as client:
            response = await client.put(f"{API_BASE_URL}{path}", json=body)
    except httpx.HTTPError as exc:
        return StatusChange(error=f"Couldn't change the status: {exc}")
    # Nothing was saved: the change needs a planned date or the time; the
    # popup sends it again with it (its Cancel changes nothing).
    detail = planned_date_required(response)
    if detail is not None:
        return StatusChange(events=[ScheduleDialogState.open_status_change(
            path, body, int(advisory_id), int(client_id), heading, origin, detail)], popup=("schedule", detail))
    detail = time_spent_required(response)
    if detail is not None:
        return StatusChange(events=[TimeSpentDialogState.open_status_change(path, body, origin, detail)],
                            popup=("time", detail))
    # An Analysis only client (no time popup): "Mark as Updated?" first.
    detail = updated_confirm_required(response)
    if detail is not None:
        return StatusChange(events=[ConfirmUpdatedState.open_confirm(path, body, origin, detail)],
                            popup=("confirm", detail))
    if response.status_code >= 400:
        return StatusChange(error=_error_text(response))
    return StatusChange(events=list(after_item_change(path, response, origin, body)), response=response)
