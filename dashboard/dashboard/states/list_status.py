"""The advisory workflow status as a dropdown in lists (dashboard cards
Today's CVEs / Last 7 days / To check, the Advisories page).

The same calls as the advisory page's dropdown (AdvisoryDetailState), so
the same rules: PUT /api/advisories/{id}/tracking does the audit entry,
the workflow history (DB triggers), the Not applicable client marks and
their revert, and auto-completion. All five statuses, as on the advisory
page; only Not applicable asks first, with the counts from
/clients/not-applicable-preview (Completed has no confirmation there
either).

A mixin, so each page has its own dialog and error; the page says what to
reload after a change (_after_status_change). Only CVE users get the
dropdown; the API refuses anyone else (403) whatever the browser sends.
"""

import reflex as rx

from ..config import API_BASE_URL
from ..constants import ADVISORY_STATUS_BY_LABEL, ADVISORY_STATUS_LABELS
from ..utils import api_client

# What the list dropdown offers: the advisory page's five statuses.
LIST_STATUS_LABELS = list(ADVISORY_STATUS_LABELS.values())
NOT_APPLICABLE_LABEL = ADVISORY_STATUS_LABELS["NOT_APPLICABLE"]


def set_row_status(rows: list[dict], advisory_id: int, label: str) -> list[dict]:
    """rows with the advisory's "status" set to label (rows keep their
    other fields; ids compared as text, the cards keep them as text)."""
    return [
        {**row, "status": label} if str(row.get("id")) == str(advisory_id) else row
        for row in rows
    ]


def error_text(response) -> str:
    """The API's message (a 403 never gets here: api_client raises
    "Your account is read-only." for it, as on every page)."""
    try:
        detail = response.json().get("detail")
    except Exception:
        detail = None
    return detail if isinstance(detail, str) else f"Couldn't change the status (error {response.status_code})."


class ListStatusMixin(rx.State, mixin=True):
    status_error: str = ""
    # The Not applicable confirmation (one advisory at a time).
    row_na_open: bool = False
    row_na_advisory_id: int = 0
    row_na_rows_to_mark: int = 0
    row_na_clients_to_mark: int = 0
    row_na_clients_with_work: int = 0

    def _after_status_change(self, advisory_id: int, label: str):
        """Update the page's rows at once and return what to reload
        (counts, rows leaving a filtered list)."""
        raise NotImplementedError

    @rx.event
    async def change_row_status(self, advisory_id, current_label: str, label: str):
        self.status_error = ""
        value = ADVISORY_STATUS_BY_LABEL.get(label)
        if label not in LIST_STATUS_LABELS or value is None or label == current_label:
            return
        advisory_id = int(advisory_id)
        if label == NOT_APPLICABLE_LABEL:
            try:
                async with api_client(state=self) as client:
                    response = await client.get(
                        f"{API_BASE_URL}/api/advisories/{advisory_id}/clients/not-applicable-preview"
                    )
                if response.status_code != 200:
                    self.status_error = error_text(response)
                    return
                data = response.json()
            except Exception as exc:
                self.status_error = str(exc)
                return
            self.row_na_advisory_id = advisory_id
            self.row_na_rows_to_mark = int(data.get("rows_to_mark") or 0)
            self.row_na_clients_to_mark = int(data.get("clients_to_mark") or 0)
            self.row_na_clients_with_work = int(data.get("clients_with_work") or 0)
            self.row_na_open = True
            return
        return await self._put_row_status(advisory_id, value)

    @rx.event
    async def confirm_row_not_applicable(self):
        self.row_na_open = False
        advisory_id, self.row_na_advisory_id = self.row_na_advisory_id, 0
        if advisory_id:
            return await self._put_row_status(advisory_id, "NOT_APPLICABLE")

    @rx.event
    def cancel_row_not_applicable(self):
        # The dropdown shows the unchanged status again.
        self.row_na_open = False
        self.row_na_advisory_id = 0

    async def _put_row_status(self, advisory_id: int, value: str):
        try:
            async with api_client(state=self) as client:
                response = await client.put(
                    f"{API_BASE_URL}/api/advisories/{advisory_id}/tracking",
                    json={"status": value},
                )
            if response.status_code != 200:
                self.status_error = error_text(response)
                return
            # Auto-completion may have made it Completed straight away.
            status = str(response.json().get("status") or value)
        except Exception as exc:
            self.status_error = str(exc)
            return
        return self._after_status_change(advisory_id, ADVISORY_STATUS_LABELS.get(status, status))
