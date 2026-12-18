import reflex as rx
from ..config import API_BASE_URL
from ..constants import advisory_status_label
from ..utils import api_client, detected_label
from ..types import WorkItem
from .list_status import ListStatusMixin, set_row_status
from .workflow_page import work_item

# Rows shown in Today's CVEs and the Priority Queue; "Show all" opens
# the full list.
CARD_ROWS = 3

# CVE IDs shown on a card row before "+N more".
CARD_CVES = 3

# The "Advisories (last 30 days)" card: published OR updated in the last
# RECENT_DAYS days, the API's last_days rule (the Advisories page's
# "Last 30 days" preset).
RECENT_DAYS = 30
# The "Last 7 days" card: Today's CVEs over this many Europe/Rome days,
# today included -- weekends and holidays aren't missed.
RECENT_DETECTED_DAYS = 7
# Work in progress: at most this many in its scrolling box ("Show all"
# opens the Workflow page with all of them).
WORK_LIST_LIMIT = 100
# "To check": the newest this many (the box shows about this many, then
# scrolls; "Show all" opens the Advisories page with all of them).
TO_CHECK_ROWS = 5
# The Advisories page's filters for "To check": the card asks the API
# with these, and "Show all" opens the page with the same ones, so the
# page's total is the card's count. Monitoring is not part of it.
TO_CHECK_PARAMS = {
    "potential_clients": True,
    "workflow_status": "NEW",
    "sort_by": "detected_at",
    "sort_order": "desc",
}


def _cvss_text(item: dict) -> str:
    """"CVSS 9.8", "CVSS N/A" (no score, set by hand) or "No CVSS"."""
    if item.get("cvss_na"):
        return "CVSS N/A"
    if item.get("cvss") is not None:
        return f"CVSS {item['cvss']}"
    return "No CVSS"


def _to_check_row(item: dict) -> dict[str, str]:
    """One row of "To check": no client names, only how many."""
    clients = int(item.get("potential_clients") or 0)
    return {
        "id": str(item["id"]),
        "vendor": str(item.get("vendor") or ""),
        "advisory_id": str(item.get("advisory_id") or ""),
        "title": str(item.get("title") or ""),
        "cvss": _cvss_text(item),
        "severity": str(item.get("severity") or "Unknown"),
        "clients": f"{clients} client{'' if clients == 1 else 's'}",
        # The workflow dropdown (always New here until changed).
        "status": advisory_status_label(item.get("workflow_status")),
        "detected": detected_label(item.get("detected_at")),
        "href": f"/advisories/{item['id']}",
    }

def _card_row(
    item: dict,
    *,
    db_id,
    advisory_id: str,
    label: str = "",
    detected: str = "",
) -> dict[str, str]:
    """One row of Today's CVEs or the Priority Queue, the same fields for
    both cards. `details` is the third line: the CVEs (without the
    advisory's own ID when the advisory is that CVE) and the CVSS."""
    cves = [
        cve for cve in item.get("cves") or []
        if cve != advisory_id
    ]
    cve_text = ", ".join(cves[:CARD_CVES]) + (
        f" +{len(cves) - CARD_CVES} more"
        if len(cves) > CARD_CVES
        else ""
    )
    cvss = _cvss_text(item)
    return {
        "id": str(db_id),
        "vendor": str(item.get("vendor") or ""),
        "advisory_id": advisory_id,
        "title": str(item.get("title") or ""),
        "details": " · ".join(part for part in (cve_text, cvss) if part),
        "severity": str(item.get("severity") or "Unknown"),
        "status": advisory_status_label(item.get("workflow_status")),
        # "New" / "Updated" (Today's CVEs); empty in the Priority Queue.
        "label": label,
        # When our system detected today's change, "13-10-2026 07:32" (Today's
        # CVEs: why it's there); empty in the Priority Queue.
        "detected": detected,
        "href": f"/advisories/{db_id}",
    }


class DashboardState(ListStatusMixin, rx.State):
    # Advisories published OR updated in the last RECENT_DAYS days.
    recent_advisories: int = 0
    # Client items whose status is Reviewing / Scheduled (the Workflow
    # page filtered to that status has exactly this many).
    in_review: int = 0
    scheduled: int = 0
    loading: bool = False
    error_message: str = ""

    # Today's CVEs: advisories for monitored products that our system
    # created or really updated today (Europe/Rome). The newest few, and
    # how many there are in all.
    today_cves: list[dict[str, str]] = []
    # "Last 7 days": Today's CVEs' rules over RECENT_DETECTED_DAYS days.
    week_total: int = 0
    week_cves: list[dict[str, str]] = []
    today_total: int = 0
    # "To check": New advisories with at least one potentially affected
    # client (any client has the vendor; monitoring not needed), newest
    # detected first. The newest few, and how many in all.
    to_check_items: list[dict[str, str]] = []
    to_check_total: int = 0
    applicable_advisories: int = 0
    monitored_products: int = 0
    # Work in progress, all employees: open items someone is on (current
    # stage), the newest 5 assignments, and how many in all (= the
    # Workflow page with "All employees (assigned)" and Open).
    work_items: list[WorkItem] = []
    work_total: int = 0




    def _after_status_change(self, advisory_id: int, label: str):
        """The rows change at once (a To check row that's no longer New
        leaves it), then the cards reload for their counts."""
        self.today_cves = set_row_status(self.today_cves, advisory_id, label)
        self.week_cves = set_row_status(self.week_cves, advisory_id, label)
        if label != advisory_status_label("NEW"):
            before = len(self.to_check_items)
            self.to_check_items = [
                row for row in self.to_check_items if row["id"] != str(advisory_id)
            ]
            self.to_check_total = max(0, self.to_check_total - (before - len(self.to_check_items)))
        return DashboardState.load_dashboard

    @rx.event
    async def load_dashboard(self):
        self.loading = True
        self.error_message = ""

        try:
            async with api_client(
                state=self,
            ) as client:
                # --------------------------------------
                # Advisories (last 30 days): the API's
                # last_days rule, the same request the
                # Advisories page makes for its preset
                # --------------------------------------
                response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                    ),
                    params={
                        "last_days": RECENT_DAYS,
                        "limit": 1,
                        "offset": 0,
                    },
                )

                response.raise_for_status()

                self.recent_advisories = (
                    response.json().get(
                        "total",
                        0,
                    )
                )

                # --------------------------------------
                # To check: the Advisories page's own
                # query, so "Show all" has the same total
                # --------------------------------------
                to_check_response = await client.get(
                    f"{API_BASE_URL}/api/advisories/",
                    params={**TO_CHECK_PARAMS, "limit": TO_CHECK_ROWS, "offset": 0},
                )
                to_check_response.raise_for_status()
                to_check = to_check_response.json()
                self.to_check_total = to_check.get("total", 0)
                self.to_check_items = [
                    _to_check_row(item) for item in to_check.get("items", [])
                ]

                # --------------------------------------
                # Today's CVEs (monitored products): the
                # newest 3, and the count of all of them
                # --------------------------------------
                today_response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisory-events/today"
                    ),
                    params={
                        "limit": CARD_ROWS,
                        "relevant_only": True,
                    },
                )

                today_response.raise_for_status()

                today = today_response.json()

                self.today_total = today.get(
                    "total",
                    0,
                )

                self.today_cves = [
                    _card_row(
                        item,
                        db_id=item["advisory_id"],
                        advisory_id=str(item["vendor_advisory_id"]),
                        label=str(item["label"]),
                        detected=detected_label(item.get("detected_at")),
                    )
                    for item in today.get(
                        "items",
                        [],
                    )
                ]

                # --------------------------------------
                # Last 7 days (monitored products): the
                # newest 3, and the count of all of them
                # --------------------------------------
                week_response = await client.get(
                    f"{API_BASE_URL}/api/advisory-events/recent",
                    params={
                        "days": RECENT_DETECTED_DAYS,
                        "limit": CARD_ROWS,
                        "relevant_only": True,
                    },
                )
                week_response.raise_for_status()
                week = week_response.json()
                self.week_total = week.get("total", 0)
                self.week_cves = [
                    _card_row(
                        item,
                        db_id=item["advisory_id"],
                        advisory_id=str(item["vendor_advisory_id"]),
                        label=str(item["label"]),
                        detected=detected_label(item.get("detected_at")),
                    )
                    for item in week.get("items", [])
                ]

                # --------------------------------------
                # Applicable
                # --------------------------------------
                applicable_response = await client.get(
                    (
                        f"{API_BASE_URL}/"
                        "api/advisories/"
                    ),
                    params={
                        "workflow_status": (
                            "APPLICABLE"
                        ),
                        "limit": 1,
                        "offset": 0,
                    },
                )

                applicable_response.raise_for_status()

                applicable_data = (
                    applicable_response.json()
                )

                self.applicable_advisories = (
                    applicable_data.get(
                        "total",
                        0,
                    )
                )

                # --------------------------------------
                # Monitored products
                # --------------------------------------
                monitored_response = (
                    await client.get(
                        (
                            f"{API_BASE_URL}/"
                            "api/monitored-products/"
                        )
                    )
                )

                monitored_response.raise_for_status()

                monitored_data = (
                    monitored_response.json()
                )

                if isinstance(
                    monitored_data,
                    list,
                ):
                    monitored_items = (
                        monitored_data
                    )
                else:
                    monitored_items = (
                        monitored_data.get(
                            "value",
                            monitored_data.get(
                                "items",
                                [],
                            ),
                        )
                    )

                self.monitored_products = sum(
                    1
                    for item
                    in monitored_items
                    if item.get(
                        "enabled",
                        False,
                    )
                )

                # --------------------------------------
                # Client work (the Workflow page's own
                # counts): "In review", "Scheduled", and
                # everyone's "Work in progress"
                # --------------------------------------
                work_response = await client.get(
                    f"{API_BASE_URL}/api/workflow/summary"
                )

                work_response.raise_for_status()

                work = work_response.json()

                self.in_review = int(work.get("in_review") or 0)
                self.scheduled = int(work.get("scheduled") or 0)
                self.work_total = int(work.get("work_total") or 0)

                # Work in progress: the card's scrolling list -- the
                # Workflow page's own query (everyone's open items someone
                # is on), newest assignments first.
                work_list_response = await client.get(
                    f"{API_BASE_URL}/api/workflow/",
                    params=[
                        ("employee", "assigned"),
                        ("status", "OPEN"),
                        ("sort", "assigned"),
                        ("limit", WORK_LIST_LIMIT),
                    ],
                )
                work_list_response.raise_for_status()
                work_list = work_list_response.json()
                self.work_total = int(work_list.get("total") or 0)
                self.work_items = [
                    work_item(item)
                    for item in work_list.get("items", [])
                ]

        except Exception as exc:
            self.error_message = str(
                exc
            )

        finally:
            self.loading = False
