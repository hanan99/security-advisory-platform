from datetime import datetime
from zoneinfo import ZoneInfo

import reflex as rx

from ..config import API_BASE_URL
from ..types import HealthVendor, HealthWindow, HealthWindowVendor
from ..utils import api_client


LOCAL_TIMEZONE = ZoneInfo(
    "Europe/Rome"
)

STATUS_COLORS = {
    "ok": "green",
    "success": "green",
    "partial": "amber",
    "running": "blue",
    "failed": "red",
    "interrupted": "red",
    "never": "gray",
}

# Each vendor's own public list of security advisories / CVEs, by the
# collector slug the API reports (System Health's vendor names link
# here). A vendor missing from this list is shown without a link.
VENDOR_SITES = {
    "cisco": "https://sec.cloudapps.cisco.com/security/center/publicationListing.x",
    "citrix": (
        "https://support.citrix.com/support-home/topic-article-list"
        "?trendingCategory=20&trendingTopicName=Security%20Bulletin"
    ),
    "commvault": "https://documentation.commvault.com/securityadvisories/",
    "fortinet": "https://fortiguard.fortinet.com/psirt",
    "hpe": "https://support.hpe.com/connect/s/securitybulletinlibrary",
    "ivanti": "https://www.ivanti.com/blog/topics/security-advisory",
    "manageengine": "https://www.manageengine.com/security/advisory/",
    "microsoft": "https://msrc.microsoft.com/update-guide/vulnerability",
    "nutanix": "https://portal.nutanix.com/page/security/security-advisories/list",
    "paloalto": "https://security.paloaltonetworks.com/",
    "qnap": "https://www.qnap.com/en/security-advisories",
    "rubrik": "https://www.rubrik.com/advisories",
    "ruckus": "https://support.ruckuswireless.com/security_bulletins",
    "trendmicro": "https://success.trendmicro.com/en-US/vulnerability-response",
    "veeam": "https://www.veeam.com/knowledge-base.html?type=security",
    "vmware": "https://support.broadcom.com/web/ecx/security-advisory?segment=VC",
}

JOB_LABELS = {
    "collection-window": "Window",
    "catch-up": "Catch-up",
}


def _parse_time(
    value: str | None,
) -> datetime | None:
    if not value:
        return None

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        return None


def format_time(
    value: str | None,
) -> str:
    timestamp = _parse_time(value)

    if timestamp is None:
        return "—"

    return timestamp.astimezone(
        LOCAL_TIMEZONE
    ).strftime("%d-%m-%Y %H:%M")


def format_duration(
    seconds: int | float | None,
) -> str:
    if seconds is None:
        return "—"

    seconds = int(seconds)

    if seconds < 60:
        return f"{seconds}s"

    minutes, seconds = divmod(seconds, 60)

    if minutes < 60:
        return f"{minutes}m {seconds:02d}s"

    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def status_label(
    status: str,
) -> str:
    return "ok" if status == "success" else status


class SystemHealthState(rx.State):
    loading: bool = False
    error_message: str = ""
    loaded: bool = False

    ok: bool = True
    problems: list[str] = []

    windows: list[HealthWindow] = []
    vendors: list[HealthVendor] = []

    backup_status: str = ""
    backup_color: str = "gray"
    backup_last_run: str = "—"
    backup_duration: str = "—"
    backup_last_success: str = "—"
    backup_restore_test: str = "—"
    backup_kept: str = "—"
    backup_summary: str = ""
    backup_overdue: bool = False

    # The monthly product sync.
    product_sync_status: str = ""
    product_sync_color: str = "gray"
    product_sync_last_run: str = "—"
    product_sync_duration: str = "—"
    product_sync_last_success: str = "—"
    product_sync_added: str = "—"
    product_sync_summary: str = ""
    product_sync_overdue: bool = False
    next_product_sync: str = "—"

    # The nightly audit log retention.
    audit_retention_status: str = ""
    audit_retention_color: str = "gray"
    audit_retention_last_run: str = "—"
    audit_retention_last_success: str = "—"
    audit_retention_summary: str = ""
    audit_retention_overdue: bool = False
    next_audit_retention: str = "—"

    next_window: str = "—"
    window_times: str = ""
    next_backup: str = "—"
    schedule_note: str = ""

    generated_at: str = ""


    @rx.var
    def problem_count(self) -> int:
        return len(self.problems)


    def _window_vendor(
        self,
        vendor: dict,
    ) -> HealthWindowVendor:
        fetched = vendor.get("fetched")
        saved = vendor.get("saved")

        return {
            "vendor": str(vendor.get("vendor") or ""),
            "status": status_label(
                str(vendor.get("status") or "")
            ),
            "color": STATUS_COLORS.get(
                str(vendor.get("status") or ""),
                "gray",
            ),
            "result": str(vendor.get("result") or ""),
            "duration": format_duration(
                vendor.get("seconds")
            ),
            "counts": (
                f"{fetched} fetched, {saved} saved"
                if fetched is not None
                else "—"
            ),
            "error_message": str(
                vendor.get("error_message") or ""
            ),
            "info_message": str(
                vendor.get("info_message") or ""
            ),
        }


    def _window(
        self,
        window: dict,
    ) -> HealthWindow:
        status = str(window.get("status") or "")

        return {
            "id": int(window.get("id") or 0),
            "kind": JOB_LABELS.get(
                str(window.get("job") or ""),
                str(window.get("job") or ""),
            ),
            "started": format_time(
                window.get("started_at")
            ),
            "duration": format_duration(
                window.get("duration_seconds")
            ),
            "status": status,
            "color": STATUS_COLORS.get(status, "gray"),
            "summary": str(window.get("summary") or ""),
            "vendors": [
                self._window_vendor(vendor)
                for vendor in window.get("vendors") or []
            ],
        }


    def _vendor(
        self,
        vendor: dict,
    ) -> HealthVendor:
        status = str(vendor.get("status") or "")

        return {
            "vendor": str(vendor.get("vendor") or ""),
            "site_url": VENDOR_SITES.get(str(vendor.get("slug") or ""), ""),
            "status": status_label(status),
            "color": STATUS_COLORS.get(status, "gray"),
            "overdue": bool(vendor.get("overdue")),
            "last_run": format_time(
                vendor.get("last_run_at")
            ),
            "last_success": format_time(
                vendor.get("last_success_at")
            ),
            "error_message": str(
                vendor.get("error_message") or ""
            ),
            "info_message": str(
                vendor.get("info_message") or ""
            ),
        }


    def _apply(
        self,
        data: dict,
    ):
        self.ok = bool(data.get("ok"))
        self.problems = [
            str(problem)
            for problem in data.get("problems") or []
        ]

        self.windows = [
            self._window(window)
            for window in data.get("windows") or []
        ]

        self.vendors = [
            self._vendor(vendor)
            for vendor in data.get("vendors") or []
        ]

        backup = data.get("backup") or {}
        self.backup_status = str(
            backup.get("status") or "never"
        )
        self.backup_color = STATUS_COLORS.get(
            self.backup_status,
            "gray",
        )
        self.backup_last_run = format_time(
            backup.get("last_run_at")
        )
        self.backup_duration = format_duration(
            backup.get("duration_seconds")
        )
        self.backup_last_success = format_time(
            backup.get("last_success_at")
        )
        restore_test = backup.get("restore_test_passed")
        self.backup_restore_test = (
            "—"
            if restore_test is None
            else ("Yes" if restore_test else "No")
        )
        kept = backup.get("backups_kept")
        self.backup_kept = (
            "—" if kept is None else str(kept)
        )
        self.backup_summary = str(
            backup.get("summary") or ""
        )
        self.backup_overdue = bool(
            backup.get("overdue")
        )

        product_sync = data.get("product_sync") or {}
        self.product_sync_status = str(product_sync.get("status") or "never")
        self.product_sync_color = STATUS_COLORS.get(self.product_sync_status, "gray")
        self.product_sync_last_run = format_time(product_sync.get("last_run_at"))
        self.product_sync_duration = format_duration(product_sync.get("duration_seconds"))
        self.product_sync_last_success = format_time(product_sync.get("last_success_at"))
        added = product_sync.get("products_added")
        self.product_sync_added = "—" if added is None else str(added)
        self.product_sync_summary = str(product_sync.get("summary") or "")
        self.product_sync_overdue = bool(product_sync.get("overdue"))

        audit_retention = data.get("audit_retention") or {}
        self.audit_retention_status = str(audit_retention.get("status") or "never")
        self.audit_retention_color = STATUS_COLORS.get(self.audit_retention_status, "gray")
        self.audit_retention_last_run = format_time(audit_retention.get("last_run_at"))
        self.audit_retention_last_success = format_time(audit_retention.get("last_success_at"))
        self.audit_retention_summary = str(audit_retention.get("summary") or "")
        self.audit_retention_overdue = bool(audit_retention.get("overdue"))

        schedule = data.get("schedule") or {}
        self.next_product_sync = format_time(schedule.get("next_product_sync_at"))
        self.next_audit_retention = format_time(schedule.get("next_audit_retention_at"))
        self.next_window = format_time(
            schedule.get("next_window_at")
        )
        self.window_times = ", ".join(
            schedule.get("window_times") or []
        )
        self.next_backup = format_time(
            schedule.get("next_backup_at")
        )
        delay = schedule.get("backup_random_delay_minutes") or 0
        if delay and self.next_backup != "—":
            self.next_backup += f" (+ up to {delay} min)"

        if not schedule.get("collect_timer"):
            self.schedule_note = (
                "The collection timer file couldn't be read."
            )
        elif schedule.get("next_window_at") is None:
            self.schedule_note = (
                "The collection timer has times this page "
                "can't compute."
            )
        else:
            self.schedule_note = ""

        self.generated_at = format_time(
            data.get("generated_at")
        )


    @rx.event
    async def load_health(self):
        self.loading = True
        self.error_message = ""
        yield

        try:
            async with api_client(
                state=self,
                timeout=20.0,
            ) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/system-health/",
                )

                response.raise_for_status()

                self._apply(
                    response.json()
                )

            self.loaded = True

            # Keep the sidebar indicator in step with what the page shows.
            sidebar = await self.get_state(
                SidebarHealthState
            )
            sidebar.problem_count = len(
                self.problems
            )

        except Exception as exc:
            self.error_message = (
                f"Couldn't load the system health: {exc}"
            )

        finally:
            self.loading = False


class SidebarHealthState(rx.State):
    """The warning indicator on the sidebar's System Health link,
    loaded when the sidebar mounts (every page)."""

    problem_count: int = 0


    @rx.event
    async def load_summary(self):
        try:
            async with api_client(
                state=self,
                timeout=10.0,
            ) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/system-health/summary",
                )

                response.raise_for_status()

                self.problem_count = int(
                    response.json().get("problem_count")
                    or 0
                )

        except Exception:
            # The indicator is a hint; the page itself shows errors.
            pass
