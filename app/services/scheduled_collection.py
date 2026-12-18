"""
Scheduled collection (app/scripts/collect.py): every vendor, how each one
is told which window to collect, and which vendors may run at the same
time.

Window kinds:
    "since"     the collector takes a start date (since=)
    "lookback"  the collector takes a number of days (lookback_days=)
    "full"      always the collector's own default range. For Trend Micro
                and Veeam a narrow window changes what a record contains
                (CVEs / KB articles outside it are left out, and saving
                drops their links), and both read everything anyway.

Vendors marked rate_limited use NVD or OpenCVE; they all go in the same
lane, so no two of them ever run at the same time.

Ubuntu is no longer collected (removed 2026-10-23; its data deleted by
app/scripts/ubuntu_remove.py). Its collector (app/collectors/ubuntu.py)
stays in the repo unused: to collect it again, add back
VendorJob("ubuntu", "app.collectors.ubuntu:UbuntuCollector", "lookback")
and "ubuntu" in a lane (it was first in "sites-b"), and its entries in
dashboard/dashboard/constants.VENDORS and states/system_health.VENDOR_SITES.
"""

import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from importlib import import_module

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.base import BaseCollector, default_window_start
from app.db.models import CollectorRun


# Catch-up start for a vendor that never had a successful run, and the
# earliest any catch-up reaches back: the last 365 days, rolling
# (default_window_start; docs/collectors.md, problem 12).
def catch_up_default_start(now: datetime | None = None) -> datetime:
    return default_window_start(now)


# See lookback_days_for.
LOOKBACK_TOLERANCE = timedelta(minutes=10)


@dataclass(frozen=True)
class VendorJob:
    slug: str
    collector: str  # "module:Class"
    window: str  # "since" | "lookback" | "full"
    product_sync: str | None = None  # "module:function"
    rate_limited: bool = False  # uses NVD or OpenCVE

    def collector_class(self) -> type[BaseCollector]:
        return _load(self.collector)

    def build_collector(
        self,
        since: datetime,
        *,
        now: datetime | None = None,
    ) -> BaseCollector:
        cls = self.collector_class()
        if self.window == "since":
            return cls(since=since)
        if self.window == "lookback":
            return cls(lookback_days=lookback_days_for(since, now=now))
        return cls()

    def sync_products(self) -> int:
        if self.product_sync is None:
            return 0
        return _load(self.product_sync)()


JOBS = {
    job.slug: job
    for job in (
        VendorJob("cisco", "app.collectors.cisco:CiscoCollector", "lookback",
                  "app.scripts.cisco.add_cisco_products:sync_cisco_products"),
        VendorJob("citrix", "app.collectors.citrix:CitrixCollector", "lookback",
                  "app.scripts.citrix.add_citrix_products:sync_citrix_products"),
        VendorJob("commvault", "app.collectors.commvault:CommvaultCollector", "lookback",
                  "app.scripts.commvault.add_commvault_products:sync_commvault_products"),
        VendorJob("fortinet", "app.collectors.fortinet:FortinetCollector", "lookback",
                  "app.scripts.fortinet.add_fortinet_products:sync_fortinet_products"),
        VendorJob("hpe", "app.collectors.hpe:HPECollector", "lookback",
                  "app.scripts.hpe.add_hpe_products:sync_hpe_products"),
        VendorJob("ivanti", "app.collectors.ivanti:IvantiCollector", "lookback",
                  "app.scripts.ivanti.add_ivanti_products:sync_ivanti_products",
                  rate_limited=True),
        VendorJob("manageengine", "app.collectors.manageengine:ManageEngineCollector", "lookback",
                  "app.scripts.manageengine.add_manageengine_products:sync_manageengine_products",
                  rate_limited=True),
        VendorJob("microsoft", "app.collectors.microsoft:MicrosoftCollector", "since"),
        VendorJob("nutanix", "app.collectors.nutanix:NutanixCollector", "lookback",
                  "app.scripts.nutanix.add_nutanix_products:sync_nutanix_products"),
        VendorJob("paloalto", "app.collectors.paloalto:PaloAltoCollector", "lookback"),
        VendorJob("qnap", "app.collectors.qnap:QnapCollector", "lookback",
                  "app.scripts.qnap.add_qnap_products:sync_qnap_products"),
        VendorJob("rubrik", "app.collectors.rubrik:RubrikCollector", "lookback",
                  rate_limited=True),
        VendorJob("ruckus", "app.collectors.ruckus:RuckusCollector", "since",
                  "app.scripts.ruckus.add_ruckus_products:sync_ruckus_products",
                  rate_limited=True),
        VendorJob("trendmicro", "app.collectors.trendmicro:TrendMicroCollector", "full",
                  "app.scripts.trendmicro.add_trendmicro_products:sync_trendmicro_products",
                  rate_limited=True),
        VendorJob("veeam", "app.collectors.veeam:VeeamCollector", "full",
                  "app.scripts.veeam.add_veeam_products:sync_veeam_products"),
        VendorJob("vmware", "app.collectors.vmware:VMwareCollector", "lookback",
                  "app.scripts.vmware.add_vmware_products:sync_vmware_products"),
    )
}


# Lanes run at the same time; the vendors in a lane run one after
# another. The first lane holds every NVD/OpenCVE vendor (checked by
# check_lanes). Playwright vendors (citrix, hpe, manageengine, nutanix)
# are spread so at most one browser runs per lane.
LANES = (
    ("nvd-opencve", ("ivanti", "ruckus", "rubrik", "trendmicro", "manageengine")),
    ("sites-a", ("microsoft", "cisco", "fortinet", "citrix", "vmware", "paloalto")),
    ("sites-b", ("hpe", "nutanix", "qnap", "veeam", "commvault")),
)


def check_lanes(lanes=LANES, jobs=JOBS) -> None:
    """Every vendor in exactly one lane; all rate-limited vendors in the
    same lane."""
    placed = [slug for _, slugs in lanes for slug in slugs]
    if sorted(placed) != sorted(jobs):
        raise ValueError(f"lanes must list every vendor exactly once: {placed}")
    limited_lanes = {
        name
        for name, slugs in lanes
        for slug in slugs
        if jobs[slug].rate_limited
    }
    if len(limited_lanes) > 1:
        raise ValueError(f"NVD/OpenCVE vendors are split over lanes {sorted(limited_lanes)}")


def lookback_days_for(since: datetime, *, now: datetime | None = None) -> int:
    """Whole days back to `since`, rounded up -- ignoring the few seconds
    between the run picking the start and the vendor's process starting,
    so a 2-day window stays 2 days rather than 3."""
    now = now or datetime.now(timezone.utc)
    elapsed = now - since - LOOKBACK_TOLERANCE
    return max(1, math.ceil(elapsed / timedelta(days=1)))


def catch_up_starts(
    db: Session,
    jobs: dict[str, VendorJob],
    *,
    margin_days: int,
) -> dict[str, datetime]:
    """Per vendor: the start of its last successful run minus margin_days,
    or catch_up_default_start() (365 days back) if it never succeeded. A success through a
    fallback (VMware via CERT alerts) doesn't count: the window reaches
    back to the last full run of the vendor's own source."""
    names = {slug: job.collector_class().vendor for slug, job in jobs.items()}
    last_success = dict(
        db.execute(
            select(CollectorRun.vendor, func.max(CollectorRun.started_at))
            .where(CollectorRun.status == "success")
            .where(CollectorRun.via_fallback.is_(False))
            .where(CollectorRun.vendor.in_(names.values()))
            .group_by(CollectorRun.vendor)
        ).all()
    )

    default_start = catch_up_default_start()
    starts = {}
    for slug, name in names.items():
        started_at = last_success.get(name)
        if started_at is None:
            starts[slug] = default_start
            continue
        if started_at.tzinfo is None:
            started_at = started_at.replace(tzinfo=timezone.utc)
        starts[slug] = max(
            default_start,
            started_at - timedelta(days=margin_days),
        )
    return starts


def _load(target: str):
    module, name = target.split(":")
    return getattr(import_module(module), name)
