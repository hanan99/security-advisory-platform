# app/scripts/trendmicro/run_trendmicro.py

from app.collectors.trendmicro import TrendMicroCollector
from app.scripts.trendmicro.add_trendmicro_products import (
    sync_trendmicro_products,
)
from app.services.collection_cycle import run_collection_cycle


def main():
    # Run with the collector's default (full-year) lookback every time,
    # not a short "delta" window. The persistence layer re-syncs each
    # advisory's full CVE/product set on every save, so a narrow window
    # would silently drop CVEs from bulletins not touched that day. A
    # full rescan is cheap (CVE-level dedup, idempotent upserts) and safe
    # to run daily via cron -- unchanged advisories are simply no-ops.
    result = run_collection_cycle(
        TrendMicroCollector(),
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_trendmicro_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"Trend Micro product line sync failed: {exc}")


if __name__ == "__main__":
    main()
