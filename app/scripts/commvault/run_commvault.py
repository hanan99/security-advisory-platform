# app/scripts/commvault/run_commvault.py

from app.collectors.commvault import (
    CommvaultCollector,
)
from app.services.collection_cycle import (
    run_collection_cycle,
)
from app.scripts.commvault.add_commvault_products import (
    sync_commvault_products,
)


def main():
    result = run_collection_cycle(
        CommvaultCollector(
            lookback_days=14
        ),
        min_cvss=7.0,
    )

    print(
        f"Vendor: {result.run.vendor}"
    )
    print(
        f"Status: {result.run.status}"
    )
    print(
        f"Fetched: {result.run.fetched_count}"
    )
    print(
        f"Saved: {result.run.saved_count}"
    )
    print(
        f"Issues: {result.run.issue_count}"
    )

    try:
        added = sync_commvault_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"Commvault product line sync failed: {exc}")


if __name__ == "__main__":
    main()