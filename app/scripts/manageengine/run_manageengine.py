# app/scripts/manageengine/run_manageengine.py

from app.collectors.manageengine import (
    ManageEngineCollector,
)
from app.services.collection_cycle import (
    run_collection_cycle,
)
from app.scripts.manageengine.add_manageengine_products import (
    sync_manageengine_products,
)


def main():
    result = run_collection_cycle(
        ManageEngineCollector(),
        min_cvss=0.0,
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
        added = sync_manageengine_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"ManageEngine product line sync failed: {exc}")


if __name__ == "__main__":
    main()
