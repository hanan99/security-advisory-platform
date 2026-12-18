from app.collectors.fortinet import FortinetCollector
from app.services.collection_cycle import (
    run_collection_cycle,
)
from app.services.detection_report import (
    format_detection_report,
)
from app.scripts.fortinet.add_fortinet_products import (
    sync_fortinet_products,
)

def main():
    result = run_collection_cycle(
        FortinetCollector(),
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
    print(
        f"Started: {result.run.started_at}"
    )
    print(
        f"Finished: {result.run.finished_at}"
    )

    try:
        added = sync_fortinet_products()
        print(f"Product list added: {added}")
    except Exception as exc:
        print(f"Fortinet product list sync failed: {exc}")

    print()
    print("Detection summary")
    print(
        "New relevant:",
        len(result.summary.new_relevant),
    )
    print(
        "New priority:",
        len(result.summary.new_priority),
    )
    print(
        "Updated relevant:",
        len(result.summary.updated_relevant),
    )
    print(
        "Updated priority:",
        len(result.summary.updated_priority),
    )

    print()
    print(
        format_detection_report(
            result.summary,
            vendor=result.run.vendor,
        )
    )


if __name__ == "__main__":
    main()