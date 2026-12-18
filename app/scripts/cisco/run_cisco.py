from app.collectors.cisco import CiscoCollector
from app.scripts.cisco.add_cisco_products import sync_cisco_products
from app.services.collection_cycle import run_collection_cycle


def main():
    result = run_collection_cycle(
        CiscoCollector(),
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_cisco_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"Cisco product line sync failed: {exc}")


if __name__ == "__main__":
    main()
