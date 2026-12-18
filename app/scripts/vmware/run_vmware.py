from app.collectors.vmware import VMwareCollector
from app.scripts.vmware.add_vmware_products import sync_vmware_products
from app.services.collection_cycle import run_collection_cycle

def main():
    result = run_collection_cycle(
        # Default: current calendar year (Jan 1 -> now), broad enough to
        # find infrequently-updated Tools advisories without reaching
        # back across the year boundary the way a rolling 365-day window
        # would.
        VMwareCollector(),
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_vmware_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"VMware product line sync failed: {exc}")

if __name__ == "__main__":
    main()
