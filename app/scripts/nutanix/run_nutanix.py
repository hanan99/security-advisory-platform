from app.collectors.nutanix import NutanixCollector
from app.scripts.nutanix.add_nutanix_products import sync_nutanix_products
from app.services.collection_cycle import run_collection_cycle

def main():
    result = run_collection_cycle(
        NutanixCollector(),
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_nutanix_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"Nutanix product line sync failed: {exc}")

if __name__ == "__main__":
    main()
