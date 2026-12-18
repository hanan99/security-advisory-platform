from app.collectors.ivanti import IvantiCollector
from app.scripts.ivanti.add_ivanti_products import sync_ivanti_products
from app.services.collection_cycle import run_collection_cycle

def main():
    result = run_collection_cycle(
        IvantiCollector(),
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_ivanti_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"Ivanti product line sync failed: {exc}")

if __name__ == "__main__":
    main()
