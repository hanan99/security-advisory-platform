"""Run QNAP collector."""

from app.collectors.qnap import QnapCollector
from app.scripts.qnap.add_qnap_products import sync_qnap_products
from app.services.collection_cycle import run_collection_cycle

def main():
    result = run_collection_cycle(
        QnapCollector(),
        min_cvss=0.0,
    )
    print(f"\nVendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_qnap_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"QNAP product line sync failed: {exc}")

if __name__ == "__main__":
    main()
