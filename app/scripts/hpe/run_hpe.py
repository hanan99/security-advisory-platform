from app.collectors.hpe import HPECollector
from app.scripts.hpe.add_hpe_products import sync_hpe_products
from app.services.collection_cycle import run_collection_cycle


def main():
    collector = HPECollector()
    result = run_collection_cycle(
        collector,
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")
    print(f"Re-dated old bulletins skipped: {len(collector.skipped_old)}")

    try:
        added = sync_hpe_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"HPE product line sync failed: {exc}")


if __name__ == "__main__":
    main()
