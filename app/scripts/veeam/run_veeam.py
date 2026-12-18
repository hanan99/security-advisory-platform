from app.collectors.veeam import VeeamCollector
from app.scripts.veeam.add_veeam_products import sync_veeam_products
from app.services.collection_cycle import run_collection_cycle


def main():
    result = run_collection_cycle(
        VeeamCollector(),
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_veeam_products()
        print(f"Products added: {added}")
    except Exception as exc:
        print(f"Veeam product sync failed: {exc}")


if __name__ == "__main__":
    main()
