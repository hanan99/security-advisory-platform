from app.collectors.ubuntu import UbuntuCollector
from app.services.collection_cycle import (
    run_collection_cycle,
)


def main():
    result = run_collection_cycle(
        UbuntuCollector(
            lookback_days=2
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


if __name__ == "__main__":
    main()