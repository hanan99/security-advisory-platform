# app/scripts/paloalto/run_paloalto.py

from app.collectors.paloalto import (
    PaloAltoCollector,
)
from app.services.collection_cycle import (
    run_collection_cycle,
)


def main():
    result = run_collection_cycle(
        PaloAltoCollector(
            lookback_days=7
        ),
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


if __name__ == "__main__":
    main()
