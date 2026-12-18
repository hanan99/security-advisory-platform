"""
Collect RUCKUS bulletins and CVEs published or updated since a start date.

    python -m app.scripts.ruckus.run_ruckus                     # since 2026-01-01
    python -m app.scripts.ruckus.run_ruckus --since 2026-09-29  # daily run
"""

import argparse
from datetime import datetime, timezone

from app.collectors.base import default_window_start
from app.collectors.ruckus import RuckusCollector
from app.scripts.ruckus.add_ruckus_products import sync_ruckus_products
from app.services.collection_cycle import run_collection_cycle


def _parse_since(value: str) -> datetime:
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"Expected YYYY-MM-DD, got {value!r}"
        )


def main():
    parser = argparse.ArgumentParser(
        description="Collect RUCKUS security bulletins and CVEs.",
    )
    parser.add_argument(
        "--since",
        type=_parse_since,
        default=None,
        help=(
            "Collect items published or updated on/after this date "
            "(YYYY-MM-DD, default: 365 days ago)."
        ),
    )
    args = parser.parse_args()
    args.since = args.since or default_window_start()

    print(f"Since: {args.since:%Y-%m-%d}")

    result = run_collection_cycle(
        RuckusCollector(since=args.since),
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")

    try:
        added = sync_ruckus_products()
        print(f"Product lines added: {added}")
    except Exception as exc:
        print(f"RUCKUS product line sync failed: {exc}")


if __name__ == "__main__":
    main()
