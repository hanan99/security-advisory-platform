"""
Collect Microsoft Security Update Guide CVEs released or revised since a
start date.

    python -m app.scripts.microsoft.run_microsoft                     # since 2026-01-01
    python -m app.scripts.microsoft.run_microsoft --since 2026-09-29  # daily run
"""

import argparse
from datetime import datetime, timezone

from app.collectors.microsoft import DEFAULT_SINCE, MicrosoftCollector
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
        description="Collect Microsoft Security Update Guide CVEs.",
    )
    parser.add_argument(
        "--since",
        type=_parse_since,
        default=DEFAULT_SINCE,
        help=(
            "Collect CVEs released or revised on/after this date "
            f"(YYYY-MM-DD, default {DEFAULT_SINCE:%Y-%m-%d})."
        ),
    )
    args = parser.parse_args()

    print(f"Since: {args.since:%Y-%m-%d}")

    result = run_collection_cycle(
        MicrosoftCollector(since=args.since),
        min_cvss=0.0,
    )

    print(f"Vendor: {result.run.vendor}")
    print(f"Status: {result.run.status}")
    print(f"Fetched: {result.run.fetched_count}")
    print(f"Saved: {result.run.saved_count}")
    print(f"Issues: {result.run.issue_count}")


if __name__ == "__main__":
    main()
