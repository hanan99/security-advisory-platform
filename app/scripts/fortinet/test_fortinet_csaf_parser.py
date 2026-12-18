import json
from pathlib import Path

from app.collectors.fortinet import (
    FortinetCollector,
)


def main():
    fixture_path = Path(
        "tests/fixtures/fortinet/"
        "FG-IR-26-160.json"
    )

    data = json.loads(
        fixture_path.read_text(
            encoding="utf-8"
        )
    )

    advisory = (
        FortinetCollector
        ._parse_csaf_document(
            data
        )
    )

    print("=" * 80)

    print(
        "Advisory ID:",
        advisory.advisory_id,
    )

    print(
        "Title:",
        advisory.title,
    )

    print(
        "CVEs:",
        advisory.cves,
    )

    print(
        "CVSS:",
        advisory.cvss,
    )

    print(
        "Severity:",
        advisory.severity,
    )

    print(
        "Published:",
        advisory.published_at,
    )

    print(
        "Updated:",
        advisory.updated_at,
    )

    print(
        "Source type:",
        advisory.source_type,
    )

    print(
        "Source URL:",
        advisory.source_url,
    )

    print(
        "\nProducts:"
    )

    for product in advisory.products:
        print("-" * 80)

        print(
            "Name:",
            product.name,
        )

        print(
            "Affected:",
            product.affected_versions,
        )

        print(
            "Not affected:",
            product.not_affected_versions,
        )

        print(
            "Remediation:",
            product.remediation,
        )


if __name__ == "__main__":
    main()