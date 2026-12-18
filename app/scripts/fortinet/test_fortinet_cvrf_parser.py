from pathlib import Path

from app.collectors.fortinet import (
    FortinetCollector,
)


FIXTURES = [
    Path(
        "tests/fixtures/fortinet/cvrf/"
        "FG-IR-26-160.xml"
    ),
    Path(
        "tests/fixtures/fortinet/cvrf/"
        "FG-IR-26-163.xml"
    ),
    Path(
        "tests/fixtures/fortinet/cvrf/"
        "FG-IR-26-154.xml"
    ),
]


def main():
    for fixture in FIXTURES:
        advisory = (
            FortinetCollector
            ._parse_cvrf_xml(
                fixture.read_bytes()
            )
        )

        print("=" * 100)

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
            "Source:",
            advisory.source_url,
        )

        print(
            "Products:"
        )

        for product in advisory.products:
            print(
                "  -",
                product.name,
            )

            print(
                "    affected:",
                product.affected_versions,
            )

            print(
                "    not affected:",
                product.not_affected_versions,
            )


if __name__ == "__main__":
    main()