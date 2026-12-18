from pathlib import Path

from app.collectors.fortinet import FortinetCollector


def main():
    html_text = Path(
        "tests/fixtures/fortinet/fortinet_psirt.html"
    ).read_text(
        encoding="utf-8"
    )

    results = (
        FortinetCollector
        ._parse_psirt_listing(
            html_text
        )
    )

    for advisory_id, advisory in list(
        results.items()
    )[:10]:

        print("=" * 80)

        print(
            "ID:",
            advisory_id,
        )

        print(
            "Title:",
            advisory["title"],
        )

        print(
            "CVEs:",
            advisory["cves"],
        )

        print(
            "Products:",
            advisory["products"],
        )

        print(
            "Severity:",
            advisory["severity"],
        )


if __name__ == "__main__":
    main()