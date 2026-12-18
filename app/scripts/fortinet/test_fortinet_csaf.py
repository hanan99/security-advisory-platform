# app/scripts/fortinet/test_fortinet_csaf.py

from app.collectors.fortinet import FortinetCollector


CSAF_URL = (
    "https://filestore.fortinet.com/fortiguard/psirt/"
    "csaf_fgfm-authentication-weakening-via-cli-configuration_"
    "fg-ir-26-160.json"
)


def main():
    collector = FortinetCollector()

    data = collector._fetch_csaf_json(
        CSAF_URL
    )

    print(
        "Top-level keys:",
        list(data.keys()),
    )

    advisory = collector._parse_csaf_document(
        data
    )

    print("=" * 80)

    print(
        "Advisory ID:",
        advisory.advisory_id,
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
        "Products:",
        [
            product.name
            for product in advisory.products
        ],
    )


if __name__ == "__main__":
    main()