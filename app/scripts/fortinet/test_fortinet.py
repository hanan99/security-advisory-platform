from app.collectors.fortinet import FortinetCollector


def main():
    collector = FortinetCollector()

    advisories = collector.fetch()

    if not advisories:
        raise RuntimeError(
            "Fortinet collector returned no advisories"
        )

    print(
        f"Found {len(advisories)} advisories."
    )

    for advisory in advisories:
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
            "URL:",
            advisory.source_url,
        )

        print("Products:")

        if not advisory.products:
            print("  None")

        for product in advisory.products:
            print(
                f"  - {product.name}"
            )

            print(
                "    affected version count:",
                len(
                    product.affected_versions
                ),
            )

            print(
                "    affected versions:",
                product.affected_versions,
            )

            print(
                "    not affected:",
                product.not_affected_versions,
            )


if __name__ == "__main__":
    main()