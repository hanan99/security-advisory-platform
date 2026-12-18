from app.collectors.fortinet import FortinetCollector


ADVISORY_IDS = [
    "FG-IR-26-160",
    "FG-IR-26-163",
    "FG-IR-26-154",
]


def main():
    collector = FortinetCollector()

    for advisory_id in ADVISORY_IDS:
        xml_data = collector._fetch_cvrf_xml(
            advisory_id
        )

        print("=" * 80)

        print(
            "Advisory ID:",
            advisory_id,
        )

        print(
            "Bytes:",
            len(xml_data),
        )

        print(
            "Looks like XML:",
            xml_data.lstrip().startswith(
                b"<?xml"
            ),
        )


if __name__ == "__main__":
    main()