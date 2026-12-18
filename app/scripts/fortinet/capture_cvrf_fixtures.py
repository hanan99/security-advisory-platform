from pathlib import Path

from app.collectors.fortinet import FortinetCollector


ADVISORY_IDS = [
    "FG-IR-26-160",
    "FG-IR-26-163",
    "FG-IR-26-154",
]

FIXTURE_DIRECTORY = Path(
    "tests/fixtures/fortinet/cvrf"
)


def main():
    collector = FortinetCollector()

    FIXTURE_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    for advisory_id in ADVISORY_IDS:
        xml_data = collector._fetch_cvrf_xml(
            advisory_id
        )

        fixture_path = (
            FIXTURE_DIRECTORY
            / f"{advisory_id}.xml"
        )

        fixture_path.write_bytes(
            xml_data
        )

        print(
            f"Saved {advisory_id}: "
            f"{fixture_path} "
            f"({len(xml_data)} bytes)"
        )


if __name__ == "__main__":
    main()