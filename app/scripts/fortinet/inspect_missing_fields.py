from app.collectors.fortinet import FortinetCollector


ADVISORY_ID = "FG-IR-26-126"


def local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]

    return tag


def print_tree(
    element,
    level: int = 0,
) -> None:
    indent = "    " * level

    name = local_name(
        element.tag
    )

    attributes = dict(
        element.attrib
    )

    text = ""

    if element.text:
        text = element.text.strip()

    line = f"{indent}{name}"

    if attributes:
        line += f" {attributes}"

    if text:
        line += f" -> {text}"

    print(line)

    for child in element:
        print_tree(
            child,
            level + 1,
        )


def main():
    import xml.etree.ElementTree as ET

    collector = FortinetCollector()

    xml_data = collector._fetch_cvrf_xml(
        ADVISORY_ID
    )

    advisory = collector._parse_cvrf_xml(
        xml_data
    )

    print("NORMALIZED RESULT")
    print("=" * 80)

    print(
        "Advisory:",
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
        "Products:",
        [
            product.name
            for product in advisory.products
        ],
    )

    print(
        "\nRAW VULNERABILITY STRUCTURE"
    )

    print("=" * 80)

    root = ET.fromstring(
        xml_data
    )

    for child in root:
        if local_name(
            child.tag
        ) == "Vulnerability":
            print_tree(child)


if __name__ == "__main__":
    main()