from pathlib import Path
import xml.etree.ElementTree as ET


FIXTURE_PATH = Path(
    "tests/fixtures/fortinet/cvrf/"
    "FG-IR-26-160.xml"
)


def local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]

    return tag


def print_tree(
    element: ET.Element,
    level: int = 0,
) -> None:
    indent = "    " * level

    name = local_name(
        element.tag
    )

    attributes = {
        local_name(key): value
        for key, value
        in element.attrib.items()
    }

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
    xml_data = FIXTURE_PATH.read_bytes()

    root = ET.fromstring(
        xml_data
    )

    print(
        "=== PRODUCT TREE ==="
    )

    for element in root:
        if local_name(
            element.tag
        ) == "ProductTree":
            print_tree(
                element
            )

    print(
        "\n=== VULNERABILITY ==="
    )

    for element in root:
        if local_name(
            element.tag
        ) == "Vulnerability":
            print_tree(
                element
            )


if __name__ == "__main__":
    main()