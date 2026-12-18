from pathlib import Path
import xml.etree.ElementTree as ET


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
    for fixture in FIXTURES:
        print("\n" + "=" * 100)
        print("FILE:", fixture.name)
        print("=" * 100)

        root = ET.fromstring(
            fixture.read_bytes()
        )

        for child in root:
            name = local_name(
                child.tag
            )

            if name in {
                "DocumentTitle",
                "DocumentTracking",
                "DocumentNotes",
            }:
                print()
                print_tree(child)


if __name__ == "__main__":
    main()