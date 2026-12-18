from pathlib import Path
import xml.etree.ElementTree as ET


FIXTURES = [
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


def text_of(
    element: ET.Element | None,
) -> str | None:
    if element is None:
        return None

    if element.text is None:
        return None

    value = element.text.strip()

    return value or None


def main():
    for fixture in FIXTURES:
        print("\n" + "=" * 100)
        print("FILE:", fixture.name)
        print("=" * 100)

        root = ET.fromstring(
            fixture.read_bytes()
        )

        # --------------------------------------------------
        # Product tree
        # --------------------------------------------------

        print("\nPRODUCTS:")

        for element in root.iter():
            if local_name(
                element.tag
            ) != "Branch":
                continue

            if element.attrib.get(
                "Type"
            ) != "Product Name":
                continue

            print(
                "-",
                element.attrib.get("Name"),
            )

        # --------------------------------------------------
        # Vulnerabilities
        # --------------------------------------------------

        vulnerabilities = [
            element
            for element in root
            if local_name(
                element.tag
            ) == "Vulnerability"
        ]

        print(
            "\nVULNERABILITY COUNT:",
            len(vulnerabilities),
        )

        for index, vulnerability in enumerate(
            vulnerabilities,
            start=1,
        ):
            print(
                "\n--- Vulnerability",
                index,
                "---",
            )

            # CVE
            cve = None

            for child in vulnerability:
                if local_name(
                    child.tag
                ) == "CVE":
                    cve = text_of(
                        child
                    )
                    break

            print(
                "CVE:",
                cve,
            )

            # Product statuses
            print(
                "Product statuses:"
            )

            for element in vulnerability.iter():
                if local_name(
                    element.tag
                ) != "Status":
                    continue

                status_type = element.attrib.get(
                    "Type"
                )

                product_ids = [
                    text_of(child)
                    for child in element
                    if local_name(
                        child.tag
                    ) == "ProductID"
                ]

                print(
                    " ",
                    status_type,
                    "→",
                    product_ids,
                )

            # CVSS
            print(
                "CVSS:"
            )

            for element in vulnerability.iter():
                name = local_name(
                    element.tag
                )

                if name in {
                    "BaseScoreV3",
                    "VectorV3",
                    "BaseScore",
                    "Vector",
                }:
                    print(
                        " ",
                        name,
                        "→",
                        text_of(element),
                    )

            # Look for remediation / solution structures
            print(
                "Remediation / solution elements:"
            )

            found = False

            for element in vulnerability.iter():
                name = local_name(
                    element.tag
                )

                if (
                    "remedi" in name.lower()
                    or "solution" in name.lower()
                ):
                    found = True

                    print(
                        " ",
                        name,
                        element.attrib,
                        "→",
                        text_of(element),
                    )

            if not found:
                print(
                    "  None found inside vulnerability"
                )


if __name__ == "__main__":
    main()