"""
The in-app Guide (dashboard/docs/in-app-guide.md, shown at /guide).

- the file splits into sections, every heading with its own id
- the sections the "?" links open (help_link("<id>", ...) in the pages)
  exist, so a renamed heading can't leave a link pointing nowhere
- the Calendar section and the Calendar paragraphs are marked as shown
  only while the Patch Calendar trial is on
- the status flow diagram is placed once
- every "#id" link inside the text points at a section
- English and Italian (in-app-guide.it.md) have exactly the same
  sections: ids, order, levels, parents, Calendar-only flags and blocks,
  the flow diagram; both files carry the keep-in-sync note; the Italian
  links point at sections too

guide.py has no Reflex import, so no Reflex is needed.

    .venv/bin/python tests/test_in_app_guide.py
"""

import importlib.util
import re
import sys
from pathlib import Path

from _tempdir import temp_dir

REPO = Path(__file__).resolve().parents[1]
DASHBOARD = REPO / "dashboard/dashboard"

failures: list[str] = []


def check(name: str, actual, expected) -> None:
    if actual == expected:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name}: {actual!r} != {expected!r}")
        failures.append(name)


def main() -> int:
    spec = importlib.util.spec_from_file_location("guide", DASHBOARD / "guide.py")
    guide = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guide)
    sections = guide.SECTIONS
    ids = {s["id"] for s in sections}

    print("Sections")
    check("the four parts, in order", [s["id"] for s in sections if s["level"] == 2],
          ["daily-workflow", "pages", "statuses", "faq"])
    check("workflow steps a-e", [s["id"] for s in sections if s["parent"] == "daily-workflow" and s["level"] == 3],
          ["finding-advisories", "reviewing-advisory", "scheduling", "completing", "not-applicable"])

    print("\"?\" links")
    linked = set()
    for path in (DASHBOARD / "pages").glob("*.py"):
        linked |= set(re.findall(r'help_link\("([a-z0-9-]+)"', path.read_text()))
    check("the four pages link to the guide", len(linked) >= 4, True)
    check("every linked section exists", sorted(linked - ids), [])

    print("Calendar (trial)")
    calendar = [s["id"] for s in sections if s["calendar_only"]]
    check("only the Calendar section is trial-only", calendar, ["calendar"])
    with_calendar_text = [s["id"] for s in sections if any(kind == "calendar" for kind, _ in s["chunks"])]
    check("scheduling dialog and dashboard card text are trial-only", with_calendar_text, ["scheduling", "dashboard"])
    always = " ".join(text for s in sections if not s["calendar_only"]
                      for kind, text in s["chunks"] if kind == "markdown")
    check("no calendar-only marker left in the shown text", "calendar-only" in always, False)

    print("Diagram and links")
    flows = [s["id"] for s in sections for kind, _ in s["chunks"] if kind == "flow"]
    check("one flow diagram, in the daily workflow", flows, ["daily-workflow"])
    text = " ".join(t for s in sections for _, t in s["chunks"])
    targets = set(re.findall(r"\]\(#([a-z0-9-]+)\)", text))
    check("internal links point at sections", sorted(targets - ids), [])

    print("English and Italian in sync")
    italian = guide.SECTIONS_BY_LANGUAGE["it"]
    check("both languages loaded", sorted(guide.SECTIONS_BY_LANGUAGE), ["en", "it"])

    def shape(secs):
        return [(x["id"], x["level"], x["parent"], x["calendar_only"], [kind for kind, _ in x["chunks"]])
                for x in secs]

    english_shape, italian_shape = shape(sections), shape(italian)
    missing = sorted({x[0] for x in english_shape} ^ {x[0] for x in italian_shape})
    check("the same section ids", missing, [])
    check("the same sections, order, levels, Calendar-only parts and flow diagram",
          [x for x in english_shape if x not in italian_shape] + [x for x in italian_shape if x not in english_shape]
          if english_shape != italian_shape else [], [])
    for name in ("in-app-guide.md", "in-app-guide.it.md"):
        head = (REPO / "dashboard/docs" / name).read_text().split("\n-->", 1)[0]
        check(f"{name}: keep-in-sync note", "KEEP IN SYNC" in head, True)
    italian_text = " ".join(t for x in italian for _, t in x["chunks"])
    check("Italian internal links point at sections",
          sorted(set(re.findall(r"\]\(#([a-z0-9-]+)\)", italian_text)) - ids), [])
    check("Italian titles are translated (not a copy)",
          sum(a["title"] == b["title"] for a, b in zip(sections, italian)) < len(sections) // 2, True)

    print("Search text")
    completing = next(s for s in sections if s["id"] == "completing")
    check("lower case, without Markdown marks", "**" in completing["text"] or "Time" in completing["text"], False)
    check("finds words of the text", "99h 59m" in completing["text"], True)

    print("Format errors")
    tmp = temp_dir("guide-test-") / "guide.md"
    for name, content in (("duplicate ids refused", "## A {#a}\ntext\n## B {#a}\n"),
                          ("heading without an id refused", "## No id\n")):
        tmp.write_text(content)
        try:
            guide.load_sections(tmp)
            check(name, "no error", "ValueError")
        except ValueError:
            check(name, "ValueError", "ValueError")

    print()
    print("All checks passed." if not failures else f"{len(failures)} check(s) failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
