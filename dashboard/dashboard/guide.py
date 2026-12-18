"""The in-app Guide's text: dashboard/docs/in-app-guide.md (English) and
in-app-guide.it.md (Italian, the same sections), split into sections
when the app is compiled (the format is described at the top of
that file). Inside dashboard/ because the frontend build copies only that
folder (deploy/release/deploy_frontend.sh).

Each section: {"id", "level" (2 or 3), "title", "parent" (its "##"
section's id), "calendar_only", "chunks", "text"}. A chunk is
("markdown", text), ("calendar", text) -- shown only while the Patch
Calendar trial is on -- or ("flow", "") for the status diagram. "text" is
what the search looks in (lower case)."""

import re
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / "docs"
GUIDE_FILE = DOCS / "in-app-guide.md"
# Language -> its file; English is the default.
GUIDE_FILES = {"en": GUIDE_FILE, "it": DOCS / "in-app-guide.it.md"}
LANGUAGES = ("en", "it")

_HEADING = re.compile(r"^(#{2,3}) (.+?) \{#([a-z0-9-]+)( \.calendar-only)?\}\s*$")
_CALENDAR_START = "<!-- calendar-only -->"
_CALENDAR_END = "<!-- /calendar-only -->"
_FLOW = "<!-- flow -->"


def _chunks(lines: list[str]) -> list[tuple[str, str]]:
    chunks: list[tuple[str, str]] = []
    kind, current = "markdown", []

    def flush():
        text = "\n".join(current).strip()
        if text:
            chunks.append((kind, text))
        current.clear()

    for line in lines:
        marker = line.strip()
        if marker == _CALENDAR_START:
            flush()
            kind = "calendar"
        elif marker == _CALENDAR_END:
            flush()
            kind = "markdown"
        elif marker == _FLOW:
            flush()
            chunks.append(("flow", ""))
        else:
            current.append(line)
    flush()
    return chunks


def _search_text(title: str, chunks: list[tuple[str, str]]) -> str:
    text = " ".join([title] + [body for _, body in chunks])
    # Link targets and Markdown marks aren't words anyone searches for.
    text = re.sub(r"\]\([^)]*\)", " ", text)
    text = re.sub(r"[*`|#\[\]]", " ", text)
    return " ".join(text.lower().split())


def load_sections(path: Path = GUIDE_FILE) -> list[dict]:
    sections: list[dict] = []
    heading, body, parent = None, [], ""

    def flush():
        if heading is None:
            return  # the file's own comment, before the first section
        level, title, section_id, calendar_only = heading
        chunks = _chunks(body)
        sections.append({
            "id": section_id,
            "level": level,
            "title": title,
            "parent": section_id if level == 2 else parent,
            "calendar_only": calendar_only,
            "chunks": chunks,
            "text": _search_text(title, chunks),
        })

    for line in path.read_text(encoding="utf-8").splitlines():
        match = _HEADING.match(line)
        if match:
            flush()
            level = len(match.group(1))
            heading = (level, match.group(2), match.group(3), bool(match.group(4)))
            if level == 2:
                parent = match.group(3)
            body = []
        elif line.startswith("## ") or line.startswith("### "):
            raise ValueError(f"{path.name}: heading without an id: {line!r}")
        else:
            body.append(line)
    flush()

    ids = [section["id"] for section in sections]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise ValueError(f"{path.name}: duplicate section ids: {sorted(duplicates)}")
    return sections


SECTIONS_BY_LANGUAGE = {lang: load_sections(path) for lang, path in GUIDE_FILES.items()}
SECTIONS = SECTIONS_BY_LANGUAGE["en"]
