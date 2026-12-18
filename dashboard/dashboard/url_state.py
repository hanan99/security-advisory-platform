"""A list page's filters, sorting, page and view kept in its URL, so
"Back" (ours or the browser's), a reload or a copied link opens the list
exactly as it was.

Each list state:
- on load: when the URL has any of its keys, resets to its defaults and
  applies them (a dashboard card's link has only some); a plain visit
  (e.g. from the sidebar) keeps what was chosen before;
- after every load or page change: `replace_url` writes the current
  choices into the URL, without a new history entry or a reload.
"""

import json
from urllib.parse import urlencode

import reflex as rx


def query_values(state: rx.State) -> dict[str, list[str]]:
    """The page URL's query: name -> its values (several for ?a=1&a=2)."""
    values: dict[str, list[str]] = {}
    for name, value in state.router.url.query_parameters.items():
        items = value if isinstance(value, list) else [value]
        values[name] = [str(item) for item in items if item is not None]
    return values


def first(values: dict[str, list[str]], name: str, default: str = "") -> str:
    found = values.get(name) or []
    return found[0] if found else default


def flag(values: dict[str, list[str]], name: str) -> bool:
    return first(values, name) in ("1", "true")


def positive_int(values: dict[str, list[str]], name: str, default: int = 1) -> int:
    text = first(values, name)
    return int(text) if text.isdigit() and int(text) > 0 else default


def has_any(values: dict[str, list[str]], names) -> bool:
    return any(name in values for name in names)


def replace_url(path: str, pairs: list[tuple[str, str]]) -> rx.event.EventSpec:
    """Replace the URL's query with `pairs` -- only while the browser is
    still on `path` (a slow load must not rewrite the page the user has
    moved on to), and keeping the history entry's own state (React
    Router's)."""
    url = path + (("?" + urlencode(pairs)) if pairs else "")
    return rx.call_script(
        f"(() => {{ const url = {json.dumps(url)};"
        f" if (window.location.pathname === {json.dumps(path)}"
        " && window.location.pathname + window.location.search !== url)"
        " window.history.replaceState(window.history.state, '', url); })()"
    )
