"""The detail pages' "Back" link: like the browser's back button when the
page before was one of ours (with its filters, sorting, page and view:
they're in its URL, see url_state.py); otherwise to the page's default
list. Labelled with where it goes, "Back to Review Queue".

Which page each history entry holds is recorded per browser tab
(sessionStorage) by NAV_TRACKER_JS, keyed by React Router's index of the
entry (history.state.idx): the entry before the current one is ours only
if it was recorded. Only paths and vendor / advisory names are kept --
never client data.
"""

import json
import re

import reflex as rx

NAV_KEY = "secmon:nav:"
NAME_KEY = "secmon:name:"

# In the page head, before the app starts: records the path + query of
# every history entry the app creates or changes (navigation, and the
# lists' URL updates), and when the tab returns to one.
NAV_TRACKER_JS = f"""
(function () {{
  // (No ampersands or less-than signs here: the page head escapes them.)
  function record(isNew) {{
    try {{
      var i = (window.history.state || {{}}).idx;
      if (typeof i !== "number") return;
      sessionStorage.setItem("{NAV_KEY}" + i, location.pathname + location.search);
      if (isNew) sessionStorage.removeItem("{NAME_KEY}" + i);
    }} catch (e) {{}}
  }}
  ["pushState", "replaceState"].forEach(function (method) {{
    var original = window.history[method];
    window.history[method] = function () {{
      var result = original.apply(this, arguments);
      record(method === "pushState");
      return result;
    }};
  }});
  window.addEventListener("popstate", function () {{ record(false); }});
  record(false);
}})();
"""

# The entry before this one, if it's ours: {"path", "name"}; "" if not.
_PREVIOUS_JS = f"""(() => {{
  try {{
    const s = window.history.state;
    const i = s && typeof s.idx === "number" ? s.idx : 0;
    if (i < 1) return "";
    const path = sessionStorage.getItem("{NAV_KEY}" + (i - 1));
    if (path === null) return "";
    let name = "";
    const named = JSON.parse(sessionStorage.getItem("{NAME_KEY}" + (i - 1)) || "null");
    if (named && named.path === path.split("?")[0]) name = named.name;
    return JSON.stringify({{path: path, name: name}});
  }} catch (e) {{ return ""; }}
}})()"""

# Goes back when the entry before is ours; true if it did.
_BACK_JS = f"""(() => {{
  try {{
    const s = window.history.state;
    const i = s && typeof s.idx === "number" ? s.idx : 0;
    if (i > 0 && sessionStorage.getItem("{NAV_KEY}" + (i - 1)) !== null) {{
      window.history.back();
      return true;
    }}
  }} catch (e) {{}}
  return false;
}})()"""


def remember_page_name(name: str) -> rx.event.EventSpec:
    """Names the current page for the next page's "Back to ..." (vendor
    name, advisory ID). Never client data."""
    value = json.dumps(name)
    return rx.call_script(
        "(() => { try { const s = window.history.state;"
        " if (s && typeof s.idx === 'number') sessionStorage.setItem("
        f"'{NAME_KEY}' + s.idx, JSON.stringify({{path: window.location.pathname, name: {value}}}));"
        " } catch (e) {} })()"
    )


# Our pages' names, by path (the detail pages by their pattern).
PAGE_NAMES = {
    "/": "Dashboard",
    "/advisories": "Advisories",
    "/review-queue": "Review Queue",
    "/workflow": "Workflow",
    "/workspace": "My Workspace",
    "/clients": "Clients",
    "/vendors": "Vendors",
    "/products": "Products",
    "/activity": "Recent Changes",
    "/system-health": "System Health",
    "/settings": "Settings",
    "/guide": "Guide",
}
DETAIL_NAMES = (
    (re.compile(r"^/advisories/[^/]+$"), "advisory"),
    (re.compile(r"^/clients/[^/]+$"), "client"),
    (re.compile(r"^/vendors/[^/]+$"), "vendor"),
)


def page_label(path_and_query: str, name: str = "") -> str:
    """The name of one of our pages, e.g. "Review Queue", "Today's CVEs"
    (the Advisories page as the dashboard's card opens it), "CTX697096";
    "" when unknown."""
    path, _, query = path_and_query.partition("?")
    path = path.rstrip("/") or "/"
    if path == "/advisories":
        days = re.search(r"(^|&)detected_days=(\d+)(&|$)", query)
        if days:
            return f"Last {days.group(2)} days"
        if re.search(r"(^|&)detected=today(&|$)", query):
            return "Today's CVEs"
        if re.search(r"(^|&)(view=priority|priority=1)(&|$)", query):
            return "Priority Queue"
    if path in PAGE_NAMES:
        return PAGE_NAMES[path]
    if name and not path.startswith("/clients/"):
        return name
    for pattern, label in DETAIL_NAMES:
        if pattern.match(path):
            return label
    return ""


class BackState(rx.State):
    # Where Back goes when there's no page of ours before: the detail
    # page's list, and its name.
    default_href: str = "/"
    default_name: str = ""
    # The page before, if it's ours: its name ("" = unknown or none).
    previous_name: str = ""
    has_previous: bool = False

    @rx.event
    def init(self, default_href: str, default_name: str):
        """On a detail page's load: its default, and the page before."""
        self.default_href = default_href
        self.default_name = default_name
        self.previous_name = ""
        self.has_previous = False
        return rx.call_script(_PREVIOUS_JS, callback=BackState.set_previous)

    @rx.event
    def set_previous(self, value: str):
        try:
            previous = json.loads(value) if value else None
        except ValueError:
            previous = None
        if not isinstance(previous, dict):
            return
        self.has_previous = True
        self.previous_name = page_label(
            str(previous.get("path") or ""),
            str(previous.get("name") or ""),
        )

    @rx.var
    def label(self) -> str:
        if self.has_previous:
            return f"Back to {self.previous_name}" if self.previous_name else "Back"
        return f"Back to {self.default_name}" if self.default_name else "Back"

    @rx.event
    def go_back(self):
        return rx.call_script(_BACK_JS, callback=BackState.after_back)

    @rx.event
    def after_back(self, went_back: bool):
        if not went_back:
            return rx.redirect(self.default_href)


def back_link() -> rx.Component:
    """"← Back to ...": the detail pages' first line. A button that looks
    like the link it was (an rx.link without href is href="#", which
    adds a history entry of its own before Back runs)."""
    return rx.el.button(
        rx.hstack(
            rx.icon("arrow-left", size=16),
            rx.text(BackState.label, size="2"),
            spacing="2",
            align="center",
        ),
        on_click=BackState.go_back,
        type="button",
        id="back-link",
        style={
            "background": "none",
            "border": "none",
            "padding": "0",
            "color": "inherit",
            "font": "inherit",
            "cursor": "pointer",
        },
    )
