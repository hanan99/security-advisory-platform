"""The unsaved-changes warning: "You have unsaved changes. Leave without
saving?" -- Stay / Leave without saving.

A form with unsaved changes renders unsaved_marker(True) (a hidden
element; its state computes "changed since opened"). While one is on the
page, UNSAVED_GUARD_JS (in the page head) asks before:

- links inside the app (sidebar, Back, row links, cards) and anything
  marked leave_attrs() (rows that navigate on click, a dialog's x);
- closing the dialog the marker is in by pressing Escape or clicking
  outside it ("Leave" then presses the dialog's Cancel, cancel_attrs()).
  Dropdowns, popovers, date pickers and tooltips opened from the dialog
  are rendered outside its element but are part of it: using them never
  asks, and Escape closes them first;
- the browser's back / forward buttons (the entry is put back while it
  asks);
- closing the tab or reloading: the browser's own "Leave site?" prompt.

A form whose fields aren't in state (the password form) is marked with
dirty_inputs_attrs(): it counts as changed while any of its inputs isn't
empty.

Cancel and Save are never asked about: they aren't links, and a
successful save makes the state unchanged again, which removes the
marker. Nothing is stored -- the guard only looks at the page.
"""

import json

import reflex as rx

MARKER = "data-unsaved"
LEAVE = "data-unsaved-leave"
CANCEL = "data-unsaved-cancel"
INPUTS = "data-unsaved-inputs"
CONFIRM_ID = "unsaved-confirm"


def snapshot(*values) -> str:
    """A form's values as one comparable string: kept when the form
    opens, compared with the current values ("changed?")."""
    return json.dumps(
        [
            [dict(item) for item in value] if isinstance(value, (list, tuple)) else value
            for value in values
        ],
        sort_keys=True,
        default=str,
    )


def unsaved_marker(dirty) -> rx.Component:
    """Inside the form (inside its dialog, for a dialog): present while
    `dirty` (a bool Var) is true."""
    return rx.cond(
        dirty,
        rx.el.span(custom_attrs={MARKER: "true"}, display="none"),
        rx.fragment(),
    )


def leave_attrs() -> dict:
    """For an element that leaves the page or closes the form on click
    without being a link (e.g. a row with on_click=rx.redirect)."""
    return {LEAVE: "true"}


def cancel_attrs() -> dict:
    """For a dialog's Cancel button: what "Leave without saving" presses
    when the dialog was closed with Escape or a click outside."""
    return {CANCEL: "true"}


def dirty_inputs_attrs() -> dict:
    """For a form whose fields aren't kept in state."""
    return {INPUTS: "true"}


# In the page head, before the app starts. (No ampersands or less-than
# signs here: the page head escapes them.)
UNSAVED_GUARD_JS = f"""
(function () {{
  var bypassUntil = 0;
  var restoring = false;
  var lastIdx = null;
  var dialogSelector = '[role="dialog"], [role="alertdialog"]';

  function bypassed() {{ return Date.now() - bypassUntil > 0 ? false : true; }}

  function inputsChanged() {{
    var forms = document.querySelectorAll("[{INPUTS}]");
    for (var i = 0; forms.length - i > 0; i++) {{
      var fields = forms[i].querySelectorAll("input, textarea");
      for (var j = 0; fields.length - j > 0; j++) {{
        if (fields[j].value) return true;
      }}
    }}
    return false;
  }}

  function dirty() {{
    if (document.querySelector("[{MARKER}]")) return true;
    return inputsChanged();
  }}

  // The open dialog with unsaved changes in it, if any.
  function dirtyDialog() {{
    var dialogs = document.querySelectorAll(dialogSelector);
    for (var i = dialogs.length - 1; i + 1 > 0; i--) {{
      if (dialogs[i].id === "{CONFIRM_ID}") continue;
      if (dialogs[i].querySelector("[{MARKER}]")) return dialogs[i];
    }}
    return null;
  }}

  // The body's child holding el (portals are rendered at the body's end).
  function topLayer(el) {{
    while (el.parentElement !== document.body) {{
      el = el.parentElement;
      if (!el) return null;
    }}
    return el;
  }}

  // Dropdown menus, select lists, popovers, date pickers and tooltips
  // opened from the dialog are portalled after the dialog's own layer:
  // they belong to the dialog, they aren't "outside" it.
  function opensFrom(dialog, layer) {{
    var own = topLayer(dialog);
    if (!own || !layer || layer === own) return false;
    if (layer.id === "{CONFIRM_ID}" || layer.tagName === "SCRIPT") return false;
    if (layer.hasAttribute("data-radix-focus-guard")) return false;
    return own.compareDocumentPosition(layer) === Node.DOCUMENT_POSITION_FOLLOWING;
  }}

  function openLayerFrom(dialog) {{
    var layers = document.body.children;
    for (var i = 0; layers.length - i > 0; i++) {{
      if (opensFrom(dialog, layers[i])) return true;
    }}
    return false;
  }}

  function closeDialog(dialog) {{
    var cancel = dialog.querySelector("[{CANCEL}]");
    if (cancel) {{ cancel.click(); return; }}
    document.dispatchEvent(new KeyboardEvent("keydown", {{key: "Escape", bubbles: true}}));
  }}

  function confirmBox() {{ return document.getElementById("{CONFIRM_ID}"); }}

  function closeConfirm() {{
    var box = confirmBox();
    if (box) box.remove();
  }}

  function button(text, primary) {{
    var b = document.createElement("button");
    b.type = "button";
    b.textContent = text;
    b.style.cssText = "font: inherit; font-size: 14px; padding: 6px 14px; border-radius: 6px; cursor: pointer; "
      + (primary
        ? "border: none; background: var(--red-9, #e5484d); color: white;"
        : "border: 1px solid var(--gray-7, #ccc); background: transparent; color: var(--gray-12, #111);");
    return b;
  }}

  // Asks; onLeave runs if the user chooses to leave.
  function ask(onLeave) {{
    if (confirmBox()) return;
    var overlay = document.createElement("div");
    overlay.id = "{CONFIRM_ID}";
    overlay.setAttribute("role", "alertdialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.style.cssText = "position: fixed; inset: 0; z-index: 2147483647; pointer-events: auto; "
      + "display: flex; align-items: center; justify-content: center; background: rgba(0, 0, 0, 0.45);";
    var panel = document.createElement("div");
    panel.style.cssText = "background: var(--color-panel-solid, white); color: var(--gray-12, #111); "
      + "border-radius: 12px; padding: 24px; max-width: 420px; width: calc(100% - 32px); "
      + "box-shadow: 0 12px 40px rgba(0, 0, 0, 0.3); font-family: var(--default-font-family, system-ui, sans-serif);";
    var text = document.createElement("p");
    text.textContent = "You have unsaved changes. Leave without saving?";
    text.style.cssText = "margin: 0 0 20px; font-size: 15px; line-height: 1.5;";
    var row = document.createElement("div");
    row.style.cssText = "display: flex; justify-content: flex-end; gap: 12px;";
    var stay = button("Stay", false);
    stay.id = "unsaved-stay";
    var leave = button("Leave without saving", true);
    leave.id = "unsaved-leave";
    stay.addEventListener("click", closeConfirm);
    leave.addEventListener("click", function () {{
      closeConfirm();
      bypassUntil = Date.now() + 2000;
      onLeave();
    }});
    row.appendChild(stay);
    row.appendChild(leave);
    panel.appendChild(text);
    panel.appendChild(row);
    overlay.appendChild(panel);
    // Over everything, open dialogs included (they're at the body's
    // end too), with the app's theme (light / dark, colours).
    var theme = document.querySelector(".radix-themes");
    if (theme) {{
      overlay.className = theme.className;
      Array.prototype.forEach.call(theme.attributes, function (a) {{
        if (a.name.indexOf("data-") === 0) overlay.setAttribute(a.name, a.value);
      }});
      overlay.setAttribute("data-has-background", "false");
    }}
    document.body.appendChild(overlay);
    stay.focus();
  }}

  // Links and anything marked as leaving.
  window.addEventListener("click", function (e) {{
    if (bypassed()) return;
    if (e.button !== 0) return;
    if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    var target = e.target;
    if (!(target instanceof Element)) return;
    if (target.closest("#{CONFIRM_ID}")) return;
    var el = target.closest("a[href], #back-link, [{LEAVE}]");
    if (!el) return;
    if (el.tagName === "A") {{
      if (el.getAttribute("target") === "_blank") return;
      if (el.hasAttribute("download")) return;
      if ((el.getAttribute("href") || "").charAt(0) === "#") return;
    }}
    if (!dirty()) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    ask(function () {{ el.click(); }});
  }}, true);

  // Escape: closes the question (Stay), or asks before closing a dialog.
  window.addEventListener("keydown", function (e) {{
    if (e.key !== "Escape") return;
    if (confirmBox()) {{
      e.preventDefault();
      e.stopImmediatePropagation();
      closeConfirm();
      return;
    }}
    if (bypassed()) return;
    var dialog = dirtyDialog();
    if (!dialog) return;
    // An open dropdown in the dialog closes first, as usual.
    if (openLayerFrom(dialog)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    ask(function () {{ closeDialog(dialog); }});
  }}, true);

  // A click outside a dialog with unsaved changes.
  window.addEventListener("pointerdown", function (e) {{
    var target = e.target;
    if (!(target instanceof Element)) return;
    if (target.closest("#{CONFIRM_ID}")) {{
      // Not "outside" for the dialog underneath.
      e.stopImmediatePropagation();
      return;
    }}
    if (bypassed()) return;
    var dialog = dirtyDialog();
    if (!dialog) return;
    if (dialog.contains(target)) return;
    if (opensFrom(dialog, topLayer(target))) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    ask(function () {{ closeDialog(dialog); }});
  }}, true);

  // The browser's back / forward buttons: put the entry back, then ask.
  function currentIdx() {{
    var s = window.history.state;
    return s ? (typeof s.idx === "number" ? s.idx : null) : null;
  }}
  ["pushState", "replaceState"].forEach(function (method) {{
    var original = window.history[method];
    window.history[method] = function () {{
      var result = original.apply(this, arguments);
      lastIdx = currentIdx();
      return result;
    }};
  }});
  window.addEventListener("popstate", function (e) {{
    var idx = currentIdx();
    if (restoring) {{
      restoring = false;
      lastIdx = idx;
      e.stopImmediatePropagation();
      return;
    }}
    var from = lastIdx;
    lastIdx = idx;
    if (bypassed()) return;
    if (idx === null || from === null || idx === from) return;
    if (!dirty()) return;
    e.stopImmediatePropagation();
    var delta = from - idx;
    restoring = true;
    lastIdx = from;
    window.history.go(delta);
    ask(function () {{ window.history.go(-delta); }});
  }});

  // Closing the tab, reloading, leaving the site: the browser's prompt.
  window.addEventListener("beforeunload", function (e) {{
    if (bypassed()) return;
    if (!dirty()) return;
    e.preventDefault();
    e.returnValue = "";
  }});

  lastIdx = currentIdx();
}})();
"""
