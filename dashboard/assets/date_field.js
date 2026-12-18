// The dashboard's one date field (components/date_field.py): shows and
// accepts dd-mm-yyyy whatever the browser's language, with a calendar
// (weeks start on Monday). The value in and out is ISO (yyyy-mm-dd), or
// "" when empty; text that isn't a date is passed on as typed (the pages
// don't use it: filters ignore it, forms refuse to save it) and a message
// says how to write the date.
//
// Plain JS (no JSX), only packages the app already has: Radix Themes for
// the field and the popover, lucide for the icon.
import { createElement as h, useEffect, useState } from "react";
import { Box, Button, Flex, IconButton, Popover, Text, TextField } from "@radix-ui/themes";
import { Calendar, ChevronLeft, ChevronRight } from "lucide-react";

const MONTHS = ["January", "February", "March", "April", "May", "June", "July",
  "August", "September", "October", "November", "December"];
const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const INVALID = "Enter a date as dd-mm-yyyy, e.g. 21-10-2026.";

function pad(n) { return String(n).padStart(2, "0"); }

function isoOf(y, m, d) { return y + "-" + pad(m) + "-" + pad(d); }

// [y, m, d] when the parts make a real date, else null.
function realDate(y, m, d) {
  if (y < 1900 || y > 2100) return null;
  const t = new Date(Date.UTC(y, m - 1, d));
  if (t.getUTCFullYear() !== y || t.getUTCMonth() !== m - 1 || t.getUTCDate() !== d) return null;
  return [y, m, d];
}

function parseIso(value) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value || "");
  return m ? realDate(+m[1], +m[2], +m[3]) : null;
}

export function formatIso(value) {
  const p = parseIso(value);
  return p ? pad(p[2]) + "-" + pad(p[1]) + "-" + p[0] : "";
}

// Typed text: day first, then month, then the 4-digit year; "-", "." or
// "/" between them, or none ("21102026").
function parseTyped(text) {
  const s = text.trim();
  let m = /^(\d{1,2})[-./](\d{1,2})[-./](\d{4})$/.exec(s) || /^(\d{2})(\d{2})(\d{4})$/.exec(s);
  return m ? realDate(+m[3], +m[2], +m[1]) : null;
}

function today() {
  const t = new Date();
  return [t.getFullYear(), t.getMonth() + 1, t.getDate()];
}

function MonthGrid({ selected, onPick }) {
  const start = parseIso(selected) || today();
  const [shown, setShown] = useState([start[0], start[1]]);
  const [y, m] = shown;
  const now = today();
  const first = new Date(Date.UTC(y, m - 1, 1));
  const lead = (first.getUTCDay() + 6) % 7; // Monday first
  const days = new Date(Date.UTC(y, m, 0)).getUTCDate();
  const cells = [];
  for (let i = 0; i < lead; i++) cells.push(h(Box, { key: "e" + i }));
  for (let d = 1; d <= days; d++) {
    const iso = isoOf(y, m, d);
    const isSel = iso === selected;
    const isToday = y === now[0] && m === now[1] && d === now[2];
    cells.push(h(Button, {
      key: iso, type: "button", size: "1", variant: isSel ? "solid" : (isToday ? "soft" : "ghost"),
      "data-iso": iso, "aria-label": formatIso(iso), "aria-pressed": isSel,
      style: { margin: 0, width: "100%" },
      onClick: () => onPick(iso),
    }, String(d)));
  }
  const move = (delta) => {
    const t = new Date(Date.UTC(y, m - 1 + delta, 1));
    setShown([t.getUTCFullYear(), t.getUTCMonth() + 1]);
  };
  return h(Flex, { direction: "column", gap: "2", style: { width: "252px" } },
    h(Flex, { align: "center", justify: "between" },
      h(IconButton, { type: "button", size: "1", variant: "ghost", "aria-label": "Previous month", onClick: () => move(-1) },
        h(ChevronLeft, { size: 16 })),
      h(Text, { size: "2", weight: "medium", "data-month": isoOf(y, m, 1) }, MONTHS[m - 1] + " " + y),
      h(IconButton, { type: "button", size: "1", variant: "ghost", "aria-label": "Next month", onClick: () => move(1) },
        h(ChevronRight, { size: 16 }))),
    h(Box, { style: { display: "grid", gridTemplateColumns: "repeat(7, 1fr)", gap: "2px", textAlign: "center" } },
      WEEKDAYS.map((w) => h(Text, { key: w, size: "1", color: "gray" }, w)),
      cells),
    h(Flex, { justify: "between" },
      h(Button, { type: "button", size: "1", variant: "soft", onClick: () => onPick(isoOf(now[0], now[1], now[2])) }, "Today"),
      h(Button, { type: "button", size: "1", variant: "soft", color: "gray", onClick: () => onPick("") }, "Clear")));
}

export function DateField({ value, onChange, size, fieldWidth, label, placeholder, disabled, id }) {
  const [text, setText] = useState(formatIso(value));
  const [invalid, setInvalid] = useState(false);
  const [open, setOpen] = useState(false);

  // A new value from the page (a preset, "Clear filters", the form opening).
  useEffect(() => {
    if (!value) { setText(""); setInvalid(false); return; }
    if (parseIso(value)) { setText(formatIso(value)); setInvalid(false); }
  }, [value]);

  const emit = (v) => { if (onChange && v !== (value || "")) onChange(v); };

  // The typed text, when the field is left or Enter is pressed.
  const commit = () => {
    const s = text.trim();
    if (!s) { setInvalid(false); emit(""); return; }
    const p = parseTyped(s);
    if (!p) { setInvalid(true); emit(s); return; }
    const iso = isoOf(p[0], p[1], p[2]);
    setInvalid(false);
    setText(formatIso(iso));
    emit(iso);
  };

  const pick = (iso) => {
    setOpen(false);
    setInvalid(false);
    setText(formatIso(iso));
    emit(iso);
  };

  const field = h(TextField.Root, {
    id, size: size || "2", value: text, disabled, inputMode: "numeric", autoComplete: "off",
    placeholder: placeholder || "dd-mm-yyyy", "aria-label": label, "aria-invalid": invalid,
    "data-date-field": "true",
    style: { width: fieldWidth || "150px", ...(invalid ? { boxShadow: "inset 0 0 0 1px var(--red-9)" } : {}) },
    onChange: (e) => {
      const t = e.target.value;
      setText(t);
      if (invalid) setInvalid(false);
      // A complete date applies at once (no need to leave the field).
      const p = parseTyped(t);
      if (p && /^\d{2}[-./]\d{2}[-./]\d{4}$/.test(t.trim())) emit(isoOf(p[0], p[1], p[2]));
    },
    onBlur: commit,
    onKeyDown: (e) => { if (e.key === "Enter") { e.preventDefault(); commit(); } },
  },
    h(TextField.Slot, { side: "right" },
      h(Popover.Root, { open, onOpenChange: setOpen },
        h(Popover.Trigger, null,
          h(IconButton, { type: "button", size: "1", variant: "ghost", disabled,
            "aria-label": (label ? label + ": " : "") + "open calendar" },
            h(Calendar, { size: 14 }))),
        h(Popover.Content, { size: "1", align: "end", "data-date-calendar": "true" },
          h(MonthGrid, { selected: parseIso(value) ? value : "", onPick: pick })))));

  return h(Flex, { direction: "column", gap: "1", style: { width: fieldWidth || "150px" } },
    field,
    invalid ? h(Text, { size: "1", color: "red", role: "alert" }, INVALID) : null);
}
