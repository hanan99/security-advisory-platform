"""
Dates on the dashboard: Italian time, and the change history rows.

- a vendor's date is shown in Europe/Rome with the time,
  "12-10-2026 15:26" (summer +2, winter +1)
- a date-only vendor value (stored as midnight UTC) is shown as that
  date, without a made-up time
- "Detected: 13-10-2026 07:32": our detection time
- every date is dd-mm-yyyy (dd-mm-yyyy HH:MM), never the browser's
  locale; date fields keep ISO, and text that isn't a date is skipped by
  filters and refused by forms
- a change history row names the fields; a raw-data-only change is not
  counted

The functions are taken from the dashboard's source (no Reflex needed).

    .venv/bin/python tests/test_dashboard_dates.py
"""

import ast
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

REPO = Path(__file__).resolve().parents[1]
DASHBOARD = REPO / "dashboard/dashboard"


def load(path: Path, names: set[str], namespace: dict) -> dict:
    """The top-level functions / assignments `names` of a source file."""
    for node in ast.parse(path.read_text()).body:
        name = getattr(node, "name", None) or getattr(
            getattr(node, "targets", [None])[0], "id", None
        )
        if name in names:
            exec(compile(ast.Module([node], []), path.name, "exec"), namespace)
    return namespace


def main() -> int:
    namespace = load(
        DASHBOARD / "utils.py",
        {"LOCAL_TZ", "DATE_FORMAT", "DATETIME_FORMAT", "_parse_utc", "vendor_date_label", "detected_label",
         "local_datetime_label", "iso_date", "invalid_date_message", "date_label"},
        {"date": date, "datetime": datetime, "timezone": timezone, "ZoneInfo": ZoneInfo},
    )
    load(DASHBOARD / "states/advisory_detail.py", {"HISTORY_FIELD_LABELS", "_history_row"}, namespace)
    vendor_date_label = namespace["vendor_date_label"]
    detected_label = namespace["detected_label"]
    history_row = namespace["_history_row"]

    failures: list[str] = []

    def check(label: str, got, expected) -> None:
        ok = got == expected
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + ("" if ok else f"  (got {got!r}, expected {expected!r})"))
        if not ok:
            failures.append(label)

    print("Vendor dates (Italian time)")
    # CTX697096: Citrix's 13:26 UTC edit was 15:26 in Italy.
    check("summer, UTC from the API", vendor_date_label("2026-10-12T13:26:00Z"), "12-10-2026 15:26")
    check("summer, +00:00", vendor_date_label("2026-10-12T13:26:00+00:00"), "12-10-2026 15:26")
    check("winter (+1)", vendor_date_label("2026-01-27T12:00:00+00:00"), "27-01-2026 13:00")
    check("late UTC evening is the next day in Italy", vendor_date_label("2026-10-12T23:14:33+00:00"),
          "13-10-2026 01:14")
    check("no zone (SQLite) is UTC", vendor_date_label("2026-10-12T13:26:00"), "12-10-2026 15:26")
    check("date only: that date, no time", vendor_date_label("2026-10-05T00:00:00+00:00"), "05-10-2026")
    check("none", vendor_date_label(None), "")

    print("Detected")
    this_year = datetime.now(timezone.utc).year
    check("this year: full date and time", detected_label(f"{this_year}-10-13T05:32:00+00:00"),
          f"13-10-{this_year} 07:32")
    check("another year: with the year", detected_label("2020-12-29T06:32:00+00:00"), "29-12-2020 07:32")
    check("none", detected_label(None), "")

    print("Dates and date fields (dd-mm-yyyy)")
    date_label = namespace["date_label"]
    iso_date = namespace["iso_date"]
    invalid = namespace["invalid_date_message"]
    check("ISO date shown dd-mm-yyyy", date_label("2026-03-07"), "07-03-2026")
    check("timestamp: its date part", date_label("2026-03-07T10:00:00Z"), "07-03-2026")
    check("empty / not a date", (date_label(None), date_label(""), date_label("07.03.2026")), ("", "", ""))
    check("filters keep only ISO dates", (iso_date("2026-02-28"), iso_date("2026-02-30"), iso_date("28-02-2026")),
          ("2026-02-28", "", ""))
    check("form: dates or empty are fine", invalid(**{"Contract start": "2026-01-01", "Contract end": ""}), "")
    check("form: text that isn't a date is refused", invalid(**{"Contract start": "", "Contract end": "31-02-2026"}),
          "Contract end: enter a date as dd-mm-yyyy, e.g. 21-10-2026.")

    print("Change history rows")
    row = history_row({"detected_at": f"{this_year}-10-13T05:32:00+00:00", "event_type": "updated",
                       "fields": ["updated_at", "source_data"], "counted": True})
    check("updated, fields named", row, {"detected": f"13-10-{this_year} 07:32", "type": "Updated",
                                         "fields": "updated date, vendor raw data", "counted": True})
    row = history_row({"detected_at": f"{this_year}-10-13T05:32:00+00:00", "event_type": "updated",
                       "fields": ["source_data"], "counted": False})
    check("raw data only: not counted", (row["fields"], row["counted"]), ("vendor raw data", False))
    row = history_row({"detected_at": f"{this_year}-09-29T09:13:31+00:00", "event_type": "created",
                       "fields": [], "counted": True})
    check("created", (row["type"], row["fields"], row["detected"]), ("Created", "—", f"29-09-{this_year} 11:13"))

    print()
    print("All checks passed." if not failures else f"{len(failures)} check(s) failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
