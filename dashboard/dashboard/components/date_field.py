"""The dashboard's one date field: shows and accepts dd-mm-yyyy for every
user, whatever the browser's language (a native date input follows it:
mm/dd/yyyy in an en-US browser), with a calendar whose weeks start on
Monday. The React side is assets/date_field.js.

The state keeps ISO (yyyy-mm-dd, as the API) or "". Text that isn't a
date reaches the state as typed, with a message under the field; filters
skip it (utils.iso_date) and forms refuse to save it
(utils.invalid_date_message), so a wrong date is never sent nor silently
replaced by the old one.
"""

import reflex as rx
from reflex_base.event import passthrough_event_spec


class DateField(rx.Component):
    library = "$/public/date_field.js"
    tag = "DateField"

    # ISO yyyy-mm-dd, "" or text that isn't a date (shown as typed).
    value: rx.Var[str]
    # The Radix size: "1" in compact filters, "2" in forms.
    size: rx.Var[str]
    # The field's CSS width ("width" would become a style).
    field_width: rx.Var[str]
    # The accessible name (also names the calendar button).
    label: rx.Var[str]
    placeholder: rx.Var[str]
    disabled: rx.Var[bool]

    on_change: rx.EventHandler[passthrough_event_spec(str)]


def date_field(value, on_change, label: str, width: str = "150px", size: str = "2", **props) -> rx.Component:
    return DateField.create(
        value=value,
        on_change=on_change,
        label=label,
        field_width=width,
        size=size,
        **props,
    )
