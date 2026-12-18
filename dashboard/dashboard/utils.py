import re
from datetime import date, datetime, timedelta, timezone
from html import unescape
from html.parser import HTMLParser
from zoneinfo import ZoneInfo

import httpx
import reflex as rx

from .config import SESSION_COOKIE_NAME


# The day the date presets count from, as on the backend (Europe/Rome).
LOCAL_TZ = ZoneInfo("Europe/Rome")

# Every date the dashboard shows, for every user (never the browser's
# locale): dd-mm-yyyy, with a time dd-mm-yyyy HH:MM. The API and the
# state keep ISO (yyyy-mm-dd); the date field (components/date_field.py)
# shows and reads this format too.
DATE_FORMAT = "%d-%m-%Y"
DATETIME_FORMAT = "%d-%m-%Y %H:%M"


def iso_date(value) -> str:
    """value when it's an ISO date (yyyy-mm-dd), else "": what filters
    send, so text typed in a date field that isn't a date is skipped."""
    text = str(value or "").strip()
    try:
        return date.fromisoformat(text).isoformat() if len(text) == 10 else ""
    except ValueError:
        return ""


def invalid_date_message(**fields) -> str:
    """A form's error when one of its date fields holds text that isn't
    a date, e.g. invalid_date_message(**{"Contract start": value}); ""
    when all are dates or empty."""
    for name, value in fields.items():
        if str(value or "").strip() and not iso_date(value):
            return f"{name}: enter a date as dd-mm-yyyy, e.g. 21-10-2026."
    return ""


def date_label(value) -> str:
    """An ISO date (or the date part of a timestamp, as given) as
    dd-mm-yyyy; "" when there's none or it isn't a date."""
    iso = iso_date(str(value or "")[:10])
    return date.fromisoformat(iso).strftime(DATE_FORMAT) if iso else ""


def not_affected_note(item: dict) -> str:
    """A client + CVE marked Not affected (API fields not_affected,
    not_affected_at, not_affected_by): "by Marco, 27-10-2026"; only the
    date when who is unknown; "" when not marked."""
    if not item.get("not_affected"):
        return ""
    day = date_label(item.get("not_affected_at") or "")
    by = item.get("not_affected_by") or ""
    if by:
        return f"by {by}, {day}" if day else f"by {by}"
    return day


def local_datetime_label(value) -> str:
    """An API timestamp (UTC when it has no zone) in Italian time, as
    dd-mm-yyyy HH:MM; "" when there's none."""
    parsed = _parse_utc(value)
    return parsed.astimezone(LOCAL_TZ).strftime(DATETIME_FORMAT) if parsed else ""


def last_days_range(days: int) -> tuple[str, str]:
    """(from, to) dates for "Last N days": today and the N-1 days
    before it, as YYYY-MM-DD for the date inputs."""
    today = datetime.now(LOCAL_TZ).date()

    return (
        (today - timedelta(days=days - 1)).isoformat(),
        today.isoformat(),
    )


def _parse_utc(value) -> datetime | None:
    """An API date (ISO; UTC when it has no zone) as an aware datetime."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def vendor_date_label(value) -> str:
    """A vendor's published / updated date in Italian time, e.g.
    "12-10-2026 15:26"; "" when there's none. Vendors that give only a
    date are stored at midnight UTC: shown as that date, without a time
    (converting it would make up a time, 02:00)."""
    parsed = _parse_utc(value)
    if parsed is None:
        return ""
    utc = parsed.astimezone(timezone.utc)
    if (utc.hour, utc.minute, utc.second, utc.microsecond) == (0, 0, 0, 0):
        return utc.strftime(DATE_FORMAT)
    return parsed.astimezone(LOCAL_TZ).strftime(DATETIME_FORMAT)


def detected_label(value) -> str:
    """When our system detected a change, in Italian time:
    "13-10-2026 07:32"; "" when there's none."""
    return local_datetime_label(value)


def session_cookie_value(
    *,
    state: rx.State,
) -> str | None:
    """The user's login session token from the browser's Cookie header
    (sent with the dashboard's websocket connection), or None when the
    browser sent none -- the API then answers 401."""
    raw_header = state.router.headers.cookie or ""

    # Parsed by hand rather than with http.cookies.SimpleCookie, which
    # drops the whole header if any unrelated cookie on the site has
    # characters it doesn't accept.
    for part in raw_header.split(";"):
        name, separator, value = part.strip().partition("=")

        if separator and name == SESSION_COOKIE_NAME and value:
            return value

    return None


def api_client(
    *,
    state: rx.State,
    timeout: float = 10.0,
) -> httpx.AsyncClient:
    """HTTP client for the backend API that sends the current user's
    session cookie with every request, reads included.

    Every API data route requires a logged-in user, and the dashboard's
    backend calls the API on the user's behalf, so each call must carry
    that user's session. Only the session cookie is forwarded -- not the
    browser's other cookies for this site, which the API has no use for.
    """
    token = session_cookie_value(state=state)

    headers = (
        {"Cookie": f"{SESSION_COOKIE_NAME}={token}"}
        if token
        else {}
    )

    return httpx.AsyncClient(
        timeout=timeout,
        headers=headers,
        event_hooks={"response": [_raise_read_only]},
    )


READ_ONLY_MESSAGE = "Your account is read-only."


async def _raise_read_only(response: httpx.Response) -> None:
    """A 403 from the API means the user's role can't make this change
    (Delivery is read-only): every page's error message then says so,
    instead of "Client error '403 Forbidden' for url ..."."""
    if response.status_code == 403:
        raise httpx.HTTPStatusError(
            READ_ONLY_MESSAGE,
            request=response.request,
            response=response,
        )


class HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []

    def handle_data(
        self,
        data: str,
    ):
        text = data.strip()

        if text:
            self.parts.append(text)

    def get_text(self) -> str:
        return "\n\n".join(
            self.parts
        )


def html_to_text(
    value: str | None,
) -> str:
    if not value:
        return ""

    parser = HTMLTextExtractor()

    parser.feed(
        unescape(value)
    )

    return parser.get_text()

# Deliberately loose, as on the backend: something@domain.tld, no spaces.
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Contacts shown per client in the Clients list; the rest as "+N more".
LIST_CONTACTS = 3


def contact_payload(
    contacts: list[dict],
) -> list[dict]:
    """A form's contacts as the API takes them: fields stripped (empty ->
    None), fully empty rows left out (as the backend does). Primary only
    where marked: it's optional, never assumed."""
    payload = []

    for contact in contacts:
        name, email, phone = (
            contact[field].strip() or None
            for field in ("name", "email", "phone")
        )

        if not (name or email or phone):
            continue

        item = {
            "name": name,
            "email": email,
            "phone": phone,
            "is_primary": contact["is_primary"],
        }

        # Edit form rows: id 0 is a new contact.
        if "id" in contact:
            item = {"id": contact["id"] or None, **item}

        payload.append(item)

    return payload


def invalid_contact_email_message(
    contacts: list[dict],
) -> str:
    """A form's error when a contact's email (when given) isn't one; ""
    otherwise."""
    for contact in contacts:
        email = contact["email"].strip()
        if email and not EMAIL_PATTERN.match(email):
            return f"Contact email \"{email}\" isn't a valid email address."
    return ""


def contact_label(
    contact: dict,
) -> str:
    """How a contact is named: its name, else its email, else its phone."""
    return str(
        contact.get("name")
        or contact.get("email")
        or contact.get("phone")
        or ""
    )


def contact_line(
    contact: dict,
) -> dict:
    """One contact as a line of the Clients list: its label, then its
    other details."""
    label = contact_label(contact)

    return {
        "label": label,
        "details": " · ".join(
            str(value)
            for value in (contact.get("email"), contact.get("phone"))
            if value and value != label
        ),
        "is_primary": bool(contact.get("is_primary")),
    }
