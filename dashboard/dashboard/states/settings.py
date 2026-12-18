import httpx
import reflex as rx

from ..config import API_BASE_URL
from ..utils import api_client


# /login is served by the FastAPI backend, not by Reflex, so reaching it
# needs a full page load. rx.redirect("/login") would go through Reflex's
# client-side router (which has no /login page), and is_external=True
# opens a new tab instead.
GO_TO_LOGIN_SCRIPT = 'window.location.replace("/login");'

# Logout has to be requested by the browser itself: the session cookie is
# HttpOnly, so only the Set-Cookie on the logout response can clear it,
# and that response only reaches the browser if the browser made the
# request. (If the Reflex backend called /api/auth/logout, the server
# session would be deleted but the browser would keep the stale cookie.)
# nginx passes /api/auth/logout through without the login check, and the
# endpoint deletes the session and clears the cookie. redirect: "manual"
# skips fetching the /login page in the background -- the Set-Cookie on
# the 303 is applied either way -- and the page then loads /login for
# real, even if the request failed.
LOGOUT_SCRIPT = (
    'fetch("/api/auth/logout", {'
    'method: "POST", credentials: "same-origin", redirect: "manual"'
    "})"
    ".catch(() => null)"
    ".finally(() => { "
    + GO_TO_LOGIN_SCRIPT
    + " });"
)


class SettingsState(rx.State):
    """State for the Settings page. Each settings section keeps its own
    fields and events here, under its own heading."""

    # --------------------------------------------------
    # Account
    # --------------------------------------------------
    username: str = ""

    loading: bool = False
    error_message: str = ""

    @rx.event
    async def load_settings(self):
        self.loading = True
        self.error_message = ""

        yield

        try:
            async with api_client(
                state=self,
            ) as client:
                response = await client.get(
                    f"{API_BASE_URL}/api/auth/me",
                )

            # The session ended since the page was opened (logged out in
            # another tab, or expired): send the browser to the login page.
            if response.status_code == 401:
                self.username = ""
                yield rx.call_script(
                    GO_TO_LOGIN_SCRIPT
                )
                return

            response.raise_for_status()

            data = response.json()

            self.username = str(
                data.get("username")
                or ""
            )

        except httpx.HTTPError as exc:
            self.error_message = (
                f"Could not load account details: {exc}"
            )

        finally:
            self.loading = False

    # --------------------------------------------------
    # Change password
    # --------------------------------------------------
    # Only the outcome is kept in state. The passwords themselves are
    # never stored here: they arrive once in form_data, are sent to the
    # API, and are gone -- so they're never synced back to the browser.
    password_saving: bool = False
    password_message: str = ""
    password_error: str = ""

    @rx.event
    async def change_password(
        self,
        form_data: dict,
    ):
        self.password_saving = True
        self.password_message = ""
        self.password_error = ""

        yield

        try:
            async with api_client(
                state=self,
                timeout=30.0,
            ) as client:
                response = await client.post(
                    f"{API_BASE_URL}/api/auth/change-password",
                    json={
                        "current_password": str(
                            form_data.get("current_password") or ""
                        ),
                        "new_password": str(
                            form_data.get("new_password") or ""
                        ),
                        "new_password_confirm": str(
                            form_data.get("new_password_confirm") or ""
                        ),
                    },
                )

            if response.status_code == 401:
                yield rx.call_script(
                    GO_TO_LOGIN_SCRIPT
                )
                return

            if response.status_code == 400:
                # The API's 400 messages are fixed texts that never
                # contain the submitted passwords.
                self.password_error = str(
                    response.json().get("detail")
                    or "The password could not be changed."
                )
                return

            response.raise_for_status()

            ended = int(
                response.json().get("other_sessions_ended")
                or 0
            )

            self.password_message = (
                "Password changed."
                + (
                    f" Signed out {ended} other session"
                    f"{'' if ended == 1 else 's'}."
                    if ended
                    else ""
                )
            )

        except (httpx.HTTPError, ValueError):
            # Deliberately generic: exception text is never shown here.
            self.password_error = (
                "The password could not be changed. Please try again."
            )

        finally:
            self.password_saving = False
