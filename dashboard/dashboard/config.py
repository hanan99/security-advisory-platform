import os


API_BASE_URL = os.getenv(
    "SECURITY_MONITOR_API_URL",
    "http://127.0.0.1:8080",
).rstrip("/")


# Name of the backend's login session cookie. Must match COOKIE_NAME in
# app/api/auth.py: the dashboard forwards only this cookie to the API
# (see utils.api_client), and every API data route rejects a request
# without it.
SESSION_COOKIE_NAME = "security_monitor_session"