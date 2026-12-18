"""
Settings page logout: the browser ends up logged out on both sides.

1. API level (TestClient): logout deletes the session, clears the cookie
   and redirects to /login; the old cookie then gets 401.
2. Browser level (headless Chromium via Playwright): the real API runs on
   a temporary port next to a stand-in page whose button runs the exact
   LOGOUT_SCRIPT from dashboard/dashboard/states/settings.py. Log in
   through the real /login form, click Log out, and check the cookie is
   gone, the browser is on /login and the session is deleted.

Throwaway SQLite database and a fake user only -- never the production
database or the running services.

    .venv/bin/python tests/test_settings_logout.py
"""

import ast
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

COOKIE = "security_monitor_session"
USERNAME = "Settings Tester"
PASSWORD = "correct horse battery staple 42"


def logout_script_from_dashboard() -> str:
    """LOGOUT_SCRIPT exactly as the dashboard defines it. The dashboard
    has its own venv (with Reflex), so the two constants are evaluated
    from the source file instead of imported."""
    source = (REPO / "dashboard/dashboard/states/settings.py").read_text()
    namespace: dict = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") in (
            "GO_TO_LOGIN_SCRIPT", "LOGOUT_SCRIPT",
        ):
            exec(compile(ast.Module([node], []), "settings.py", "exec"), namespace)
    return namespace["LOGOUT_SCRIPT"]


def main() -> int:
    db_path = temp_dir("settings-test-") / "test.db"

    # Must be set before the app (and its engine) is imported; overrides
    # any DATABASE_URL already in the environment. Cookies over plain
    # HTTP need the Secure flag off, as in the test server below.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    os.environ.pop("AUTH_COOKIE_SECURE", None)
    sys.path.insert(0, str(REPO))

    import httpx
    import uvicorn
    from fastapi.responses import HTMLResponse
    from fastapi.testclient import TestClient
    from playwright.sync_api import sync_playwright
    from sqlalchemy import func, select

    from app.db.base import Base
    from app.db.models import UserSession
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    # Refuse to run against anything but this run's temporary database.
    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label} {detail}")
        if not ok:
            failures.append(f"{label} {detail}")

    def sessions() -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(UserSession))

    # --------------------------------------------------
    print("1. API level")
    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    token = client.cookies.get(COOKIE)
    check("login sets session cookie", response.status_code == 303 and bool(token),
          f"-> {response.status_code}")
    me = client.get("/api/auth/me")
    check("/api/auth/me returns the username",
          me.status_code == 200 and me.json().get("username") == USERNAME, f"-> {me.status_code}")
    check("one session stored", sessions() == 1, f"-> {sessions()}")

    response = client.post("/api/auth/logout", follow_redirects=False)
    set_cookie = response.headers.get("set-cookie", "")
    check("logout redirects to /login",
          response.status_code == 303 and response.headers.get("location") == "/login",
          f"-> {response.status_code} {response.headers.get('location')}")
    check("logout response clears the cookie",
          set_cookie.startswith(f"{COOKIE}=") and "Max-Age=0" in set_cookie, f"-> {set_cookie[:80]}")
    check("session deleted on the server", sessions() == 0, f"-> {sessions()}")

    old = TestClient(app, cookies={COOKIE: token})
    for path in ("/api/auth/me", "/api/auth/check", "/api/clients/"):
        status = old.get(path).status_code
        check(f"old cookie on {path}", status == 401, f"-> {status}")

    # --------------------------------------------------
    print("2. Browser level (headless Chromium)")
    logout_script = logout_script_from_dashboard()

    # Stand-in for the Reflex Settings page, registered on this test
    # process's app only: the Log out button's rx.call_script evals the
    # same script in the browser.
    @app.get("/__settings_test", response_class=HTMLResponse, include_in_schema=False)
    def settings_stand_in() -> str:
        return (
            "<!doctype html><title>settings</title>"
            "<button id='logout'>Log out</button>"
            "<script>document.getElementById('logout').addEventListener("
            f"'click', () => eval({json.dumps(logout_script)}));</script>"
        )

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()

            page.goto(f"{base}/login")
            page.fill("input[name=username]", USERNAME)
            page.fill("input[name=password]", PASSWORD)
            page.click("[type=submit]")
            page.wait_for_load_state()
            browser_token = next(
                (c["value"] for c in context.cookies() if c["name"] == COOKIE), None)
            check("browser logged in (cookie set)", bool(browser_token))
            check("one session stored", sessions() == 1, f"-> {sessions()}")

            page.goto(f"{base}/__settings_test")
            page.click("#logout")
            page.wait_for_url(f"{base}/login", timeout=10000)
            check("browser ends on /login", page.url == f"{base}/login", f"-> {page.url}")
            check("cookie removed from the browser",
                  all(c["name"] != COOKIE for c in context.cookies()),
                  f"-> {[c['name'] for c in context.cookies()]}")
            check("session deleted on the server", sessions() == 0, f"-> {sessions()}")
            check("login form shown (not redirected back in)",
                  page.locator("input[name=password]").count() == 1)
            browser.close()

        status = httpx.get(f"{base}/api/auth/me", cookies={COOKIE: browser_token}).status_code
        check("old browser cookie on /api/auth/me", status == 401, f"-> {status}")
    finally:
        server.should_exit = True

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_settings_logout() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
