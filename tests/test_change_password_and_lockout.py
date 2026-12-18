"""
Change password (POST /api/auth/change-password) and F7 account lockout.

Change password: login required; a wrong current password, a too-short
new one, a mismatched confirmation or an unchanged password are rejected
without changing anything; on success the current session stays valid,
the user's other sessions end, the old password stops working and exactly
one audit entry is written. No submitted password ever appears in a
response (malformed requests included) or in the audit table.

Lockout: 7 wrong passwords (login and change-password count together)
lock the account for 15 minutes; while locked, even the right password
gets the same answer as a wrong one; one audit entry per lock; a correct
password resets the count; the lock ends after its time; 7 simultaneous
wrong logins lock exactly once.

Throwaway SQLite database and fake users only -- never the production
database or the running services.

    .venv/bin/python tests/test_change_password_and_lockout.py
"""

import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

COOKIE = "security_monitor_session"

OLD_PASSWORD = "old-password-Tr0ub4dor&3"
NEW_PASSWORD = "new-password-correct-horse-42"
WRONG_PASSWORD = "wrong-password-guess-1234"
SHORT_PASSWORD = "short-pw"
# Every password this test submits; none may appear in any response or
# audit entry.
ALL_PASSWORDS = (OLD_PASSWORD, NEW_PASSWORD, WRONG_PASSWORD, SHORT_PASSWORD)


def main() -> int:
    db_path = temp_dir("password-test-") / "test.db"

    # Must be set before the app (and its engine) is imported; overrides
    # any DATABASE_URL already in the environment.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient
    from sqlalchemy import func, select, update

    from app.db.base import Base
    from app.db.models import AuditLog, User, UserSession
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import (
        MAX_FAILED_ATTEMPTS,
        WRONG_CURRENT_PASSWORD_MESSAGE,
        authenticate_user,
        create_user,
    )

    # Refuse to run against anything but this run's temporary database.
    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    Base.metadata.create_all(engine)

    failures: list[str] = []
    responses_seen: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label} {detail}")
        if not ok:
            failures.append(f"{label} {detail}")

    def make_user(username: str) -> int:
        with SessionLocal() as db:
            return create_user(db, username=username, password=OLD_PASSWORD).id

    def user_row(user_id: int) -> User:
        with SessionLocal() as db:
            user = db.get(User, user_id)
            db.expunge(user)
            return user

    def session_count(user_id: int) -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(UserSession)
                             .where(UserSession.user_id == user_id))

    def audits(user_id: int, action: str) -> list[AuditLog]:
        with SessionLocal() as db:
            rows = db.scalars(select(AuditLog).where(
                AuditLog.user_id == user_id, AuditLog.action == action)).all()
            for row in rows:
                db.expunge(row)
            return rows

    def login(username: str, password: str) -> tuple[TestClient, str]:
        """New browser logging in; returns it and where login sent it."""
        client = TestClient(app)
        response = client.post("/api/auth/login",
                               data={"username": username, "password": password},
                               follow_redirects=False)
        responses_seen.append(response.text)
        return client, response.headers.get("location", "")

    def change(client: TestClient, current: str, new: str, confirm: str):
        response = client.post("/api/auth/change-password", json={
            "current_password": current, "new_password": new,
            "new_password_confirm": confirm})
        responses_seen.append(response.text)
        return response

    # ------------------------------------------------------------------
    print("1. Change password")
    alice = make_user("Alice Fake")
    a, where = login("Alice Fake", OLD_PASSWORD)
    check("login (session A)", where == "/", f"-> {where}")
    b, _ = login("Alice Fake", OLD_PASSWORD)
    check("second session B", session_count(alice) == 2, f"-> {session_count(alice)}")
    old_hash = user_row(alice).password_hash

    response = TestClient(app).post("/api/auth/change-password", json={
        "current_password": OLD_PASSWORD, "new_password": NEW_PASSWORD,
        "new_password_confirm": NEW_PASSWORD})
    responses_seen.append(response.text)
    check("without login -> 401", response.status_code == 401, f"-> {response.status_code}")

    rejected = [
        ("wrong current password", WRONG_PASSWORD, NEW_PASSWORD, NEW_PASSWORD,
         WRONG_CURRENT_PASSWORD_MESSAGE),
        ("confirmation mismatch", OLD_PASSWORD, NEW_PASSWORD, NEW_PASSWORD + "x",
         "The new passwords don't match."),
        ("too short", OLD_PASSWORD, SHORT_PASSWORD, SHORT_PASSWORD,
         "The new password must contain at least 12 characters."),
        ("same as current", OLD_PASSWORD, OLD_PASSWORD, OLD_PASSWORD,
         "The new password must be different from the current one."),
    ]
    for label, current, new, confirm, message in rejected:
        response = change(a, current, new, confirm)
        check(f"{label} -> 400 with its message",
              response.status_code == 400 and response.json().get("detail") == message,
              f"-> {response.status_code} {response.json().get('detail')}")
    check("nothing changed by rejected requests",
          user_row(alice).password_hash == old_hash and session_count(alice) == 2)
    check("correct current password reset the wrong-password count",
          user_row(alice).failed_login_attempts == 0,
          f"-> {user_row(alice).failed_login_attempts}")

    # Malformed bodies must be rejected without echoing anything back.
    for label, kwargs in (
        ("non-JSON body", {"content": f"current_password={OLD_PASSWORD}"}),
        ("JSON list body", {"json": [OLD_PASSWORD, NEW_PASSWORD]}),
        ("non-string field", {"json": {"current_password": [OLD_PASSWORD],
                                       "new_password": NEW_PASSWORD,
                                       "new_password_confirm": NEW_PASSWORD}}),
    ):
        response = a.post("/api/auth/change-password", **kwargs)
        responses_seen.append(response.text)
        check(f"{label} -> 400", response.status_code == 400, f"-> {response.status_code}")

    response = change(a, OLD_PASSWORD, NEW_PASSWORD, NEW_PASSWORD)
    check("valid change -> 200", response.status_code == 200, f"-> {response.status_code}")
    check("reports 1 other session ended",
          response.json().get("other_sessions_ended") == 1, f"-> {response.json()}")
    check("current session A still valid", a.get("/api/auth/me").status_code == 200)
    check("other session B ended", b.get("/api/auth/me").status_code == 401)
    check("only one session left", session_count(alice) == 1, f"-> {session_count(alice)}")
    new_hash = user_row(alice).password_hash
    check("stored as a new argon2 hash", new_hash != old_hash and new_hash.startswith("$argon2"))
    _, where = login("Alice Fake", OLD_PASSWORD)
    check("old password no longer logs in", where == "/login?error=1", f"-> {where}")
    _, where = login("Alice Fake", NEW_PASSWORD)
    check("new password logs in", where == "/", f"-> {where}")

    entries = audits(alice, "PASSWORD_CHANGED")
    check("exactly one PASSWORD_CHANGED audit entry", len(entries) == 1, f"-> {len(entries)}")
    check("audit entry holds only the session count",
          bool(entries) and entries[0].changes == {"other_sessions_ended": 1},
          f"-> {entries[0].changes if entries else None}")

    # ------------------------------------------------------------------
    print("2. Lockout (F7)")
    bob = make_user("Bob Fake")
    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        login("Bob Fake", WRONG_PASSWORD)
    check(f"{MAX_FAILED_ATTEMPTS - 1} wrong -> counted, not locked",
          user_row(bob).failed_login_attempts == MAX_FAILED_ATTEMPTS - 1
          and user_row(bob).locked_until is None)
    _, where = login("Bob Fake", OLD_PASSWORD)
    check("then the right password works", where == "/", f"-> {where}")
    check("success resets the count", user_row(bob).failed_login_attempts == 0)

    for _ in range(MAX_FAILED_ATTEMPTS):
        _, wrong_where = login("Bob Fake", WRONG_PASSWORD)
    check(f"{MAX_FAILED_ATTEMPTS} wrong -> locked", user_row(bob).locked_until is not None)
    locked_until = user_row(bob).locked_until.replace(tzinfo=timezone.utc)
    minutes = (locked_until - datetime.now(timezone.utc)).total_seconds() / 60
    check("locked for about 15 minutes", 14 < minutes <= 15, f"-> {minutes:.1f} min")
    _, where = login("Bob Fake", OLD_PASSWORD)
    check("right password while locked -> same answer as wrong",
          where == wrong_where == "/login?error=1", f"-> {where}")
    login("Bob Fake", WRONG_PASSWORD)
    check("attempts while locked don't extend the lock",
          user_row(bob).locked_until.replace(tzinfo=timezone.utc) == locked_until)
    entries = audits(bob, "ACCOUNT_LOCKED")
    check("exactly one ACCOUNT_LOCKED audit entry", len(entries) == 1, f"-> {len(entries)}")
    check("audit entry records the source",
          bool(entries) and entries[0].changes.get("source") == "login",
          f"-> {entries[0].changes if entries else None}")
    _, where = login("Nobody Fake", OLD_PASSWORD)
    check("unknown user -> same answer", where == "/login?error=1", f"-> {where}")

    with SessionLocal() as db:
        db.execute(update(User).where(User.id == bob).values(
            locked_until=datetime.now(timezone.utc) - timedelta(seconds=1)))
        db.commit()
    _, where = login("Bob Fake", OLD_PASSWORD)
    check("after the lock expires the right password works", where == "/", f"-> {where}")
    check("and clears the lock", user_row(bob).locked_until is None
          and user_row(bob).failed_login_attempts == 0)

    # Wrong current passwords on change-password count toward the lock.
    carol = make_user("Carol Fake")
    c, _ = login("Carol Fake", OLD_PASSWORD)
    for _ in range(MAX_FAILED_ATTEMPTS):
        change(c, WRONG_PASSWORD, NEW_PASSWORD, NEW_PASSWORD)
    check("wrong current passwords lock the account", user_row(carol).locked_until is not None)
    response = change(c, OLD_PASSWORD, NEW_PASSWORD, NEW_PASSWORD)
    check("right current password while locked -> same message as wrong",
          response.status_code == 400
          and response.json().get("detail") == WRONG_CURRENT_PASSWORD_MESSAGE,
          f"-> {response.status_code} {response.json().get('detail')}")
    _, where = login("Carol Fake", OLD_PASSWORD)
    check("login is locked too", where == "/login?error=1", f"-> {where}")
    entries = audits(carol, "ACCOUNT_LOCKED")
    check("lock audited with source change_password",
          len(entries) == 1 and entries[0].changes.get("source") == "change_password",
          f"-> {[e.changes for e in entries]}")

    # 7 wrong logins at the same moment (as from two API workers): each
    # counts, and the account is locked -- and audited -- exactly once.
    dave = make_user("Dave Fake")
    barrier = threading.Barrier(MAX_FAILED_ATTEMPTS)
    errors: list[str] = []

    def wrong_login() -> None:
        barrier.wait()
        try:
            with SessionLocal() as db:
                authenticate_user(db, username="Dave Fake", password=WRONG_PASSWORD)
        except Exception as exc:  # reported, not swallowed
            errors.append(repr(exc))

    threads = [threading.Thread(target=wrong_login) for _ in range(MAX_FAILED_ATTEMPTS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check("simultaneous attempts ran without errors", not errors, f"-> {errors}")
    check("simultaneous attempts -> locked", user_row(dave).locked_until is not None)
    check("... and audited exactly once", len(audits(dave, "ACCOUNT_LOCKED")) == 1,
          f"-> {len(audits(dave, 'ACCOUNT_LOCKED'))}")

    # ------------------------------------------------------------------
    print("3. No password anywhere")
    leaked = [p for p in ALL_PASSWORDS if any(p in text for text in responses_seen)]
    check(f"no password in any of {len(responses_seen)} responses", not leaked, f"-> {leaked}")
    with SessionLocal() as db:
        audit_text = json.dumps([row.changes for row in db.scalars(select(AuditLog))],
                                default=str)
        hashes = [row for row in db.scalars(select(User.password_hash))]
    leaked = [p for p in ALL_PASSWORDS if p in audit_text]
    check("no password in the audit table", not leaked, f"-> {leaked}")
    check("no password hash in the audit table", not any(h in audit_text for h in hashes))

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_change_password_and_lockout() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
