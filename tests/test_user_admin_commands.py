"""
Admin commands disable-user, enable-user and reset-password
(app/scripts/set_user_active.py, app/scripts/reset_password.py).

Disable: the account becomes inactive, all its sessions end at once
(an open browser is logged out on its next request), login fails, the
user leaves the assignee list but keeps their name where it already
appears; one DISABLED audit entry by "system". Enable: the reverse, one
ENABLED entry. Running either twice changes nothing.

Reset password: too short / mismatched passwords change nothing; on
success the old password stops working, the new one works, every
session ends and any lockout is cleared; one PASSWORD_RESET entry by
"system". No password or hash ever appears in the command's output or
in the audit table.

Throwaway SQLite database and fake users only -- never the production
database or the running services.

    .venv/bin/python tests/test_user_admin_commands.py
"""

import builtins
import contextlib
import io
import json
import os
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

OLD_PASSWORD = "old-password-Tr0ub4dor&3"
NEW_PASSWORD = "new-password-correct-horse-42"
SHORT_PASSWORD = "short-pw"


def main() -> int:
    db_path = temp_dir("user-admin-test-") / "test.db"

    # Must be set before the app (and its engine) is imported.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    from app.db.base import Base
    from app.db.models import AuditLog, User, UserSession
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.scripts import reset_password as reset_script
    from app.scripts import set_user_active as active_script
    from app.services.assignments import _user_names
    from app.services.auth import MAX_FAILED_ATTEMPTS, create_user

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label} {detail}")
        if not ok:
            failures.append(f"{label} {detail}")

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
                AuditLog.entity_type == "USER", AuditLog.entity_id == user_id,
                AuditLog.action == action)).all()
            for row in rows:
                db.expunge(row)
            return rows

    def login(username: str, password: str) -> TestClient:
        client = TestClient(app)
        client.post("/api/auth/login", data={"username": username, "password": password},
                    follow_redirects=False)
        return client

    def logged_in(client: TestClient) -> bool:
        return client.get("/api/auth/me").status_code == 200

    def run(script, args, answers: list[str], secrets: list[str] = ()) -> tuple[int, str]:
        """Run a command's main() with typed answers; returns (exit code, output)."""
        answers, secrets = list(answers), list(secrets)
        out = io.StringIO()
        original_input = builtins.input
        original_getpass = script.getpass if hasattr(script, "getpass") else None
        builtins.input = lambda prompt="": (out.write(prompt), answers.pop(0))[1]
        if original_getpass is not None:
            script.getpass = lambda prompt="": (out.write(prompt), secrets.pop(0))[1]
        code = 0
        try:
            with contextlib.redirect_stdout(out):
                script.main(*args)
        except SystemExit as exc:
            code = exc.code or 0
        finally:
            builtins.input = original_input
            if original_getpass is not None:
                script.getpass = original_getpass
        return code, out.getvalue()

    with SessionLocal() as db:
        alice = create_user(db, username="Alice Fake", password=OLD_PASSWORD).id
        bob = create_user(db, username="Bob Fake", password=OLD_PASSWORD).id

    # ------------------------------------------------------------------
    print("1. Disable")
    a1, a2 = login("Alice Fake", OLD_PASSWORD), login("Alice Fake", OLD_PASSWORD)
    viewer = login("Bob Fake", OLD_PASSWORD)
    check("two sessions before", session_count(alice) == 2, f"-> {session_count(alice)}")
    names = [u["name"] for u in viewer.get("/api/users/").json()]
    check("listed as assignee before", "Alice Fake" in names, str(names))

    code, out = run(active_script, [["disable"]], ["alice fake", "n"])
    check("answer 'n' cancels", code == 1 and user_row(alice).is_active, out)
    check("... no audit entry", not audits(alice, "DISABLED"))

    code, out = run(active_script, [["disable"]], ["alice fake", "y"])
    check("shows name and role", "Name: Alice Fake" in out and "Role: CVE" in out, out)
    check("disabled", code == 0 and not user_row(alice).is_active, out)
    check("all sessions ended", session_count(alice) == 0, f"-> {session_count(alice)}")
    check("open browser logged out", not logged_in(a1) and not logged_in(a2))
    check("login fails", not logged_in(login("Alice Fake", OLD_PASSWORD)))
    names = [u["name"] for u in viewer.get("/api/users/").json()]
    check("not in the assignee list", "Alice Fake" not in names, str(names))
    with SessionLocal() as db:
        check("name kept for existing assignments/notes",
              _user_names(db, {alice}) == {alice: "Alice Fake"})
    entries = audits(alice, "DISABLED")
    check("one DISABLED entry by system",
          len(entries) == 1 and entries[0].user_id is None, f"-> {len(entries)}")

    code, out = run(active_script, [["disable"]], ["Alice Fake"])
    check("disable again: no change", code == 0 and "No change" in out
          and len(audits(alice, "DISABLED")) == 1, out)

    # ------------------------------------------------------------------
    print("2. Enable")
    code, out = run(active_script, [["enable"]], ["Alice Fake", "yes"])
    check("enabled", code == 0 and user_row(alice).is_active, out)
    check("can log in again", logged_in(login("Alice Fake", OLD_PASSWORD)))
    names = [u["name"] for u in viewer.get("/api/users/").json()]
    check("back in the assignee list", "Alice Fake" in names, str(names))
    entries = audits(alice, "ENABLED")
    check("one ENABLED entry by system",
          len(entries) == 1 and entries[0].user_id is None, f"-> {len(entries)}")
    code, out = run(active_script, [["enable"]], ["Alice Fake"])
    check("enable again: no change", "No change" in out and len(audits(alice, "ENABLED")) == 1, out)
    code, out = run(active_script, [["enable"]], ["Nobody Fake"])
    check("unknown user refused", code == 1 and "no user" in out, out)

    # ------------------------------------------------------------------
    print("3. Reset password")
    b1 = login("Bob Fake", OLD_PASSWORD)
    old_hash = user_row(bob).password_hash
    for _ in range(MAX_FAILED_ATTEMPTS):
        login("Bob Fake", "wrong-password-guess-1234")
    check("Bob locked", user_row(bob).locked_until is not None)

    outputs = []
    code, out = run(reset_script, [], ["Bob Fake"], [SHORT_PASSWORD, SHORT_PASSWORD])
    outputs.append(out)
    check("too short refused", code == 1 and user_row(bob).password_hash == old_hash, out)
    code, out = run(reset_script, [], ["Bob Fake"], [NEW_PASSWORD, NEW_PASSWORD + "x"])
    outputs.append(out)
    check("mismatch refused", code == 1 and user_row(bob).password_hash == old_hash, out)
    check("... no audit entry", not audits(bob, "PASSWORD_RESET"))

    sessions_before = session_count(bob)
    code, out = run(reset_script, [], ["Bob Fake"], [NEW_PASSWORD, NEW_PASSWORD])
    outputs.append(out)
    row = user_row(bob)
    check("reset", code == 0 and row.password_hash != old_hash, out)
    check("all sessions ended", sessions_before > 0 and session_count(bob) == 0,
          f"{sessions_before} -> {session_count(bob)}")
    check("browser logged out", not logged_in(b1) and not logged_in(viewer))
    check("lockout cleared", row.locked_until is None and row.failed_login_attempts == 0)
    check("old password fails", not logged_in(login("Bob Fake", OLD_PASSWORD)))
    check("new password works", logged_in(login("Bob Fake", NEW_PASSWORD)))
    entries = audits(bob, "PASSWORD_RESET")
    check("one PASSWORD_RESET entry by system",
          len(entries) == 1 and entries[0].user_id is None, f"-> {len(entries)}")

    # ------------------------------------------------------------------
    print("4. No password or hash anywhere")
    with SessionLocal() as db:
        audit_text = json.dumps([
            [r.action, r.changes] for r in db.scalars(select(AuditLog)).all()
        ], default=str)
    hashes = (old_hash, row.password_hash)
    for label, text in (("command output", "".join(outputs)), ("audit table", audit_text)):
        leaked = [p for p in (OLD_PASSWORD, NEW_PASSWORD, SHORT_PASSWORD, *hashes) if p in text]
        check(f"none in {label}", not leaked, f"-> {len(leaked)} found")

    # ------------------------------------------------------------------
    print("5. Recent Changes labels")
    activity = (REPO / "dashboard/dashboard/states/activity.py").read_text()
    for action, label in (("DISABLED", "Account disabled"), ("ENABLED", "Account enabled"),
                          ("PASSWORD_RESET", "Password reset by an administrator")):
        check(f"{action} has a label", f'"{action}"' in activity and label in activity)

    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("All checks passed.")
    return 0


def test_user_admin_commands() -> None:
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
