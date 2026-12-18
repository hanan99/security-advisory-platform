"""
Saved searches are personal.

API (app/api/saved_searches.py):
- the owner is the logged-in user; a created_by in the request body is
  ignored
- each user lists only their own saved searches
- another user's saved search is a 404 to GET and DELETE, with the same
  answer as one that doesn't exist, and DELETE leaves it in place
- each user can delete their own
- two users can use the same name; the same user can't (409)
- without a session: 401, nothing saved

Migration d4a7c2e9f1b3:
- existing saved searches get the user whose username matches created_by
  (case and extra spaces ignored); unmatched ones keep owner_id NULL and
  are visible to nobody
- prints counts only, never a name
- deploy/db/saved_search_owner_counts.sql gives the same counts, before
  and after the migration
- downgrade works, and stops (changing nothing) when two users share a
  name; upgrade again works

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_saved_searches_personal.py
"""

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

ALICE = "Alice Analyst"
BOB = "Bob Analyst"
PASSWORD = "correct horse battery staple 42"
BEFORE = "c9d4e7a1f5b2"
COUNTS_SQL = REPO / "deploy/db/saved_search_owner_counts.sql"


def main() -> int:
    tmp = temp_dir("saved-personal-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                              cwd=REPO, env=os.environ, capture_output=True, text=True)

    result = alembic("upgrade", BEFORE)
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.main import app
    from app.services.auth import password_hash

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    engine = create_engine(url)
    now = datetime.now(timezone.utc)

    def sql_counts() -> str:
        # The production counts script, against this test database.
        _, rest = url.split("://", 1)
        user_host, database = rest.rsplit("/", 1)
        user, host_port = user_host.split("@")
        host, port = host_port.split(":")
        result = subprocess.run(
            ["psql", "-h", host, "-p", port, "-U", user, "-d", database,
             "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-f", str(COUNTS_SQL)],
            capture_output=True, text=True,
        )
        return (result.stdout + result.stderr).strip()

    # ------------------------------------------------------------------
    print("Migration")
    # Users as they were before this migration -- plain SQL, since the
    # app's User model has columns later migrations add (e.g. role).
    with engine.begin() as c:
        for name in (ALICE, BOB):
            c.execute(
                text("INSERT INTO users (username, password_hash, is_active, failed_login_attempts, "
                     "created_at, updated_at) VALUES (:n, :h, true, 0, :now, :now)"),
                {"n": name, "h": password_hash.hash(PASSWORD), "now": now},
            )
    old = [
        ("alice exact", ALICE),
        ("alice case and spaces", "  alice   ANALYST "),
        ("bob", BOB),
        ("unknown typed name", "Somebody Typed This"),
        ("test data", "test"),
    ]
    with engine.begin() as c:
        for name, created_by in old:
            c.execute(
                text("INSERT INTO saved_searches (name, created_by, filters, created_at, updated_at) "
                     "VALUES (:n, :b, CAST(:f AS JSON), :now, :now)"),
                {"n": name, "b": created_by, "f": json.dumps({"severity": "High"}), "now": now},
            )

    before = sql_counts()
    check("counts script before migration", before == "total=5 matched=3 unmatched=2", before)

    result = alembic("upgrade", "head")
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2
    output = result.stdout + result.stderr
    check("migration prints the counts",
          "5 total, 3 matched to a user, 2 unmatched" in output, output[-500:])
    check("migration prints no names",
          not any(n in output for n in ("Alice", "alice", "Bob", "Somebody", "test data")),
          output[-500:])
    after = sql_counts()
    check("counts script after migration: same counts", after == before, after)

    with engine.connect() as c:
        ids = dict(c.execute(text("SELECT id, username FROM users")).all())
        owners = {
            name: ids.get(owner_id)
            for name, owner_id in c.execute(text("SELECT name, owner_id FROM saved_searches")).all()
        }
    check("matched to owners (case and spaces ignored), unmatched NULL", owners == {
        "alice exact": ALICE, "alice case and spaces": ALICE, "bob": BOB,
        "unknown typed name": None, "test data": None}, str(owners))

    # ------------------------------------------------------------------
    print("API")

    def logged_in(username: str) -> TestClient:
        client = TestClient(app)
        response = client.post("/api/auth/login",
                               data={"username": username, "password": PASSWORD},
                               follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return client

    alice, bob = logged_in(ALICE), logged_in(BOB)
    base = "/api/saved-searches/"

    def names(client: TestClient) -> set[str]:
        return {s["name"] for s in client.get(base).json()}

    check("Alice lists only her own (migrated ones included)",
          names(alice) == {"alice exact", "alice case and spaces"}, str(names(alice)))
    check("Bob lists only his own", names(bob) == {"bob"}, str(names(bob)))

    response = alice.post(base, json={"name": "mine", "created_by": BOB, "filters": {"severity": "Low"}})
    check("POST with someone else's created_by", response.status_code == 201, str(response.status_code))
    alice_new = response.json()
    check("sent created_by ignored: owner and name are the session's",
          alice_new["created_by"] == ALICE, alice_new["created_by"])
    with engine.connect() as c:
        owner = c.execute(text("SELECT owner_id FROM saved_searches WHERE id = :i"),
                          {"i": alice_new["id"]}).scalar()
    check("stored owner_id is Alice", ids.get(owner) == ALICE, str(owner))
    check("Bob doesn't see it", "mine" not in names(bob))

    response = bob.post(base, json={"name": "mine", "filters": {}})
    check("Bob can use the same name", response.status_code == 201, str(response.status_code))
    bob_new = response.json()
    response = alice.post(base, json={"name": "MINE", "filters": {}})
    check("Alice can't reuse her own name (any case)", response.status_code == 409,
          str(response.status_code))

    missing = 999999
    other_get = bob.get(f"{base}{alice_new['id']}")
    missing_get = bob.get(f"{base}{missing}")
    check("GET someone else's: 404", other_get.status_code == 404, str(other_get.status_code))
    check("GET someone else's looks like a missing one",
          other_get.json()["detail"].replace(str(alice_new["id"]), "N")
          == missing_get.json()["detail"].replace(str(missing), "N"),
          f"{other_get.json()} vs {missing_get.json()}")
    response = bob.delete(f"{base}{alice_new['id']}")
    check("DELETE someone else's: 404", response.status_code == 404, str(response.status_code))
    check("... and it's still there", alice.get(f"{base}{alice_new['id']}").status_code == 200)

    with engine.connect() as c:
        unmatched_id = c.execute(text("SELECT id FROM saved_searches WHERE owner_id IS NULL LIMIT 1")).scalar()
    check("an unmatched (ownerless) one is a 404 to everyone",
          alice.get(f"{base}{unmatched_id}").status_code == 404
          and bob.get(f"{base}{unmatched_id}").status_code == 404
          and bob.delete(f"{base}{unmatched_id}").status_code == 404)

    response = bob.delete(f"{base}{bob_new['id']}")
    check("Bob deletes his own", response.status_code == 204, str(response.status_code))
    check("... gone for Bob", bob.get(f"{base}{bob_new['id']}").status_code == 404)
    response = alice.delete(f"{base}{alice_new['id']}")
    check("Alice deletes her own", response.status_code == 204, str(response.status_code))
    check("Alice's list after delete", names(alice) == {"alice exact", "alice case and spaces"},
          str(names(alice)))

    anonymous = TestClient(app)
    with engine.connect() as c:
        count_before = c.execute(text("SELECT count(*) FROM saved_searches")).scalar()
    response = anonymous.post(base, json={"name": "anon", "created_by": ALICE, "filters": {}})
    with engine.connect() as c:
        count_after = c.execute(text("SELECT count(*) FROM saved_searches")).scalar()
    check("POST without session: 401, nothing saved",
          response.status_code == 401 and count_after == count_before, str(response.status_code))

    # ------------------------------------------------------------------
    print("Downgrade")
    alice.post(base, json={"name": "shared name", "filters": {}})
    bob.post(base, json={"name": "shared name", "filters": {}})
    result = alembic("downgrade", BEFORE)
    check("downgrade stops when two users share a name",
          result.returncode != 0 and "used by more than one user" in result.stderr, result.stderr[-300:])
    with engine.connect() as c:
        still = c.execute(text("SELECT count(*) FROM information_schema.columns "
                               "WHERE table_name = 'saved_searches' AND column_name = 'owner_id'")).scalar()
    check("... and changed nothing", still == 1)
    with engine.begin() as c:
        c.execute(text("DELETE FROM saved_searches WHERE name = 'shared name' AND owner_id = "
                       "(SELECT id FROM users WHERE username = :b)"), {"b": BOB})
    result = alembic("downgrade", BEFORE)
    check("downgrade", result.returncode == 0, result.stderr[-300:])
    result = alembic("upgrade", "head")
    check("upgrade again", result.returncode == 0, result.stderr[-300:])
    engine.dispose()

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_saved_searches_personal() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
