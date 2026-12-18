"""
Analyst notes: the author is always the logged-in user.

1. POST sets created_by from the session's user; a created_by in the
   request body (as an older dashboard sends) is ignored.
2. Two users each get their own name on their notes.
3. Editing a note -- even by another user -- keeps the original author;
   a note saved before this change keeps its stored author too.
4. GET returns the author with each note; without a session, POST is 401
   and nothing is saved.

Runs the real FastAPI app in-process against a throwaway SQLite database
with fake data only -- never the production database or the running
services.

    .venv/bin/python tests/test_advisory_notes_author.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

ALICE = "Alice Analyst"
BOB = "Bob Analyst"
LEGACY = "Legacy Analyst"
PASSWORD = "correct horse battery staple 42"


def main() -> int:
    db_path = temp_dir("notes-author-") / "test.db"

    # Must be set before the app (and its engine) is imported; overrides
    # any DATABASE_URL already in the environment.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryNote, Vendor
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    # Refuse to run against anything but this run's temporary database.
    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    Base.metadata.create_all(engine)

    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        create_user(db, username=ALICE, password=PASSWORD)
        create_user(db, username=BOB, password=PASSWORD)
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        advisory = Advisory(
            vendor_id=vendor.id, advisory_id="TV-1", title="Test advisory",
            cvss=7.5, severity="High", published_at=now, updated_at=now,
            source_url="https://example.com/tv-1", source_type="html",
            collected_at=now,
        )
        db.add(advisory)
        db.flush()
        # A note saved before this change, under a name typed by hand.
        legacy = AdvisoryNote(advisory_id=advisory.id, text="old note", created_by=LEGACY)
        db.add(legacy)
        db.commit()
        a, legacy_id = advisory.id, legacy.id

    failures: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"  {'ok  ' if ok else 'FAIL'} {name} {detail}".rstrip())
        if not ok:
            failures.append(f"{name} {detail}".strip())

    def note_count() -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(AdvisoryNote))

    def stored_author(note_id: int) -> str | None:
        with SessionLocal() as db:
            note = db.get(AdvisoryNote, note_id)
            return note.created_by if note else None

    def logged_in(username: str) -> TestClient:
        client = TestClient(app)
        response = client.post(
            "/api/auth/login",
            data={"username": username, "password": PASSWORD},
            follow_redirects=False,
        )
        assert response.status_code == 303, response.status_code
        return client

    alice = logged_in(ALICE)
    bob = logged_in(BOB)
    url = f"/api/advisories/{a}/notes"

    print("Author comes from the session:")
    response = alice.post(url, json={"text": "Alice's note"})
    check("POST without created_by", response.status_code == 201, f"-> {response.status_code}")
    alice_note = response.json()["id"]
    check("author is the logged-in user", response.json()["created_by"] == ALICE,
          f"-> {response.json()['created_by']!r}")
    check("stored author", stored_author(alice_note) == ALICE)

    response = alice.post(url, json={"text": "spoofed", "created_by": BOB})
    check("POST with someone else's created_by accepted", response.status_code == 201,
          f"-> {response.status_code}")
    spoofed = response.json()["id"]
    check("sent created_by ignored", stored_author(spoofed) == ALICE,
          f"-> {stored_author(spoofed)!r}")

    response = bob.post(url, json={"text": "Bob's note"})
    bob_note = response.json()["id"]
    check("second user gets own name", stored_author(bob_note) == BOB,
          f"-> {stored_author(bob_note)!r}")

    print("Edits keep the original author:")
    response = bob.put(f"{url}/{alice_note}", json={"text": "edited by Bob", "created_by": BOB})
    check("PUT by another user", response.status_code == 200, f"-> {response.status_code}")
    check("text changed", response.json()["text"] == "edited by Bob")
    check("author still original", stored_author(alice_note) == ALICE,
          f"-> {stored_author(alice_note)!r}")

    response = alice.put(f"{url}/{legacy_id}", json={"text": "old note, edited"})
    check("PUT on a note from before", response.status_code == 200, f"-> {response.status_code}")
    check("existing note keeps its author", stored_author(legacy_id) == LEGACY,
          f"-> {stored_author(legacy_id)!r}")

    print("Listing and anonymous access:")
    response = alice.get(url)
    authors = {note["id"]: note["created_by"] for note in response.json()}
    check("GET shows each note's author",
          authors == {legacy_id: LEGACY, alice_note: ALICE, spoofed: ALICE, bob_note: BOB},
          f"-> {authors}")
    check("GET has dates", all(note["created_at"] for note in response.json()))

    before = note_count()
    response = TestClient(app).post(url, json={"text": "anon", "created_by": ALICE})
    check("POST without session is 401", response.status_code == 401, f"-> {response.status_code}")
    check("nothing saved", note_count() == before)

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_advisory_notes_author() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
