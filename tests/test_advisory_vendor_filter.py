"""
Advisories page: filter by several vendors at once.

GET /api/advisories/?vendor=A&vendor=B shows the advisories of any of the
vendors; the items and the total agree.
- one vendor works as before (also the Review Queue's single vendor)
- names match whatever their case; blank values are ignored
- the vendors combine with the other filters (AND)
- a saved search keeps several vendors, and still takes one (older ones)

Runs the FastAPI app in-process against a throwaway SQLite database with
fake data only -- never the production database or the running services.

    .venv/bin/python tests/test_advisory_vendor_filter.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

USERNAME = "Vendor Filter Tester"
PASSWORD = "correct horse battery staple 42"


def main() -> int:
    db_path = temp_dir("vendorfilter-") / "test.db"

    # Must be set before the app (and its engine) is imported.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient

    from app.db.base import Base
    from app.db.models import Advisory, Vendor
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)

    # Alpha: 2 (High, Low), Beta: 1 (High), Gamma: 1 (High).
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendors = {name: Vendor(name=name) for name in ("Alpha", "Beta", "Gamma")}
        db.add_all(vendors.values())
        db.flush()
        for vendor, advisory_id, severity in (
            ("Alpha", "A-1", "High"), ("Alpha", "A-2", "Low"),
            ("Beta", "B-1", "High"), ("Gamma", "G-1", "High"),
        ):
            db.add(Advisory(
                vendor_id=vendors[vendor].id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                severity=severity, published_at=now, updated_at=now,
                source_url=f"https://example.com/{advisory_id}", source_type="html", collected_at=now,
            ))
        db.commit()

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    assert response.status_code == 303, response.status_code

    def ids(params) -> tuple[set[str], int]:
        data = client.get("/api/advisories/", params=params).json()
        return {item["advisory_id"] for item in data["items"]}, data["total"]

    print("GET /api/advisories/ vendor filter")
    found, total = ids({"vendor": "Alpha"})
    check("one vendor, as before", found == {"A-1", "A-2"} and total == 2, f"{found} {total}")
    found, total = ids([("vendor", "Alpha"), ("vendor", "Beta")])
    check("two vendors: either", found == {"A-1", "A-2", "B-1"} and total == 3, f"{found} {total}")
    found, total = ids([("vendor", "Alpha"), ("vendor", "Beta"), ("vendor", "Gamma")])
    check("three vendors: all", total == 4, str(total))
    found, total = ids([("vendor", "alpha"), ("vendor", "GAMMA")])
    check("names match whatever their case", found == {"A-1", "A-2", "G-1"}, str(found))
    found, total = ids([("vendor", "Beta"), ("vendor", "")])
    check("a blank value is ignored", found == {"B-1"}, str(found))
    found, total = ids([("vendor", "Alpha"), ("vendor", "Beta"), ("severity", "High")])
    check("combined with another filter (AND)", found == {"A-1", "B-1"} and total == 2, f"{found} {total}")
    found, total = ids({})
    check("no vendor: all", total == 4, str(total))

    print("Saved searches")
    response = client.post("/api/saved-searches/", json={"name": "two vendors",
                                                         "filters": {"vendor": ["Alpha", "Beta"]}})
    check("save with several vendors", response.status_code == 201, str(response.status_code))
    saved = client.get(f"/api/saved-searches/{response.json()['id']}").json()
    check("... kept as a list", saved["filters"]["vendor"] == ["Alpha", "Beta"], str(saved["filters"]))
    response = client.post("/api/saved-searches/", json={"name": "one vendor", "filters": {"vendor": "Alpha"}})
    saved = client.get(f"/api/saved-searches/{response.json()['id']}").json()
    check("one vendor (older searches) still saved and read", saved["filters"]["vendor"] == "Alpha",
          str(saved["filters"]))

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_advisory_vendor_filter() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
