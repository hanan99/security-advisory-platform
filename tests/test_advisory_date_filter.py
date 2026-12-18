"""
Advisories date filter: with BOTH the published and the updated range
set, an advisory matches if it is published in the published range OR
updated in the updated range. With only one range, that range alone
filters, as before.

Checked through the real API (GET /api/advisories/): the items, the
total and paging agree; other filters still narrow the OR; a saved
search keeps both ranges and gives back the same results.

Advisories (published range = March 2026, updated range = June 2026):
    PUB-ONLY   published in March, updated in March
    UPD-ONLY   published 2025, updated 30 June late evening (last day counts)
    BOTH       published in March, updated in June
    NEITHER    published and updated in early 2025
    NO-PUB     no published date, updated in June

Runs the FastAPI app in-process against a throwaway SQLite database with
fake data only -- never the production database or the running services.

    .venv/bin/python tests/test_advisory_date_filter.py
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

USERNAME = "Date Filter Tester"
PASSWORD = "correct horse battery staple 42"

PUBLISHED = {"published_from": "2026-03-01", "published_to": "2026-03-31"}
UPDATED = {"updated_from": "2026-06-01", "updated_to": "2026-06-30"}


def main() -> int:
    db_path = temp_dir("datefilter-") / "test.db"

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

    def at(text: str | None) -> datetime | None:
        return datetime.fromisoformat(text) if text else None

    advisories = {
        # id: (published_at, updated_at, severity)
        "PUB-ONLY": ("2026-03-10T09:00", "2026-03-10T09:00", "Medium"),
        "UPD-ONLY": ("2025-11-01T09:00", "2026-06-30T23:30", "Medium"),
        "BOTH": ("2026-03-20T09:00", "2026-06-20T09:00", "High"),
        "NEITHER": ("2025-01-01T09:00", "2025-02-01T09:00", "High"),
        "NO-PUB": (None, "2026-06-05T09:00", "Medium"),
    }

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        for advisory_id, (published, updated, severity) in advisories.items():
            db.add(Advisory(
                vendor_id=vendor.id, advisory_id=advisory_id, title=f"Advisory {advisory_id}",
                cvss=5.0, severity=severity, published_at=at(published), updated_at=at(updated),
                source_url=f"https://example.com/{advisory_id}", source_type="html",
                collected_at=now,
            ))
        db.commit()

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    client = TestClient(app)
    response = client.post(
        "/api/auth/login",
        data={"username": USERNAME, "password": PASSWORD},
        follow_redirects=False,
    )
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    def listing(**params):
        response = client.get("/api/advisories/", params={"limit": 200, **params})
        response.raise_for_status()
        data = response.json()
        return {item["advisory_id"] for item in data["items"]}, data["total"]

    def expect(label: str, params: dict, expected: set[str]) -> None:
        ids, total = listing(**params)
        check(label, ids == expected and total == len(expected),
              f"got {sorted(ids)}, total {total}; expected {sorted(expected)}")

    print("One range: as before")
    expect("published range only", PUBLISHED, {"PUB-ONLY", "BOTH"})
    expect("updated range only (last day included)", UPDATED, {"UPD-ONLY", "BOTH", "NO-PUB"})
    expect("no range", {}, set(advisories))

    print("Both ranges: published OR updated")
    either = {"PUB-ONLY", "UPD-ONLY", "BOTH", "NO-PUB"}
    expect("published only / updated only / both match, neither doesn't",
           {**PUBLISHED, **UPDATED}, either)
    expect("open-ended ranges (from dates only)",
           {"published_from": "2026-03-01", "updated_from": "2026-06-01"}, either)
    expect("other filters still apply to the OR (severity=High)",
           {**PUBLISHED, **UPDATED, "severity": "High"}, {"BOTH"})
    expect("other filters still apply to the OR (search)",
           {**PUBLISHED, **UPDATED, "search": "upd-only"}, {"UPD-ONLY"})

    print("Paging agrees with the total")
    pages, totals = [], set()
    for offset in range(0, 6):
        response = client.get("/api/advisories/", params={
            **PUBLISHED, **UPDATED, "limit": 1, "offset": offset})
        data = response.json()
        pages.extend(item["advisory_id"] for item in data["items"])
        totals.add(data["total"])
    check("pages of 1 give each match exactly once", sorted(pages) == sorted(either), str(pages))
    check("total is the same on every page", totals == {len(either)}, str(totals))

    print("Saved search keeps both ranges")
    response = client.post("/api/saved-searches/", json={
        "name": "March or June", "created_by": USERNAME,
        "filters": {**PUBLISHED, **UPDATED, "vendor": "TestVendor"},
    })
    check("saved", response.status_code == 201, str(response.status_code))
    saved_id = response.json()["id"]
    filters = client.get(f"/api/saved-searches/{saved_id}").json()["filters"]
    kept = {key: filters.get(key) for key in (*PUBLISHED, *UPDATED)}
    check("all four dates come back", kept == {**PUBLISHED, **UPDATED}, str(filters))
    replay = {key: value for key, value in filters.items()
              if value is not None and key in (*PUBLISHED, *UPDATED, "vendor")}
    expect("replaying it gives the same results", replay, either)

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
