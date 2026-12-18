"""
"Advisories (last 30 days)" on the dashboard and the "Last 30 days"
preset on the Advisories page: one rule, computed by the API
(GET /api/advisories/?last_days=N), so the card's number and the page's
total are always the same.

- local_last_days: today in Europe/Rome and the N-1 days before, also
  just after midnight in Rome when it's still yesterday in UTC
- last_days=30 matches advisories published OR updated in that period
  (first and last day included), and nothing older
- its total equals the old preset's request (both date ranges set to the
  same dates), and paging doesn't change the total
- the response says which dates it used; last_days replaces any date
  range sent with it; out-of-range values are refused (422)
- the dashboard card, its link and the page's presets all use last_days
  (checked in the dashboard's source: it has its own venv with Reflex)

Runs the FastAPI app in-process against a throwaway SQLite database with
fake data only -- never the production database or the running services.

    .venv/bin/python tests/test_last_days_card.py
"""

import os
import subprocess
import sys
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

USERNAME = "Last Days Tester"
PASSWORD = "correct horse battery staple 42"


def main() -> int:
    db_path = temp_dir("lastdays-") / "test.db"

    # Must be set before the app (and its engine) is imported.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient

    from app.db.base import Base
    from app.db.models import Advisory, Vendor
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.advisory_events import local_last_days
    from app.services.auth import create_user

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    # ------------------------------------------------------------------
    print("local_last_days")
    # 23:30 UTC on 11 Oct is 01:30 on 12 Oct in Rome (CEST, UTC+2).
    late = datetime(2026, 10, 11, 23, 30, tzinfo=timezone.utc)
    check("today is Rome's day", local_last_days(30, late) == (date(2026, 9, 13), date(2026, 10, 12)),
          str(local_last_days(30, late)))
    check("1 day = just today", local_last_days(1, late) == (date(2026, 10, 12), date(2026, 10, 12)))
    check("7 days", local_last_days(7, late) == (date(2026, 10, 6), date(2026, 10, 12)))

    # ------------------------------------------------------------------
    Base.metadata.create_all(engine)
    first, last = local_last_days(30)

    def at(day: date) -> datetime:
        # Midday: the same calendar day in UTC and in Rome.
        return datetime.combine(day, time(12), tzinfo=timezone.utc)

    old = first - timedelta(days=200)
    advisories = {
        # name: (published, updated, expected in last 30 days)
        "PUB-IN": (at(first + timedelta(days=5)), at(first + timedelta(days=5)), True),
        "UPD-IN": (at(old), at(last), True),
        "PUB-FIRST-DAY": (at(first), at(old), True),
        "UPD-FIRST-DAY": (at(old), at(first), True),
        "DAY-BEFORE": (at(first - timedelta(days=1)), at(first - timedelta(days=1)), False),
        "OLD": (at(old), at(old), False),
        "NO-PUB-UPD-IN": (None, at(last - timedelta(days=3)), True),
    }
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendor = Vendor(name="LastDaysVendor")
        db.add(vendor)
        db.flush()
        for name, (published, updated, _) in advisories.items():
            db.add(Advisory(
                vendor_id=vendor.id, advisory_id=name, title=f"Title {name}",
                cvss=5.0, severity="Medium", published_at=published, updated_at=updated,
                source_url=f"https://example.com/{name}", source_type="html",
                collected_at=at(old),
            ))
        db.commit()
    expected = {name for name, (_, _, inside) in advisories.items() if inside}

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    assert response.status_code == 303, response.status_code

    def get(**params) -> dict:
        response = client.get("/api/advisories/", params={"limit": 200, **params})
        assert response.status_code == 200, (response.status_code, response.text)
        return response.json()

    print("GET /api/advisories/?last_days=30")
    data = get(last_days=30)
    found = {item["advisory_id"] for item in data["items"]}
    check("published OR updated in the last 30 days (first and last day included)",
          found == expected, f"{sorted(found)} vs {sorted(expected)}")
    check("total = items", data["total"] == len(expected), str(data["total"]))
    check("response gives the dates used",
          (data["date_from"], data["date_to"]) == (first.isoformat(), last.isoformat()),
          f"{data['date_from']} {data['date_to']}")

    preset = get(published_from=first.isoformat(), published_to=last.isoformat(),
                 updated_from=first.isoformat(), updated_to=last.isoformat())
    check("same total as both date ranges set to those dates (the old preset request)",
          preset["total"] == data["total"], f"{preset['total']} vs {data['total']}")
    check("no dates in the response without last_days",
          preset["date_from"] is None and preset["date_to"] is None)

    card = get(last_days=30, limit=1)
    check("the card's request (limit=1) has the same total", card["total"] == data["total"],
          str(card["total"]))

    override = get(last_days=30, published_from="2000-01-01", published_to="2000-01-31")
    check("last_days replaces date ranges sent with it", override["total"] == data["total"],
          str(override["total"]))
    check("other filters still narrow it",
          get(last_days=30, search="PUB-IN")["total"] == 1)
    check("last_days=1: only today", {i["advisory_id"] for i in get(last_days=1)["items"]} == {"UPD-IN"})
    for bad in (0, -1, 367):
        status = client.get("/api/advisories/", params={"last_days": bad}).status_code
        check(f"last_days={bad} refused", status == 422, str(status))

    # ------------------------------------------------------------------
    print("Dashboard uses the API's rule")
    dashboard = REPO / "dashboard/dashboard"
    state = (dashboard / "states/dashboard_state.py").read_text()
    page = (dashboard / "pages/dashboard_page.py").read_text()
    advisories_state = (dashboard / "states/advisories.py").read_text()
    advisories_page = (dashboard / "pages/advisories_page.py").read_text()
    check("card counts with last_days=30",
          "RECENT_DAYS = 30" in state and '"last_days": RECENT_DAYS' in state)
    check("card links to the page with last_days=30",
          'RECENT_HREF = f"/advisories?last_days={RECENT_DAYS}"' in page
          and "href=RECENT_HREF" in page)
    check("page sends last_days instead of computing dates",
          'params["last_days"] = self.last_days' in advisories_state
          and "last_days_range" not in advisories_state)
    check('"Last 30 days" button uses the same preset',
          "AdvisoriesState.set_last_days(30)" in advisories_page)

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_last_days_card() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
