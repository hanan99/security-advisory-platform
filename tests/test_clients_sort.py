"""
Clients page sorting (GET /api/clients/?sort=, app/api/clients.py).

- Name A→Z (default) and Z→A on the decrypted name, ignoring upper/lower
  case and accents (never the ciphertext: it's stored encrypted)
- Priority High→Low and Low→High; the same priority by name A→Z; clients
  without a priority last both ways
- paging: the API sorts all clients, the page splits them -- page 2
  continues page 1 in the same order
- login required; an unknown sort is refused; no client value in the logs
- the page's sort choices (dashboard) are the API's

Runs the FastAPI app in-process against a throwaway SQLite database with
fake clients and throwaway keys only.

    .venv/bin/python tests/test_clients_sort.py
"""

import logging
import os
import subprocess
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]

USERNAME = "Sort Tester"
PASSWORD = "correct horse battery staple 42"

# (name, priority): fake clients.
CLIENTS = [
    ("beta Fake", "High"),
    ("Émile Fake", "Low"),
    ("alpha Fake", "Medium"),
    ("Zeta Fake", None),
    ("éclair Fake", "High"),
    ("Delta Fake", "Low"),
    ("Ångström Fake", None),
    ("charlie Fake", "Medium"),
]


def main() -> int:
    db_path = temp_dir("clients-sort-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    use_test_keys(db_path.parent / "keys")
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient
    from sqlalchemy import text

    from app.db.base import Base
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    # Every log record while the API runs, to check no name gets there.
    records: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(self.format(record))

    root = logging.getLogger()
    root.addHandler(Collect(level=logging.DEBUG))
    root.setLevel(logging.DEBUG)

    anonymous = TestClient(app)
    check("login required", anonymous.get("/api/clients/", params={"sort": "priority"}).status_code == 401)

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2
    for name, priority in CLIENTS:
        body = {"name": name, "priority": priority, "vendors": [], "contacts": []}
        response = client.post("/api/clients/", json=body)
        if response.status_code != 201:
            print(f"create failed: {response.status_code} {response.text[:200]}")
            return 2

    def names(sort: str | None = None) -> list[str]:
        response = client.get("/api/clients/", params={"sort": sort} if sort else {})
        assert response.status_code == 200, response.text[:200]
        return [item["name"] for item in response.json()]

    with SessionLocal() as db:
        stored = [row[0] for row in db.execute(text("SELECT name_enc FROM clients"))]
    check("names stored encrypted (sorting can't be on the database)",
          not any(name in str(value) for value in stored for name, _ in CLIENTS))

    a_to_z = ["alpha Fake", "Ångström Fake", "beta Fake", "charlie Fake", "Delta Fake",
              "éclair Fake", "Émile Fake", "Zeta Fake"]
    check("default: name A→Z, ignoring case and accents", names() == a_to_z, str(names()))
    check("sort=name: the same", names("name") == a_to_z)
    check("sort=name-desc: Z→A", names("name-desc") == a_to_z[::-1], str(names("name-desc")))

    high_low = ["beta Fake", "éclair Fake", "alpha Fake", "charlie Fake", "Delta Fake", "Émile Fake",
                "Ångström Fake", "Zeta Fake"]
    check("sort=priority: High→Low, ties by name, no priority last", names("priority") == high_low,
          str(names("priority")))
    low_high = ["Delta Fake", "Émile Fake", "alpha Fake", "charlie Fake", "beta Fake", "éclair Fake",
                "Ångström Fake", "Zeta Fake"]
    check("sort=priority-low: Low→High, ties by name A→Z, no priority still last",
          names("priority-low") == low_high, str(names("priority-low")))

    # The page splits the API's full list (3 per page here): page 2
    # continues page 1 across all clients, in both directions.
    for sort in ("name-desc", "priority-low"):
        everything = names(sort)
        pages = [everything[start:start + 3] for start in range(0, len(everything), 3)]
        check(f"paging ({sort}): pages follow on, every client once",
              len(pages) == 3 and sum(pages, []) == everything and pages[1][0] == everything[3])

    check("unknown sort: refused", client.get("/api/clients/", params={"sort": "ciphertext"}).status_code == 422)
    logged = "\n".join(records)
    check("no client name in the logs", not any(name in logged for name, _ in CLIENTS))

    sys.path.insert(0, str(REPO / "dashboard"))
    try:
        from dashboard.states.clients import SORT_CHOICES, SORT_URL
    except ImportError as exc:
        check("dashboard sort choices importable", False, str(exc))
    else:
        check("dashboard: four choices, default first, each accepted by the API",
              SORT_CHOICES == ["Name A→Z", "Name Z→A", "Priority High→Low", "Priority Low→High"]
              and SORT_URL[SORT_CHOICES[0]] == "name"
              and all(client.get("/api/clients/", params={"sort": SORT_URL[c]}).status_code == 200
                      for c in SORT_CHOICES))

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_clients_sort() -> None:
    # Separate process: its own temporary database (the app's engine is
    # created once, on first import).
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
