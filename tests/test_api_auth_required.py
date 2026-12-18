"""
F2: every API data route requires a logged-in user.

For each of the 22 routes that used to be open: without a session cookie
(or with an invalid one) it answers 401 and changes nothing; with a valid
session it works as before. DELETE /api/clients/{id}/vendors/{vendor_id}
also writes an audit entry naming the user. /, /health and /login stay
open, and a logged-out session gets 401.

Runs the real FastAPI app in-process against a throwaway SQLite database
with fake data only -- never the production database or the running
services.

    .venv/bin/python tests/test_api_auth_required.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]

USERNAME = "F2 Tester"
PASSWORD = "correct horse battery staple 42"


def main() -> int:
    db_path = temp_dir("f2test-") / "test.db"

    # Must be set before the app (and its engine) is imported; overrides
    # any DATABASE_URL already in the environment.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    # Client fields are encrypted: throwaway keys for this test only.
    use_test_keys(db_path.parent / "keys")
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    from app.db.base import Base
    from app.db.models import (
        Advisory, AdvisoryCVE, AdvisoryNote, AdvisoryProduct, AuditLog, CVE,
        Client, ClientVendor, MonitoredProduct, Product, SavedSearch, Vendor,
    )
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
        create_user(db, username=USERNAME, password=PASSWORD)
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        product = Product(vendor_id=vendor.id, name="Test Product")
        cve = CVE(cve_id="CVE-2026-00001")
        advisory = Advisory(
            vendor_id=vendor.id, advisory_id="TV-1", title="Test advisory",
            cvss=7.5, severity="High", published_at=now, updated_at=now,
            source_url="https://example.com/tv-1", source_type="html",
            collected_at=now,
        )
        client = Client(name="Fake Client")
        db.add_all([product, cve, advisory, client])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=advisory.id, cve_id=cve.id, cvss=7.5, severity="High"),
            AdvisoryProduct(advisory_id=advisory.id, product_id=product.id,
                            affected_versions=[], not_affected_versions=[], status="affected"),
            MonitoredProduct(product_id=product.id, enabled=True),
            ClientVendor(client_id=client.id, vendor_id=vendor.id,
                         analysis_enabled=True, remediation_enabled=False),
        ])
        db.commit()
        a, c, v, p = advisory.id, client.id, vendor.id, product.id

    def count(model) -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(model))

    # (method, path, json body) for the 22 routes F2 changed. Ids that only
    # exist once created with a session ({note}, {search}) use a placeholder
    # for the anonymous pass -- the 401 must come before any lookup.
    routes = [
        ("GET", "/api/advisories/", None),
        ("GET", f"/api/advisories/{a}", None),
        ("GET", f"/api/advisories/{a}/clients", None),
        ("GET", "/api/advisory-events/", None),
        ("GET", f"/api/advisories/{a}/notes", None),
        ("POST", f"/api/advisories/{a}/notes", {"text": "note"}),
        ("PUT", f"/api/advisories/{a}/notes/{{note}}", {"text": "edited"}),
        ("DELETE", f"/api/advisories/{a}/notes/{{note}}", None),
        ("GET", "/api/clients/", None),
        ("GET", f"/api/clients/{c}", None),
        ("GET", f"/api/clients/{c}/cves", None),
        ("GET", "/api/monitored-products/", None),
        ("PUT", f"/api/monitored-products/{p}", {"enabled": False}),
        ("PUT", "/api/monitored-products/vendor/TestVendor", {"enabled": True}),
        ("GET", "/api/products/", None),
        ("GET", "/api/saved-searches/", None),
        ("POST", "/api/saved-searches/", {"name": "s", "filters": {}}),
        ("GET", "/api/saved-searches/{search}", None),
        ("DELETE", "/api/saved-searches/{search}", None),
        ("GET", "/api/vendors/", None),
        ("GET", f"/api/vendors/{v}/clients", None),
        ("DELETE", f"/api/clients/{c}/vendors/{v}", None),
    ]
    assert len(routes) == 22

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label} {detail}")
        if not ok:
            failures.append(f"{label} {detail}")

    # 1. No cookie: every route answers 401 and changes nothing.
    print("Without a session cookie (expect 401, no data change):")
    watched = (AdvisoryNote, SavedSearch, ClientVendor, AuditLog)
    before = {m.__name__: count(m) for m in watched}
    anonymous = TestClient(app)
    for method, path, body in routes:
        url = path.replace("{note}", "999").replace("{search}", "999")
        response = anonymous.request(method, url, json=body)
        check(f"{method:6} {url}", response.status_code == 401, f"-> {response.status_code}")
    after = {m.__name__: count(m) for m in watched}
    check("no rows changed by anonymous requests", before == after, f"{before} -> {after}")

    # 2. An invalid session token is rejected too.
    invalid = TestClient(app, cookies={"security_monitor_session": "not-a-real-token"})
    response = invalid.get("/api/clients/")
    check("invalid session token", response.status_code == 401, f"-> {response.status_code}")

    # 3. Logged in: every route works as before.
    print("With a valid session (expect success):")
    user = TestClient(app)
    response = user.post(
        "/api/auth/login",
        data={"username": USERNAME, "password": PASSWORD},
        follow_redirects=False,
    )
    check("login", response.status_code == 303 and "security_monitor_session" in user.cookies,
          f"-> {response.status_code}")

    created: dict[str, int] = {}
    for method, path, body in routes:
        url = path.replace("{note}", str(created.get("note", 0))).replace(
            "{search}", str(created.get("search", 0)))
        response = user.request(method, url, json=body)
        ok = response.status_code < 400
        check(f"{method:6} {url}", ok, f"-> {response.status_code}")
        if ok and method == "POST" and "/notes" in url:
            created["note"] = response.json()["id"]
        if ok and method == "POST" and "saved-searches" in url:
            created["search"] = response.json()["id"]

    # 4. The client-vendor removal is recorded with the user's name.
    with SessionLocal() as db:
        link = db.get(ClientVendor, (c, v))
        entry = db.scalar(
            select(AuditLog).where(
                AuditLog.entity_type == "CLIENT_VENDOR",
                AuditLog.action == "DELETE",
                AuditLog.entity_id == f"{c}:{v}",
            )
        )
        entry_user = entry.username if entry else None
    check("client-vendor link deleted", link is None)
    check("audit entry written with user", entry_user == USERNAME, f"-> {entry_user}")

    # 5. Routes that must stay open still do; logout ends access.
    print("Open routes and logout:")
    for path in ("/", "/health", "/login"):
        response = anonymous.get(path)
        check(f"GET    {path} stays open", response.status_code == 200, f"-> {response.status_code}")
    check("GET    /api/auth/check with session", user.get("/api/auth/check").status_code == 200)
    user.post("/api/auth/logout")
    response = user.get("/api/clients/")
    check("after logout", response.status_code == 401, f"-> {response.status_code}")

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_api_auth_required() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
