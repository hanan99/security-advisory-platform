"""
User roles: "cve" (everything, as before) and "delivery" (read-only).

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), with fake data only:

- migration: existing users become "cve"; the CHECK refuses other
  values; downgrade and upgrade again work; it prints counts only
- every write route of the app (found from app.routes, so a new one is
  covered automatically) answers 403 to a Delivery user -- with a valid
  body or an empty one (unparseable JSON is refused with 400 by FastAPI
  before any code runs) -- and no row of any table changes
- the same valid requests from a CVE user still succeed
- a Delivery user can read everything (clients, workflow, their own
  workspace, review queue, audit log...), appears in the assignee list,
  can be assigned, sees who assigned them, can change their password
  and log out
- /api/auth/me returns the role
- "change the status of my own items" for Delivery is one permission
  away: with it, their own item works and someone else's is still 403
- create_user takes a role; set_user_role changes it with an audit
  entry ("system"), only when it changes

    .venv/bin/python tests/test_user_roles.py
"""

import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "a4d9e2c7b1f3"
REVISION = "d6a2f8c4e1b9"
PASSWORD = "correct horse battery staple 42"
CVE_NAME, DELIVERY_NAME = "Fake Analyst", "Fake Delivery"

# The patch-scheduling trial (switched off here: 404 for everyone but
# Delivery's writes, which the role guard refuses first).
TRIAL_PREFIX = "/api/patch-schedule"

# Write routes open to every logged-in user.
OPEN_WRITES = {
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/logout"),
    ("POST", "/api/auth/change-password"),
}


def main() -> int:
    tmp = temp_dir("user-roles-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                              cwd=REPO, env=os.environ, capture_output=True, text=True)

    from sqlalchemy import create_engine, text

    # ------------------------------------------------------------------
    print("Migration")
    result = alembic("upgrade", BEFORE)
    check(f"alembic upgrade {BEFORE}", result.returncode == 0, result.stderr[-300:])
    raw = create_engine(url)
    with raw.begin() as conn:
        for name in ("Old One", "Old Two", "Old Three"):
            conn.execute(text("INSERT INTO users (username, password_hash, is_active, failed_login_attempts, "
                              "created_at, updated_at) VALUES (:n, 'x', true, 0, now(), now())"), {"n": name})
    result = alembic("upgrade", REVISION)
    output = result.stdout + result.stderr
    check("alembic upgrade (roles)", result.returncode == 0, result.stderr[-300:])
    check("prints counts per role only", "users by role: cve=3" in output, output[-300:])
    check("no user name in the output", "Old One" not in output)
    with raw.connect() as conn:
        roles = conn.execute(text("SELECT role, count(*) FROM users GROUP BY role")).all()
    check("existing users are cve", dict(roles) == {"cve": 3}, str(roles))
    try:
        with raw.begin() as conn:
            conn.execute(text("UPDATE users SET role = 'admin' WHERE username = 'Old One'"))
        check("CHECK refuses an unknown role", False)
    except Exception:
        check("CHECK refuses an unknown role", True)
    for args in (("downgrade", BEFORE), ("upgrade", "head")):
        result = alembic(*args)
        check(f"alembic {' '.join(args)}", result.returncode == 0, result.stderr[-300:])
    with raw.begin() as conn:
        conn.execute(text("DELETE FROM users"))
    raw.dispose()

    # ------------------------------------------------------------------
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryProduct, AdvisoryTracking, AuditLog, Client,
        ClientVendor, MonitoredProduct, Product, User, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services import roles
    from app.services.auth import create_user, set_user_role

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        cve_user = create_user(db, username=CVE_NAME, password=PASSWORD)
        delivery = create_user(db, username=DELIVERY_NAME, password=PASSWORD, role="delivery")
        other_delivery = create_user(db, username="Fake Delivery Two", password=PASSWORD, role="delivery")
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        product = Product(vendor_id=vendor.id, name="Test Product")
        cve = CVE(cve_id="CVE-2026-00001")
        advisory = Advisory(
            vendor_id=vendor.id, advisory_id="TV-1", title="Test advisory", cvss=7.5, severity="High",
            published_at=now, updated_at=now, source_url="https://example.com/tv-1", source_type="html",
            collected_at=now,
        )
        client = Client(name="Fake Client")
        spare = Client(name="Fake Client Spare")
        db.add_all([product, cve, advisory, client, spare])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=advisory.id, cve_id=cve.id, cvss=7.5, severity="High"),
            AdvisoryProduct(advisory_id=advisory.id, product_id=product.id,
                            affected_versions=[], not_affected_versions=[], status="affected"),
            AdvisoryTracking(advisory_id=advisory.id, status="REVIEWING"),
            MonitoredProduct(product_id=product.id, enabled=True),
            ClientVendor(client_id=client.id, vendor_id=vendor.id,
                         analysis_enabled=True, remediation_enabled=True),
            ClientVendor(client_id=spare.id, vendor_id=vendor.id,
                         analysis_enabled=True, remediation_enabled=True),
        ])
        db.commit()
        a, c, s, v, p = advisory.id, client.id, spare.id, vendor.id, product.id
        cve_id, delivery_id, other_id = cve_user.id, delivery.id, other_delivery.id
        check("create_user stores the role", (cve_user.role, delivery.role) == ("cve", "delivery"))
        try:
            create_user(db, username="Bad Role", password=PASSWORD, role="admin")
            check("create_user refuses an unknown role", False)
        except ValueError:
            check("create_user refuses an unknown role", True)

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, deliverer = login(CVE_NAME), login(DELIVERY_NAME)

    # Things that only exist once created: a note and a saved search.
    note = analyst.post(f"/api/advisories/{a}/notes", json={"text": "fake note"}).json()["id"]
    search = analyst.post("/api/saved-searches/", json={"name": "fake", "filters": {}}).json()["id"]
    # The Delivery user is assigned the Review stage of the item; an
    # item of the spare client is assigned to the other Delivery user.
    r1 = analyst.put(f"/api/assignments/{a}/{c}/review", json={"assignee_id": delivery_id})
    r2 = analyst.put(f"/api/assignments/{a}/{s}/review", json={"assignee_id": other_id})
    check("a Delivery user can be assigned", r1.status_code < 400 and r2.status_code < 400,
          f"{r1.status_code} {r2.status_code}")

    # ------------------------------------------------------------------
    # Every write route, from the app itself.
    def all_routes():
        for route in app.routes:
            inner = route.original_router.routes if hasattr(route, "original_router") else [route]
            prefix = route.include_context.prefix if hasattr(route, "include_context") else ""
            for r in inner:
                for method in getattr(r, "methods", None) or ():
                    yield method, prefix + r.path

    writes = sorted({(m, path) for m, path in all_routes() if m in ("POST", "PUT", "PATCH", "DELETE")})
    guarded = [w for w in writes if w not in OPEN_WRITES]

    values = {
        "advisory_id": a, "advisory_db_id": a, "client_id": c, "vendor_id": v, "product_id": p,
        "note_id": note, "saved_search_id": search, "stage": "review",
        "cve_identifier": "CVE-2026-00001", "vendor_name": "TestVendor",
        # The first bulk change (the CVE user's, from the bulk route,
        # which sorts before its undo).
        "action_id": 1,
    }

    def fill(path: str) -> str:
        def one(match):
            name = match.group(1)
            if name not in values:
                raise KeyError(f"no test value for {{{name}}} in {path}: add one")
            return str(values[name])
        # Routes with a required query parameter (the version note's
        # advisory).
        query = (f"?advisory_id={a}" if path.endswith("/version-note")
                 else "?mark=affected" if path.endswith("/marking-preview") else "")
        return re.sub(r"\{(\w+)\}", one, path) + query

    # A valid body per route: a CVE user's identical request must succeed
    # (checked below), so the 403 isn't just a validation error.
    bodies = {
        ("POST", "/api/advisories/{advisory_id}/notes"): {"text": "x"},
        ("PUT", "/api/advisories/{advisory_id}/notes/{note_id}"): {"text": "edited"},
        ("PUT", "/api/advisories/{advisory_id}/cvss-override"): {"cvss": 9.1},
        ("PUT", "/api/advisories/{advisory_id}/manual-severity"): {"severity": "Low"},
        ("PUT", "/api/advisories/{advisory_id}/tracking"): {"status": "APPLICABLE"},
        ("PUT", "/api/advisories/{advisory_id}/products/{product_id}"): {"remediation": "patch"},
        ("PUT", "/api/assignments/{advisory_id}/{client_id}/{stage}"): {"assignee_id": cve_id},
        ("POST", "/api/clients/"): {"name": "Fake Client New"},
        ("PUT", "/api/clients/{client_id}"): {"name": "Fake Client Renamed"},
        ("PUT", "/api/clients/{client_id}/cves/{cve_identifier}/tracking"): {"advisory_id": a, "is_affected": True},
        ("PUT", "/api/clients/{client_id}/vendors/{vendor_id}"): {"analysis_enabled": True},
        ("PUT", "/api/monitored-products/{product_id}"): {"enabled": False},
        ("PUT", "/api/monitored-products/vendor/{vendor_name}"): {"enabled": True},
        ("POST", "/api/saved-searches/"): {"name": "s2", "filters": {}},
        ("PUT", "/api/workflow/{advisory_id}/{client_id}/status"): {"status": "SCHEDULED"},
        ("PUT", "/api/clients/{client_id}/cves/{cve_identifier}/time-spent"): {"advisory_id": a, "minutes": 30},
        ("PUT", "/api/clients/{client_id}/cves/{cve_identifier}/version-note"): {"advisory_id": a, "note": "x"},
        ("PUT", "/api/advisories/{advisory_db_id}/clients/time-spent/advisory-work"): {"minutes": 30},
        ("POST", "/api/advisories/bulk-status"): {"status": "REVIEWING", "advisory_ids": [a]},
        ("POST", "/api/advisories/{advisory_id}/clients/marking"): {"mark": "affected", "client_id": c},
    }

    def snapshot() -> dict:
        """Every row of every table (fake data in a throwaway database)."""
        with engine.connect() as conn:
            tables = conn.execute(text(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename")).scalars().all()
            return {t: sorted(map(repr, conn.execute(text(f'SELECT * FROM "{t}"')).all())) for t in tables}

    print(f"Delivery: every write route answers 403 ({len(guarded)} routes), nothing changes")
    check("found the write routes", len(guarded) >= 22, str(len(guarded)))
    before = snapshot()
    for method, path in guarded:
        url_ = fill(path)
        for label, kwargs in (("valid", {"json": bodies.get((method, path), {})}),
                              ("empty", {}),
                              ("garbage", {"content": b"\x00not json", "headers": {"content-type": "application/json"}})):
            response = deliverer.request(method, url_, **kwargs)
            if label == "garbage" and response.status_code == 400:
                # Unparseable JSON: FastAPI refuses it before any
                # dependency or route code runs.
                check(f"{method:6} {path} [{label}] -> refused", True)
                continue
            ok = response.status_code == 403 and response.json().get("detail") == roles.READ_ONLY_MESSAGE
            check(f"{method:6} {path} [{label}] -> 403", ok, f"-> {response.status_code}")
    check("no row of any table changed", snapshot() == before)

    print("Delivery: own item status is refused today (not only other people's)")
    response = deliverer.put(f"/api/workflow/{a}/{c}/status", json={"status": "SCHEDULED"})
    check("own item -> 403", response.status_code == 403, f"-> {response.status_code}")

    print("Delivery: can read everything, change password, log out")
    # The patch-scheduling trial's routes answer 404 while it's switched
    # off (as here); tests/test_patch_schedule.py covers them switched on.
    reads = sorted({path for m, path in all_routes() if m == "GET" and not path.startswith(TRIAL_PREFIX)})
    # Routes with required query parameters (Reports: every role can run
    # and export them).
    report = {"base": "vendor", "date_from": "2026-01-01", "date_to": "2026-01-31", "factor": "counts"}
    read_params = {"/api/reports/options": {"base": "vendor"}, "/api/reports/run": report,
                   "/api/reports/export.pdf": report, "/api/reports/export.xlsx": report}
    for path in reads:
        response = deliverer.get(fill(path), params=read_params.get(path))
        # Saved searches are personal: someone else's is 404 for anyone.
        expected = 404 if path == "/api/saved-searches/{saved_search_id}" else 200
        check(f"GET    {path}", response.status_code == expected, f"-> {response.status_code}")
    me = deliverer.get("/api/auth/me").json()
    check("/me says Delivery, read-only",
          (me.get("role"), me.get("role_label"), me.get("read_only"), me.get("can_set_own_item_status"))
          == ("delivery", "Delivery", True, False), str({k: me.get(k) for k in ("role", "read_only")}))
    me = analyst.get("/api/auth/me").json()
    check("/me says CVE for an analyst",
          (me.get("role"), me.get("role_label"), me.get("read_only")) == ("cve", "CVE", False))
    names = [u["name"] for u in deliverer.get("/api/users/").json()]
    check("Delivery users are in the assignee list", DELIVERY_NAME in names)
    mine = deliverer.get("/api/workflow/mine").json()
    items = mine.get("items", [])
    check("My Workspace shows their item",
          [(i["advisory_id"], i["client_id"]) for i in items] == [(a, c)], str(len(items)))
    check("...and who assigned it", CVE_NAME in deliverer.get("/api/workflow/mine").text)

    # ------------------------------------------------------------------
    print("Allowing Delivery to set the status of their own items (one permission)")
    roles.PERMISSIONS[roles.ROLE_DELIVERY] = frozenset({roles.SET_OWN_ITEM_STATUS})
    response = deliverer.put(f"/api/workflow/{a}/{c}/status", json={"status": "SCHEDULED"})
    check("own item -> allowed", response.status_code == 200, f"-> {response.status_code} {response.text[:200]}")
    response = deliverer.put(f"/api/workflow/{a}/{s}/status", json={"status": "SCHEDULED"})
    check("someone else's item -> 403", response.status_code == 403, f"-> {response.status_code}")
    response = deliverer.post(f"/api/advisories/{a}/notes", json={"text": "x"})
    check("other writes still 403", response.status_code == 403, f"-> {response.status_code}")
    check("/me reflects it", deliverer.get("/api/auth/me").json().get("can_set_own_item_status") is True)
    roles.PERMISSIONS[roles.ROLE_DELIVERY] = frozenset()
    # Their Review is finished now: My Workspace "show done" lists it.
    rows = deliverer.get("/api/workflow/mine", params={"show_done": "true"}).json()["items"]
    check("Delivery: 'show done' lists their finished Review",
          [(i["client_id"], i["done_stage"]) for i in rows] == [(c, "review")], str(len(rows)))

    # ------------------------------------------------------------------
    print("CVE: the same valid requests succeed")
    order = sorted(guarded, key=lambda w: (w[0] == "DELETE", w[1] == "/api/clients/{client_id}"))
    for method, path in order:
        if path.startswith(TRIAL_PREFIX):
            continue
        if path in ("/api/workflow/{advisory_id}/{client_id}/status",
                    "/api/clients/{client_id}/cves/{cve_identifier}/time-spent",
                    "/api/advisories/bulk-status/{action_id}/undo"):
            # The item may be finished by now (or not Updated, for the
            # time; the bulk change may have had nothing to change, so
            # nothing to undo); any 2xx/4xx-other-than-403 shows it got
            # through.
            response = analyst.request(method, fill(path), json=bodies.get((method, path), {}))
            check(f"{method:6} {path}", response.status_code != 403, f"-> {response.status_code}")
            continue
        response = analyst.request(method, fill(path), json=bodies.get((method, path)))
        check(f"{method:6} {path}", response.status_code < 400, f"-> {response.status_code} {response.text[:150]}")

    # ------------------------------------------------------------------
    print("Delivery: password change and logout")
    response = deliverer.post("/api/auth/change-password", json={
        "current_password": PASSWORD, "new_password": PASSWORD + "!", "new_password_confirm": PASSWORD + "!"})
    check("change own password", response.status_code == 200, f"-> {response.status_code}")
    response = deliverer.post("/api/auth/logout", follow_redirects=False)
    check("log out", response.status_code == 303 and deliverer.get("/api/auth/me").status_code == 401,
          f"-> {response.status_code}")

    # ------------------------------------------------------------------
    print("set_user_role")
    with SessionLocal() as db:
        user = db.get(User, delivery_id)
        audit_before = db.scalar(select(text("count(*)")).select_from(AuditLog))
        check("same role: no change", set_user_role(db, user=user, role="delivery") is False)
        check("same role: no audit entry",
              db.scalar(select(text("count(*)")).select_from(AuditLog)) == audit_before)
        check("changed", set_user_role(db, user=user, role="cve") is True)
        entry = db.scalars(select(AuditLog).where(AuditLog.action == "ROLE_CHANGED")).all()
        check("one audit entry, by system, old -> new",
              len(entry) == 1 and entry[0].username == "system" and entry[0].entity_type == "USER"
              and entry[0].entity_id == str(delivery_id)
              and entry[0].changes == {"role": {"old": "delivery", "new": "cve"}},
              str([(e.username, e.changes) for e in entry]))
        try:
            set_user_role(db, user=user, role="admin")
            check("unknown role refused", False)
        except ValueError:
            check("unknown role refused", True)
    again = TestClient(app)
    again.post("/api/auth/login", data={"username": DELIVERY_NAME, "password": PASSWORD + "!"},
               follow_redirects=False)
    response = again.post(f"/api/advisories/{a}/notes", json={"text": "now allowed"})
    check("after the change to CVE, writes work", response.status_code < 400, f"-> {response.status_code}")

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_user_roles() -> None:
    # Separate process: each run needs its own database, and the app's
    # engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
