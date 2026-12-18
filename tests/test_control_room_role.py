"""
The "control_room" role (Control room): read-only, never assigned.

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), with fake data only:

- migration a7c3e9f1d5b2: the CHECK allows control_room; counts only in
  the output; the downgrade is refused while a Control room user exists
  (nothing changed), and works once there is none
- every write route of the app (found from app.routes, so a new one is
  covered automatically) answers 403 to a Control room user -- with a
  valid body or an empty one -- and no row of any table changes
- they can read everything, change their password and log out
- /api/auth/me: role, label, read-only, can't be assigned
- they're not in the assignee list (/api/users/); Delivery still is
- an assignment to them is refused with 400 even when sent directly by
  a CVE user, and nothing is written
- set_user_role / set-user-role.sh: changing a user to Control room with
  open assignments is refused ("N open assignments: reassign them
  first"), nothing written; assignments on items that aren't open
  (Not applicable advisory) don't count; once unassigned it works, with
  its audit entry
- create_user and parse_role take the new role

    .venv/bin/python tests/test_control_room_role.py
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
BEFORE = "f2c8d4a6b9e1"
REVISION = "a7c3e9f1d5b2"
PASSWORD = "correct horse battery staple 42"
CVE_NAME, ROOM_NAME, DELIVERY_NAME = "Fake Analyst", "Fake Control Room", "Fake Delivery"

# The patch-scheduling trial (switched off here: 404 for everyone but
# read-only users' writes, which the role guard refuses first).
TRIAL_PREFIX = "/api/patch-schedule"

# Write routes open to every logged-in user.
OPEN_WRITES = {
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/logout"),
    ("POST", "/api/auth/change-password"),
}


def main() -> int:
    tmp = temp_dir("control-room-")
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

    def add_user(conn, name: str, role: str) -> None:
        conn.execute(text("INSERT INTO users (username, password_hash, is_active, failed_login_attempts, "
                          "created_at, updated_at, role) VALUES (:n, 'x', true, 0, now(), now(), :r)"),
                     {"n": name, "r": role})

    with raw.begin() as conn:
        add_user(conn, "Old One", "cve")
        add_user(conn, "Old Two", "delivery")
    try:
        with raw.begin() as conn:
            add_user(conn, "Too Early", "control_room")
        check("before: CHECK refuses control_room", False)
    except Exception:
        check("before: CHECK refuses control_room", True)
    result = alembic("upgrade", REVISION)
    output = result.stdout + result.stderr
    check("alembic upgrade (control_room)", result.returncode == 0, result.stderr[-300:])
    check("prints counts per role only", "users by role: cve=1, delivery=1" in output, output[-300:])
    check("no user name in the output", "Old One" not in output and "Old Two" not in output)
    with raw.begin() as conn:
        add_user(conn, "Old Room", "control_room")
    check("after: CHECK allows control_room", True)
    try:
        with raw.begin() as conn:
            conn.execute(text("UPDATE users SET role = 'admin' WHERE username = 'Old One'"))
        check("CHECK still refuses an unknown role", False)
    except Exception:
        check("CHECK still refuses an unknown role", True)
    result = alembic("downgrade", BEFORE)
    output = result.stdout + result.stderr
    check("downgrade refused while a Control room user exists",
          result.returncode != 0 and "1 user(s) have the Control room role" in output, output[-300:])
    with raw.connect() as conn:
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        rooms = conn.execute(text("SELECT count(*) FROM users WHERE role = 'control_room'")).scalar()
    check("...and nothing changed", (version, rooms) == (REVISION, 1), f"{version} {rooms}")
    with raw.begin() as conn:
        conn.execute(text("UPDATE users SET role = 'delivery' WHERE role = 'control_room'"))
    for args in (("downgrade", BEFORE), ("upgrade", "head")):
        result = alembic(*args)
        check(f"alembic {' '.join(args)}", result.returncode == 0, result.stderr[-300:])
    with raw.begin() as conn:
        conn.execute(text("DELETE FROM users"))
    raw.dispose()

    # ------------------------------------------------------------------
    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryProduct, AdvisoryTracking, AuditLog, Client,
        ClientAssignment, ClientVendor, MonitoredProduct, Product, User, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services import roles
    from app.services.auth import OpenAssignmentsError, create_user, set_user_role

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    print("Roles")
    check("parse_role takes the label and the stored value",
          [roles.parse_role(v) for v in ("Control room", "control_room", "  CONTROL   room ")]
          == ["control_room"] * 3)

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        cve_user = create_user(db, username=CVE_NAME, password=PASSWORD)
        room = create_user(db, username=ROOM_NAME, password=PASSWORD, role="control_room")
        delivery = create_user(db, username=DELIVERY_NAME, password=PASSWORD, role="delivery")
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
        closed = Advisory(
            vendor_id=vendor.id, advisory_id="TV-2", title="Closed advisory", cvss=5.0, severity="Medium",
            published_at=now, updated_at=now, source_url="https://example.com/tv-2", source_type="html",
            collected_at=now,
        )
        client = Client(name="Fake Client")
        spare = Client(name="Fake Client Spare")
        db.add_all([product, cve, advisory, closed, client, spare])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=advisory.id, cve_id=cve.id, cvss=7.5, severity="High"),
            AdvisoryProduct(advisory_id=advisory.id, product_id=product.id,
                            affected_versions=[], not_affected_versions=[], status="affected"),
            AdvisoryTracking(advisory_id=advisory.id, status="REVIEWING"),
            AdvisoryTracking(advisory_id=closed.id, status="REVIEWING"),
            MonitoredProduct(product_id=product.id, enabled=True),
            ClientVendor(client_id=client.id, vendor_id=vendor.id,
                         analysis_enabled=True, remediation_enabled=True),
            ClientVendor(client_id=spare.id, vendor_id=vendor.id,
                         analysis_enabled=True, remediation_enabled=True),
        ])
        db.commit()
        a, a2, c, s, v, p = advisory.id, closed.id, client.id, spare.id, vendor.id, product.id
        cve_id, room_id, delivery_id = cve_user.id, room.id, delivery.id
        check("create_user stores control_room", room.role == "control_room")

    def login(name: str, password: str = PASSWORD) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": password},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, roomer = login(CVE_NAME), login(ROOM_NAME)

    # Things that only exist once created: a note and a saved search.
    note = analyst.post(f"/api/advisories/{a}/notes", json={"text": "fake note"}).json()["id"]
    search = analyst.post("/api/saved-searches/", json={"name": "fake", "filters": {}}).json()["id"]

    # ------------------------------------------------------------------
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

    # Valid bodies (as in tests/test_user_roles.py, where a CVE user's
    # identical requests are checked to succeed).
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
        ("PUT", "/api/clients/{client_id}/cves/{cve_identifier}/tracking"): {"is_affected": True},
        ("PUT", "/api/clients/{client_id}/vendors/{vendor_id}"): {"analysis_enabled": True},
        ("PUT", "/api/monitored-products/{product_id}"): {"enabled": False},
        ("PUT", "/api/monitored-products/vendor/{vendor_name}"): {"enabled": True},
        ("POST", "/api/saved-searches/"): {"name": "s2", "filters": {}},
        ("PUT", "/api/workflow/{advisory_id}/{client_id}/status"): {"status": "SCHEDULED"},
        ("PUT", "/api/clients/{client_id}/cves/{cve_identifier}/time-spent"): {"minutes": 30},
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

    print(f"Control room: every write route answers 403 ({len(guarded)} routes), nothing changes")
    check("found the write routes", len(guarded) >= 22, str(len(guarded)))
    before = snapshot()
    for method, path in guarded:
        url_ = fill(path)
        for label, kwargs in (("valid", {"json": bodies.get((method, path), {})}), ("empty", {})):
            response = roomer.request(method, url_, **kwargs)
            ok = response.status_code == 403 and response.json().get("detail") == roles.READ_ONLY_MESSAGE
            check(f"{method:6} {path} [{label}] -> 403", ok, f"-> {response.status_code}")
    check("no row of any table changed", snapshot() == before)

    print("Control room: can read everything")
    reads = sorted({path for m, path in all_routes() if m == "GET" and not path.startswith(TRIAL_PREFIX)})
    # Routes with required query parameters (Reports: every role can run
    # and export them).
    report = {"base": "vendor", "date_from": "2026-01-01", "date_to": "2026-01-31", "factor": "counts"}
    read_params = {"/api/reports/options": {"base": "vendor"}, "/api/reports/run": report,
                   "/api/reports/export.pdf": report, "/api/reports/export.xlsx": report}
    for path in reads:
        response = roomer.get(fill(path), params=read_params.get(path))
        expected = 404 if path == "/api/saved-searches/{saved_search_id}" else 200
        check(f"GET    {path}", response.status_code == expected, f"-> {response.status_code}")
    me = roomer.get("/api/auth/me").json()
    check("/me: Control room, read-only, not assignable",
          (me.get("role"), me.get("role_label"), me.get("read_only"),
           me.get("can_set_own_item_status"), me.get("can_be_assigned"))
          == ("control_room", "Control room", True, False, False), str(me))
    check("/me: a CVE user can be assigned", analyst.get("/api/auth/me").json().get("can_be_assigned") is True)

    print("Not assignable")
    names = [u["name"] for u in analyst.get("/api/users/").json()]
    check("not in the assignee list", ROOM_NAME not in names, str(names))
    check("CVE and Delivery users still are", {CVE_NAME, DELIVERY_NAME} <= set(names), str(names))
    before = snapshot()
    for stage in ("review", "update"):
        response = analyst.put(f"/api/assignments/{a}/{c}/{stage}", json={"assignee_id": room_id})
        check(f"assigning them ({stage}) -> 400", response.status_code == 400, f"-> {response.status_code}")
    check("...nothing written", snapshot() == before)

    # ------------------------------------------------------------------
    print("Becoming Control room with open assignments")

    def audit_count(db) -> int:
        return db.scalar(select(func.count()).select_from(AuditLog))

    response = analyst.put(f"/api/assignments/{a}/{c}/review", json={"assignee_id": delivery_id})
    response2 = analyst.put(f"/api/assignments/{a}/{s}/update", json={"assignee_id": delivery_id})
    check("Delivery user assigned to two open items",
          response.status_code < 400 and response2.status_code < 400)
    with SessionLocal() as db:
        user = db.get(User, delivery_id)
        audit_before = audit_count(db)
        try:
            set_user_role(db, user=user, role="control_room")
            check("refused", False)
        except OpenAssignmentsError as exc:
            check("refused: '2 open assignments: reassign them first'",
                  str(exc) == "2 open assignments: reassign them first", str(exc))
        db.rollback()
        db.refresh(user)
        check("role unchanged, no audit entry", (user.role, audit_count(db)) == ("delivery", audit_before))

    script = subprocess.run(
        [sys.executable, "-W", "ignore", "-m", "app.scripts.set_user_role"],
        cwd=REPO, env=os.environ, input=f"{DELIVERY_NAME}\nControl room\n", capture_output=True, text=True,
    )
    check("set-user-role script: refused with the message, exit 1",
          script.returncode == 1 and "2 open assignments: reassign them first" in script.stdout,
          script.stdout[-300:] + script.stderr[-300:])
    check("...before asking to confirm", "[y/N]" not in script.stdout)

    # The second item's advisory becomes Not applicable: no longer open.
    analyst.delete(f"/api/assignments/{a}/{c}/review")
    with SessionLocal() as db:
        db.add(ClientAssignment(advisory_id=a2, client_id=c, stage="review",
                                assignee_id=delivery_id, assigned_by_id=cve_id, assigned_at=now))
        db.execute(text("UPDATE advisory_tracking SET status = 'NOT_APPLICABLE' WHERE advisory_id = :a"),
                   {"a": a2})
        db.commit()
        user = db.get(User, delivery_id)
        try:
            set_user_role(db, user=user, role="control_room")
            check("one open item left: still refused", False)
        except OpenAssignmentsError as exc:
            check("one open item left: '1 open assignment: reassign them first'",
                  str(exc) == "1 open assignment: reassign them first", str(exc))
        db.rollback()

    analyst.delete(f"/api/assignments/{a}/{s}/update")
    with SessionLocal() as db:
        user = db.get(User, delivery_id)
        check("no open assignments (Not applicable advisory doesn't count): changed",
              set_user_role(db, user=user, role="control_room") is True)
        entry = db.scalars(select(AuditLog).where(AuditLog.action == "ROLE_CHANGED")).all()
        check("audit entry by system, delivery -> control_room",
              len(entry) == 1 and entry[0].username == "system"
              and entry[0].changes == {"role": {"old": "delivery", "new": "control_room"}},
              str([(e.username, e.changes) for e in entry]))
        check("changing back needs no check", set_user_role(db, user=user, role="delivery") is True)
        check("...and to CVE neither", set_user_role(db, user=user, role="cve") is True)

    # ------------------------------------------------------------------
    print("Control room: password change and logout")
    response = roomer.post("/api/auth/change-password", json={
        "current_password": PASSWORD, "new_password": PASSWORD + "!", "new_password_confirm": PASSWORD + "!"})
    check("change own password", response.status_code == 200, f"-> {response.status_code}")
    response = roomer.post("/api/auth/logout", follow_redirects=False)
    check("log out", response.status_code == 303 and roomer.get("/api/auth/me").status_code == 401,
          f"-> {response.status_code}")
    check("log in with the new password", login(ROOM_NAME, PASSWORD + "!").get("/api/auth/me").status_code == 200)

    print()
    print(f"{len(failures)} failure(s)")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


def test_control_room_role() -> None:
    # Separate process: each run needs its own database, and the app's
    # engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
