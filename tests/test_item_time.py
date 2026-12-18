"""
Remediation time, ONE per client + advisory, and advisory work
(app/services/item_time.py, migrations e5a1c9d3f7b2, f2c8d4a6b9e1,
5f2d8b3e6a1c and e6b2d9f4a8c1; the conversion itself:
tests/test_item_time_per_item_migration.py).

On a throwaway PostgreSQL instance with fake data and throwaway keys only:

- migration f2c8d4a6b9e1: stops (nothing changed) while per advisory +
  client times exist; then converts, counts only; downgrade and upgrade
- a client's CVEs set to Updated need the item's remediation time: 409
  "time_spent_required" without (one entry for the client + advisory,
  with the CVEs becoming Updated), nothing saved (the popup's Cancel);
  per CVE (advisory / client page) and per item (My Workspace /
  Workflow / Calendar): one time, however many CVEs
- an older page's {CVE: minutes} is added up into the one time
- a CVE in two advisories: each advisory's item has its own time
- marking a CVE not affected asks nothing
- with the time: saved with the status; who and when from the login;
  audited (CLIENT_ITEM_TIME "advisory:client") with ids and minutes only
- range: 6000 and non-numbers refused; 0 = no time (still required: 409);
  1 and 5999 accepted
- another CVE of an item with a time becoming Updated: asked again,
  pre-filled with the item's time, replaced (still one row)
- leaving Updated keeps the time; Updated again asks again (pre-filled)
  and replaces it
- totals: one line per client, plus advisory work
- the pencil per client: correction audited; adding to an item with an
  Updated CVE; refused for an item with neither
- "Analysis only" clients (contract type Analisi): Updated asks no time
  but a "Mark as Updated?" confirmation (409 updated_confirm_required,
  then confirmed), a time sent is refused (400, nothing saved), the pencil only changes
  the Done on, an old stored time isn't shown or counted
- advisory work: 0 to 99h 59m, audited, one row per advisory
- the database: one time per client + advisory, no CVE on a client row
- Delivery 403 on every write; logged out 401; the collector role can't
  read the table; no client value in the audit log
- the dashboard popup: one "Remediation time" field; the pencil for an
  Analysis only client has no time field

    .venv/bin/python tests/test_item_time.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PER_ITEM = "e5a1c9d3f7b2"
PER_CVE = "f2c8d4a6b9e1"
PASSWORD = "correct horse battery staple 42"
CVE_NAME, DELIVERY_NAME = "Fake Analyst", "Fake Delivery"
MARK = "ZZ-CLIENT-MARK-6620"
C1, C2, C3 = "CVE-2026-20001", "CVE-2026-20002", "CVE-2026-20003"


def main() -> int:
    tmp = temp_dir("item-time-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    os.environ.pop("PATCH_CALENDAR_ENABLED", None)
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))
    port = urlparse(url.replace("postgresql+psycopg", "postgresql")).port

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                              cwd=REPO, env=os.environ, capture_output=True, text=True)

    from sqlalchemy import create_engine, select, text

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as connection:
            return connection.execute(text(statement), params)

    # ------------------------------------------------------------------
    print("Migration")
    result = alembic("upgrade", PER_ITEM)
    check(f"upgrade {PER_ITEM}", result.returncode == 0, result.stderr[-300:])
    sql("INSERT INTO vendors (name) VALUES ('MigVendor')")
    # A bare client row (name_enc: a placeholder, never decrypted here).
    sql("INSERT INTO clients (name_enc, created_at, updated_at) VALUES ('placeholder', now(), now())")
    sql("INSERT INTO advisories (vendor_id, advisory_id, title, source_url, source_type, collected_at, created_at) "
        "SELECT id, 'MIG-1', 'x', 'https://x.invalid', 'test', now(), now() FROM vendors")
    sql("INSERT INTO client_item_times (advisory_id, client_id, minutes, recorded_by_name, recorded_at) "
        "SELECT a.id, c.id, 30, 'x', now() FROM advisories a, clients c")
    sql("INSERT INTO client_item_times (advisory_id, client_id, minutes, recorded_by_name, recorded_at) "
        "SELECT id, NULL, 15, 'x', now() FROM advisories")
    result = alembic("upgrade", PER_CVE)
    check("per advisory + client times exist: stops, nothing changed",
          result.returncode != 0 and "can't be split into CVEs" in result.stderr
          and sql("SELECT count(*) FROM client_item_times").scalar() == 2, result.stderr[-300:])
    sql("DELETE FROM client_item_times WHERE client_id IS NOT NULL")
    result = alembic("upgrade", PER_CVE)
    check("then: converted, counts only, advisory work kept", result.returncode == 0
          and "0 client times, 1 advisory work rows kept" in result.stdout, (result.stdout + result.stderr)[-300:])
    result = alembic("downgrade", PER_ITEM)
    check("downgrade, counts only", result.returncode == 0 and "1 advisory work rows kept" in result.stdout,
          (result.stdout + result.stderr)[-300:])
    result = alembic("upgrade", "head")
    check("upgrade head", result.returncode == 0, result.stderr[-300:])
    for table in ("client_item_times", "advisories", "clients", "vendors"):
        sql(f"DELETE FROM {table}")
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "postgres", "-d", "security_monitor", "-f", str(REPO / "deploy/db/collector_role.sql")],
                   check=True, capture_output=True)

    from fastapi.testclient import TestClient

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, AuditLog, Client, ClientItemTime, ClientVendor, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username=CVE_NAME, password=PASSWORD)
        create_user(db, username=DELIVERY_NAME, password=PASSWORD, role="delivery")
        vendor = Vendor(name="TestVendor")
        db.add(vendor)
        db.flush()
        cve1, cve2, cve3 = CVE(cve_id=C1), CVE(cve_id=C2), CVE(cve_id=C3)
        adv = dict(vendor_id=vendor.id, cvss=7.5, severity="High", published_at=now, updated_at=now,
                   source_type="html", collected_at=now)
        # A1: CVE 1 + 2. A2: CVE 2 only (shared with A1). A3: CVE 3.
        a1 = Advisory(advisory_id="TV-1", title="Advisory one", source_url="https://example.com/1", **adv)
        a2 = Advisory(advisory_id="TV-2", title="Advisory two", source_url="https://example.com/2", **adv)
        a3 = Advisory(advisory_id="TV-3", title="Advisory three", source_url="https://example.com/3", **adv)
        x = Client(name=f"Fake Client X {MARK}", contract_type="Analisi+Remediation")
        y = Client(name=f"Fake Client Y {MARK}")
        # Z: "Analysis only" (contract type Analisi, spaces / case ignored).
        z = Client(name=f"Fake Client Z {MARK}", contract_type="ANALISI ")
        db.add_all([cve1, cve2, cve3, a1, a2, a3, x, y, z])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=a1.id, cve_id=cve1.id),
            AdvisoryCVE(advisory_id=a1.id, cve_id=cve2.id),
            AdvisoryCVE(advisory_id=a2.id, cve_id=cve2.id),
            AdvisoryCVE(advisory_id=a3.id, cve_id=cve3.id),
            *[AdvisoryTracking(advisory_id=a.id, status="APPLICABLE") for a in (a1, a2, a3)],
            ClientVendor(client_id=x.id, vendor_id=vendor.id, remediation_notes=f"notes {MARK}"),
            ClientVendor(client_id=y.id, vendor_id=vendor.id),
            ClientVendor(client_id=z.id, vendor_id=vendor.id),
        ])
        db.commit()
        A1, A2, A3, X, Y, Z = a1.id, a2.id, a3.id, x.id, y.id, z.id

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, deliverer, anonymous = login(CVE_NAME), login(DELIVERY_NAME), TestClient(app)

    # The advisory a CVE's status is set in, unless given (C2 is also in
    # A2).
    default = {C1: A1, C2: A1, C3: A3}

    def status(client_id: int, cve: str, advisory_id: int | None = None):
        return sql("SELECT t.status FROM client_cve_tracking t JOIN cves c ON c.id = t.cve_id "
                   "WHERE t.client_id = :c AND t.advisory_id = :a AND c.cve_id = :v AND t.is_affected",
                   c=client_id, a=advisory_id or default[cve], v=cve).scalar()

    def recorded(client_id: int, advisory_id: int):
        """The item's one remediation time: (minutes, who)."""
        with SessionLocal() as db:
            rows = db.execute(select(ClientItemTime.minutes, ClientItemTime.recorded_by_name, ClientItemTime.cve_id)
                              .where(ClientItemTime.client_id == client_id,
                                     ClientItemTime.advisory_id == advisory_id)).all()
            assert len(rows) <= 1 and all(r.cve_id is None for r in rows), rows
            return (rows[0].minutes, rows[0].recorded_by_name) if rows else None

    def audits() -> int:
        return sql("SELECT count(*) FROM audit_logs").scalar()

    def time_audits(client_id: int, advisory_id: int) -> list:
        with SessionLocal() as db:
            return [(r.action, r.username, r.changes) for r in db.scalars(
                select(AuditLog).where(AuditLog.entity_type == "CLIENT_ITEM_TIME",
                                       AuditLog.entity_id == f"{advisory_id}:{client_id}")
                .order_by(AuditLog.id))]

    def item_status(session, advisory_id, client_id, value, times=None):
        body = {"status": value} | ({"time_spent": times} if times is not None else {})
        return session.put(f"/api/workflow/{advisory_id}/{client_id}/status", json=body)

    def cve_status(session, client_id, cve, value, times=None, is_affected=None, advisory_id=None):
        body = {"advisory_id": advisory_id or default[cve], "status": value}
        if is_affected is not None:
            body["is_affected"] = is_affected
        if times is not None:
            body["time_spent"] = times
        return session.put(f"/api/clients/{client_id}/cves/{cve}/tracking", json=body)

    def asked(response) -> list:
        detail = response.json().get("detail") if response.status_code == 409 else None
        if not isinstance(detail, dict) or detail.get("code") != "time_spent_required":
            return []
        return [(i["client_id"], tuple(i["advisory_refs"]), tuple(i["cve_ids"]), i["minutes"])
                for i in detail["items"]]

    def total(advisory_id) -> dict:
        return analyst.get(f"/api/advisories/{advisory_id}/clients/time-spent").json()

    # ------------------------------------------------------------------
    print("Item status route (My Workspace / Workflow / Calendar): one time for the item")
    check("(setup) A1 x X Reviewing", item_status(analyst, A1, X, "REVIEWING").status_code == 200)
    before = audits()
    response = item_status(analyst, A1, X, "UPDATED")
    check("Updated without the time: 409, ONE entry for the client + advisory with its 2 CVEs",
          asked(response) == [(X, ("TV-1",), (C1, C2), None)], response.text[:300])
    check("... nothing saved (Cancel changes nothing)", status(X, C1) == "REVIEWING" and status(X, C2) == "REVIEWING"
          and recorded(X, A1) is None and audits() == before)
    response = item_status(analyst, A1, X, "UPDATED", 0)
    check("time 0 (empty): still required, 409, nothing saved", len(asked(response)) == 1 and audits() == before
          and status(X, C1) == "REVIEWING", response.text[:300])
    response = item_status(analyst, A1, X, "UPDATED", 30)
    check("one time: both CVEs Updated, one row (no CVE) for the item",
          response.status_code == 200 and status(X, C1) == "UPDATED" and status(X, C2) == "UPDATED"
          and recorded(X, A1) == (30, CVE_NAME), response.text[:300])
    check("... audited as CLIENT_ITEM_TIME, ids and minutes only, as the login",
          [(a, u, c["minutes"]) for a, u, c in time_audits(X, A1)] == [("CREATE", CVE_NAME, {"old": None, "new": 30})]
          and set(time_audits(X, A1)[0][2]) == {"client_id", "advisory_id", "minutes"}, str(time_audits(X, A1)))
    check("... the total counts it once", total(A1)["total_minutes"] == 30)
    response = item_status(analyst, A2, X, "UPDATED")
    check("TV-2 (C2 Updated in TV-1 only): asked for TV-2's own item",
          asked(response) == [(X, ("TV-2",), (C2,), None)], response.text[:200])
    response = item_status(analyst, A2, X, "UPDATED", {C2: 15, "CVE-2026-29999": 5})
    check("an older page's {CVE: minutes}: added up into the one time (20)", response.status_code == 200
          and recorded(X, A2) == (20, CVE_NAME) and recorded(X, A1) == (30, CVE_NAME), response.text[:200])
    check("each advisory's total counts its own item",
          total(A1)["total_minutes"] == 30 and total(A2)["total_minutes"] == 20)

    for bad in (6000, -5, "abc", 1.5, {C3: 6000}):
        response = cve_status(analyst, Y, C3, "UPDATED", bad, is_affected=True)
        check(f"time {bad!r}: 400 or 422, nothing saved", response.status_code in (400, 422)
              and status(Y, C3) is None, f"{response.status_code} {response.text[:150]}")
    response = cve_status(analyst, Y, C3, "UPDATED", 0, is_affected=True)
    check("time 0: no time, so still required (409), nothing saved", response.status_code == 409
          and response.json()["detail"]["code"] == "time_spent_required" and status(Y, C3) is None,
          f"{response.status_code} {response.text[:150]}")
    check("1 minute accepted", cve_status(analyst, Y, C3, "UPDATED", 1, is_affected=True).status_code == 200
          and recorded(Y, A3) == (1, CVE_NAME))
    cve_status(analyst, Y, C3, "REVIEWING")
    check("99h 59m accepted", cve_status(analyst, Y, C3, "UPDATED", 5999).status_code == 200
          and recorded(Y, A3) == (5999, CVE_NAME))

    # ------------------------------------------------------------------
    print("Per-CVE route (advisory page / client page)")
    # A status on one CVE reaches the advisory's other CVEs for the client
    # (not the Not affected ones): C2 (Not checked) comes along.
    cve_status(analyst, Y, C1, "REVIEWING", is_affected=True)
    before = audits()
    response = cve_status(analyst, Y, C1, "UPDATED")
    check("Updated without a time: ONE 409 entry for the client + advisory, naming both CVEs",
          asked(response) == [(Y, ("TV-1",), (C1, C2), None)], response.text[:300])
    check("... nothing saved", status(Y, C1) == "REVIEWING" and audits() == before)
    check("with the time: saved, both CVEs Updated", cve_status(analyst, Y, C1, "UPDATED", 50).status_code == 200
          and recorded(Y, A1) == (50, CVE_NAME) and status(Y, C2) == "UPDATED")
    cve_status(analyst, Y, C2, "REVIEWING")
    response = cve_status(analyst, Y, C2, "UPDATED")
    check("back to Reviewing and Updated again (from the other CVE): asked again, pre-filled with the item's time",
          asked(response) == [(Y, ("TV-1",), (C1, C2), 50)], response.text[:300])
    check("... replaced: still ONE time for the item", cve_status(analyst, Y, C2, "UPDATED", 55).status_code == 200
          and recorded(Y, A1) == (55, CVE_NAME))
    cve_status(analyst, Y, C2, "REVIEWING")
    response = cve_status(analyst, Y, C2, None, is_affected=False)
    check("marking a CVE not affected asks nothing", response.status_code == 200 and asked(response) == [])

    print("Leaving Updated and back")
    check("back to Reviewing: time kept", item_status(analyst, A1, X, "REVIEWING").status_code == 200
          and recorded(X, A1) == (30, CVE_NAME))
    response = item_status(analyst, A1, X, "UPDATED")
    check("Updated again: asks again, pre-filled with 30", [a[3] for a in asked(response)] == [30], response.text[:300])
    item_status(analyst, A1, X, "UPDATED", 40)
    check("... replaced, audited old -> new", recorded(X, A1) == (40, CVE_NAME)
          and time_audits(X, A1)[-1][2]["minutes"] == {"old": 30, "new": 40})

    # ------------------------------------------------------------------
    print("Totals and the pencil per client")
    data = total(A1)
    check("total = one time per client (40 + 55 = 1h 35m), one line per client",
          data["total_minutes"] == 95 and data["total_label"] == "1h 35m"
          and {c["client_id"]: c["minutes"] for c in data["clients"]} == {X: 40, Y: 55}
          and "cves" not in data["clients"][0], str(data))
    check("who / when on each client's line",
          all(c["recorded_by"] == CVE_NAME and c["recorded_at"] for c in data["clients"]))
    response = analyst.put(f"/api/clients/{X}/cves/{C2}/time-spent", json={"advisory_id": A1, "minutes": 60})
    check("pencil (any CVE row of the item): corrected, audited old -> new", response.status_code == 200
          and recorded(X, A1) == (60, CVE_NAME) and time_audits(X, A1)[-1][2]["minutes"] == {"old": 40, "new": 60},
          response.text[:200])
    check("... only in that advisory", total(A1)["total_minutes"] == 115 and total(A2)["total_minutes"] == 20)
    check("pencil: 0 refused", analyst.put(f"/api/clients/{X}/cves/{C2}/time-spent",
                                           json={"advisory_id": A1, "minutes": 0}).status_code == 400)
    check("pencil: nothing sent (no minutes, no Done on) refused",
          analyst.put(f"/api/clients/{X}/cves/{C2}/time-spent", json={"advisory_id": A1}).status_code == 400)
    sql("DELETE FROM client_item_times WHERE client_id = :c AND advisory_id = :a", c=X, a=A1)
    response = analyst.put(f"/api/clients/{X}/cves/{C1}/time-spent", json={"advisory_id": A1, "minutes": 15})
    check("pencil: adds a time to an item with an Updated CVE and none", response.status_code == 200
          and recorded(X, A1) == (15, CVE_NAME), response.text[:200])
    response = analyst.put(f"/api/clients/{X}/cves/{C3}/time-spent", json={"advisory_id": A3, "minutes": 15})
    check("pencil: item neither Updated nor timed -> 404", response.status_code == 404, response.text[:200])

    # ------------------------------------------------------------------
    print("Analysis only client (contract type Analisi)")
    before = audits()
    response = item_status(analyst, A1, Z, "REVIEWING")
    response = item_status(analyst, A1, Z, "UPDATED")
    detail = response.json().get("detail") if response.status_code == 409 else {}
    check("Updated: no time asked; instead the 'Mark as Updated?' confirmation (409), nothing saved",
          isinstance(detail, dict) and detail.get("code") == "updated_confirm_required"
          and [tuple(i["cve_ids"]) for i in detail.get("items", [])] == [(C1, C2)]
          and "minutes" not in detail["items"][0] and status(Z, C1) == "REVIEWING", response.text[:300])
    response = analyst.put(f"/api/workflow/{A1}/{Z}/status", json={"status": "UPDATED", "confirmed": True})
    check("...confirmed: Updated, no time recorded", response.status_code == 200
          and status(Z, C1) == "UPDATED" and recorded(Z, A1) is None, response.text[:300])
    item_status(analyst, A1, Z, "REVIEWING")
    response = item_status(analyst, A1, Z, "UPDATED", 30)
    check("a time sent anyway: 400, nothing saved", response.status_code == 400 and status(Z, C1) == "REVIEWING"
          and recorded(Z, A1) is None and "Analysis only" in response.text, response.text[:300])
    response = cve_status(analyst, Z, C3, "UPDATED", is_affected=True)
    check("per-CVE route too: the same confirmation, nothing saved", response.status_code == 409
          and response.json()["detail"]["code"] == "updated_confirm_required" and status(Z, C3) is None,
          response.text[:300])
    response = analyst.put(f"/api/clients/{Z}/cves/{C3}/tracking",
                           json={"advisory_id": A3, "status": "UPDATED", "is_affected": True, "confirmed": True})
    check("...confirmed: Updated, no time asked", response.status_code == 200 and status(Z, C3) == "UPDATED"
          and recorded(Z, A3) is None, response.text[:300])
    response = cve_status(analyst, Z, C2, "UPDATED", 10, is_affected=True, advisory_id=A2)
    check("...and a time sent refused (400), nothing saved", response.status_code == 400
          and status(Z, C2, A2) is None, response.text[:300])
    response = analyst.put(f"/api/clients/{Z}/cves/{C3}/time-spent", json={"advisory_id": A3, "minutes": 20})
    check("pencil with a time: 400", response.status_code == 400 and recorded(Z, A3) is None, response.text[:200])
    today = datetime.now(ZoneInfo("Europe/Rome")).date().isoformat()
    response = analyst.put(f"/api/clients/{Z}/cves/{C3}/time-spent",
                           json={"advisory_id": A3, "done_on": {"date": today}})
    check("pencil with only the Done on: saved, still no time", response.status_code == 200
          and response.json()["minutes"] is None and recorded(Z, A3) is None
          and sql("SELECT count(*) FROM client_item_done_on WHERE client_id = :c AND advisory_id = :a",
                  c=Z, a=A3).scalar() == 1, response.text[:200])
    # A time stored before the contract became Analysis only: kept, never shown or counted.
    analyst.put(f"/api/workflow/{A1}/{Z}/status", json={"status": "UPDATED", "confirmed": True})
    sql("INSERT INTO client_item_times (advisory_id, client_id, minutes, recorded_by_name, recorded_at) "
        "VALUES (:a, :c, 45, 'earlier', now())", a=A1, c=Z)
    data = total(A1)
    check("an old stored time: not shown, not in the total; listed as Analysis only (Done on pencil)",
          Z not in {c["client_id"] for c in data["clients"]} and data["total_minutes"] == 15 + 55
          and Z in {c["client_id"] for c in data["analysis_only"]}
          and {c["client_id"] for c in data["analysis_only"]} == {Z}, str(data))

    # ------------------------------------------------------------------
    print("Advisory work")
    work_url = f"/api/advisories/{A1}/clients/time-spent/advisory-work"
    before_total = total(A1)["total_minutes"]
    response = analyst.put(work_url, json={"minutes": 25})
    check("set 25m: total = clients' times + advisory work",
          response.status_code == 200 and response.json()["total_minutes"] == before_total + 25
          and response.json()["advisory_work"]["recorded_by"] == CVE_NAME, response.text[:300])
    check("... audited: advisory id and minutes",
          sql("SELECT changes::text FROM audit_logs WHERE entity_type = 'ADVISORY_WORK_TIME'").scalar()
          == '{"advisory_id": %d, "minutes": {"old": null, "new": 25}}' % A1)
    check("0 accepted", analyst.put(work_url, json={"minutes": 0}).json()["total_minutes"] == before_total)
    for bad in (-1, 6000, "abc"):
        check(f"advisory work {bad!r}: refused",
              analyst.put(work_url, json={"minutes": bad}).status_code in (400, 422))
    analyst.put(work_url, json={"minutes": 30})
    check("one advisory-work row per advisory",
          sql("SELECT count(*) FROM client_item_times WHERE advisory_id = :a AND client_id IS NULL",
              a=A1).scalar() == 1)
    for label, statement in (
        ("a second advisory-work row", "INSERT INTO client_item_times (advisory_id, minutes, recorded_by_name, "
                                       "recorded_at) VALUES (:a, 5, 'x', now())"),
        ("0 minutes for a client", "INSERT INTO client_item_times (advisory_id, client_id, minutes, "
                                   "recorded_by_name, recorded_at) VALUES (:a2, :y, 0, 'x', now())"),
        ("a client time without its advisory", "INSERT INTO client_item_times (client_id, minutes, "
                                               "recorded_by_name, recorded_at) VALUES (:y, 5, 'x', now())"),
        ("a second time for a client + advisory",
         "INSERT INTO client_item_times (advisory_id, client_id, minutes, recorded_by_name, recorded_at) "
         "VALUES (:a, :x, 5, 'x', now())"),
        ("a client time on a CVE (per CVE no more)",
         "INSERT INTO client_item_times (advisory_id, client_id, cve_id, minutes, recorded_by_name, recorded_at) "
         "SELECT :a2, :y, id, 5, 'x', now() FROM cves WHERE cve_id = 'CVE-2026-20002'"),
        ("more than 999h 59m", "INSERT INTO client_item_times (advisory_id, client_id, minutes, "
                               "recorded_by_name, recorded_at) VALUES (:a2, :y, 60000, 'x', now())"),
    ):
        try:
            sql(statement, a=A1, a2=A2, a3=A3, x=X, y=Y)
            refused = False
        except Exception:
            refused = True
        check(f"the database refuses {label}", refused)

    # ------------------------------------------------------------------
    print("Permissions and privacy")
    for label, response in (
        ("item status", item_status(deliverer, A3, X, "UPDATED", 5)),
        ("per CVE", cve_status(deliverer, X, C3, "UPDATED", 5)),
        ("pencil", deliverer.put(f"/api/clients/{X}/cves/{C1}/time-spent", json={"advisory_id": A1, "minutes": 5})),
        ("advisory work", deliverer.put(work_url, json={"minutes": 5})),
    ):
        check(f"Delivery: {label} -> 403", response.status_code == 403, f"-> {response.status_code}")
    check("Delivery reads the totals", deliverer.get(f"/api/advisories/{A1}/clients/time-spent").status_code == 200)
    check("logged out -> 401", anonymous.get(f"/api/advisories/{A1}/clients/time-spent").status_code == 401
          and anonymous.put(f"/api/clients/{X}/cves/{C1}/time-spent",
                            json={"advisory_id": A1, "minutes": 5}).status_code == 401)
    collector = create_engine(url.replace("//security_monitor@", "//security_monitor_collector@"))
    try:
        with collector.connect() as connection:
            connection.execute(text("SELECT count(*) FROM client_item_times"))
        denied = False
    except Exception as exc:
        denied = "permission denied" in str(exc)
    collector.dispose()
    check("collector role can't read client_item_times", denied)
    check("no client value in the audit log",
          sql("SELECT count(*) FROM audit_logs WHERE changes::text LIKE :m", m=f"%{MARK}%").scalar() == 0)

    # ------------------------------------------------------------------
    print("Dashboard popup: one Remediation time field")
    sys.path.insert(0, str(REPO / "dashboard"))
    from dashboard.states.item_time import TimeSpentDialogState, _row, change_times

    def rows(hours, minutes):
        return [{"key": "remediation", "advisory_id": 1, "client_id": 1, "question": "", "hours": hours,
                 "minutes": minutes}]

    check("empty: 0 (no time)", change_times(rows("", "")) == 0 and change_times(rows("0", "0")) == 0)
    check("filled: the minutes", change_times(rows("1", "30")) == 90)
    check("invalid blocks Save", change_times(rows("1", "75")) is None and change_times(rows("abc", "")) is None
          and change_times(rows("100", "0")) is None)
    row = _row({"client_id": 1, "client_name": "Fake", "advisory_id": 1, "advisory_refs": ["TV-1"],
                "cve_ids": [C1, C2], "minutes": 50})
    check("one field for the client + advisory, naming its CVEs, pre-filled",
          row["key"] == "remediation" and row["question"] == f"Remediation time for Fake on TV-1 (2 CVEs: {C1}, {C2})"
          and (row["hours"], row["minutes"]) == ("0", "50"), str(row))
    fresh = _row({"client_id": 1, "client_name": "Fake", "advisory_id": 1, "advisory_refs": ["TV-1"],
                  "cve_ids": [C1], "minutes": None})
    check("no time recorded earlier: starts at 0h 0m (never a pre-set hour)",
          (fresh["hours"], fresh["minutes"]) == ("0", "0"), str(fresh))
    item = {"client_id": 1, "client_name": "Fake", "advisory_id": 1, "advisory_refs": ["TV-1"], "cve_ids": [C1]}
    popup = TimeSpentDialogState(_reflex_internal_init=True)
    popup.open_status_change("/api/workflow/1/1/status", {"status": "UPDATED"}, "workflow",
                             {"items": [{**item, "minutes": None}]})
    check("required: 0h 0m, Save off, hint 'Enter the remediation time', no 'filled in' note",
          (popup.rows[0]["hours"], popup.rows[0]["minutes"]) == ("0", "0") and not popup.can_save
          and popup.time_hint == "Enter the remediation time" and "filled in" not in popup.explanation)
    popup.set_minutes(0, "45")
    check("...a time above 0: Save on, no hint", popup.can_save and popup.time_hint == "")
    popup.open_status_change("/api/workflow/1/1/status", {"status": "UPDATED"}, "workflow",
                             {"items": [{**item, "minutes": 60}]})
    check("a time recorded earlier (1h) is pre-filled, said so, Save on",
          (popup.rows[0]["hours"], popup.rows[0]["minutes"]) == ("1", "0") and popup.can_save
          and "filled in" in popup.explanation and popup.time_hint == "")
    popup.open_status_change("/api/workflow/1/1/status", {"status": "UPDATED"}, "workflow",
                             {"items": [{**item, "minutes": None}], "time_optional": True})
    check("Delivery on the Scheduled stage: 0h 0m accepted, Save on, no hint",
          popup.can_save and popup.time_hint == "")
    from dashboard.components.time_dialog import time_dialog

    check("the dialog shows the hint", "time_hint" in str(time_dialog().render()))
    dialog = TimeSpentDialogState(_reflex_internal_init=True)
    dialog.open_edit(1, 2, C1, "Fake", 0, "advisory", None, True, True)
    check("pencil for an Analysis only client: no time field, only the Done on (Save needs it offered)",
          dialog.rows == [] and dialog.can_save and "Analysis only" in dialog.explanation)
    dialog.open_edit(1, 2, C1, "Fake", 0, "advisory", None, False, True)
    check("...no Done on offered: nothing to save", not dialog.can_save)
    dialog.open_edit(1, 2, C1, "Fake", 30, "advisory", None, False, False)
    check("pencil for a remediation client: one time field", len(dialog.rows) == 1 and dialog.can_save)

    raw.dispose()
    engine.dispose()
    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
