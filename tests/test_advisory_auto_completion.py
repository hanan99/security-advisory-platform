"""
New workflow statuses and automatic advisory completion.

Migration (b3e8f1c6d2a7):
- advisory statuses map one to one (PENDING_REVIEW -> NEW, ACTION_REQUIRED
  -> APPLICABLE, RESOLVED -> COMPLETED, ...); saved searches too
- client statuses reset: affected -> REVIEWING, not affected -> none
- the database refuses a status without "affected", and "affected"
  without a status
- downgrade maps back; upgrade again works

Per-client workflow:
- marking a client affected starts it as REVIEWING; not affected = no
  status; a status for a not-affected client is refused

Automatic completion (app/services/advisory_completion.py):
- an open advisory (NEW, REVIEWING, APPLICABLE) + at least one affected
  client + all affected clients UPDATED for all CVEs -> COMPLETED, audited
  "auto-completed: all affected clients updated"
- a new affected client, or a client going back from UPDATED -> APPLICABLE
  (audited "auto-reopened: ...")
- no affected clients -> never completes; NOT_APPLICABLE never completes
- a person setting New / Reviewing by hand is respected (no bounce back)
- a hand-made COMPLETED isn't reopened by unrelated client changes
- setting APPLICABLE when all are already UPDATED completes straight away
- a CVE shared by two advisories: a client change moves only the advisory
  it was made in (status per client + advisory + CVE)
- removing a client's vendor (either route) or deleting the client can
  complete an advisory; adding the vendor back can reopen it
- every automatic change is in the audit log by "system" (no user id),
  and "system" can't be created as a user

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_advisory_auto_completion.py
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

USERNAME = "Workflow Tester"
PASSWORD = "correct horse battery staple 42"
BEFORE = "a7c2e4f9d1b8"


def main() -> int:
    tmp = temp_dir("workflow-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    def alembic(*args: str) -> str | None:
        result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                                cwd=REPO, env=os.environ, capture_output=True, text=True)
        if result.returncode != 0:
            print(result.stderr[-2000:])
            return None
        return result.stdout

    if alembic("upgrade", BEFORE) is None:
        return 2

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, select, text
    from sqlalchemy.exc import IntegrityError

    from app.db.models import (
        Advisory, AdvisoryCVE, AdvisoryTracking, AuditLog, Client, ClientCVETracking,
        ClientVendor, CVE, Vendor,
    )
    from app.db.session import SessionLocal
    from app.main import app
    from app.services.auth import create_user

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    now = datetime.now(timezone.utc)

    def make_advisory(db, vendor, advisory_id: str, cves) -> Advisory:
        a = Advisory(vendor_id=vendor.id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                     cvss=7.5, severity="High", published_at=now, updated_at=now,
                     source_url=f"https://example.com/{advisory_id}", source_type="html",
                     collected_at=now)
        db.add(a)
        db.flush()
        for cve in cves:
            db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cve.id))
        return a

    # ------------------------------------------------------------------
    print("Migration")
    old_statuses = ["PENDING_REVIEW", "REVIEWING", "ACTION_REQUIRED", "RESOLVED", "NOT_APPLICABLE"]
    with SessionLocal() as db:
        vendor = Vendor(name="MigrationVendor")
        db.add(vendor)
        db.flush()
        # SQL, not the model: at this revision cves has no first_seen_at.
        cve_ids = [db.execute(text("INSERT INTO cves (cve_id) VALUES (:c) RETURNING id"),
                              {"c": f"CVE-2026-9{i:04d}"}).scalar_one() for i in range(4)]
        mig_ids = {}
        for status in old_statuses:
            a = make_advisory(db, vendor, f"MIG-{status}", [])
            # SQL, not the model: the schema here is the old one (the
            # model has later columns, e.g. bulk_closed_at).
            db.execute(text("INSERT INTO advisory_tracking (advisory_id, status, created_at, updated_at) "
                            "VALUES (:a, :s, now(), now())"), {"a": a.id, "s": status})
            mig_ids[status] = a.id
        fake = Client(name="Fake migration client")
        db.add(fake)
        db.flush()
        # Its CVEs in an advisory of its vendor (later migrations place
        # each status in its advisory).
        make_advisory(db, vendor, "MIG-CVES", [])
        db.flush()
        db.execute(text("INSERT INTO advisory_cves (advisory_id, cve_id) SELECT a.id, c.id FROM advisories a, cves c "
                        "WHERE a.advisory_id = 'MIG-CVES' AND c.cve_id LIKE 'CVE-2026-9%'"))
        db.execute(text("INSERT INTO client_vendors (client_id, vendor_id, analysis_enabled, remediation_enabled) "
                        "VALUES (:c, :v, true, false)"), {"c": fake.id, "v": vendor.id})
        # Old statuses on affected and not-affected rows.
        # SQL too: the model has later columns (first_reviewed_at, ...).
        for cve_id, (status, affected) in zip(cve_ids, [("ACTION_REQUIRED", True), ("RESOLVED", True),
                                                        ("PENDING_REVIEW", False), ("NOT_APPLICABLE", False)]):
            db.execute(text("INSERT INTO client_cve_tracking (client_id, cve_id, status, is_affected, reviewed_at, "
                            "created_at, updated_at) VALUES (:c, :v, :s, :a, :now, :now, :now)"),
                       {"c": fake.id, "v": cve_id, "s": status, "a": affected, "now": now})
        # Plain SQL: at this revision saved_searches has no owner_id yet,
        # which the SavedSearch model now has.
        for name, filters in [
            ("old action", {"workflow_status": "ACTION_REQUIRED", "severity": "High"}),
            ("old pending", {"workflow_status": "PENDING_REVIEW"}),
            ("no status", {"severity": "Low"}),
        ]:
            db.execute(
                text("INSERT INTO saved_searches (name, created_by, filters, created_at, updated_at) "
                     "VALUES (:n, 't', CAST(:f AS JSON), :now, :now)"),
                {"n": name, "f": json.dumps(filters), "now": now},
            )
        db.commit()
        fake_id = fake.id

    output = alembic("upgrade", "head")
    if output is None:
        return 2
    check("migration prints counts only (no client values)",
          "affected rows set to REVIEWING" in output and "Fake" not in output, output)

    engine = create_engine(url)

    def advisory_status(advisory_id: int) -> str | None:
        with engine.connect() as c:
            return c.execute(text("SELECT status FROM advisory_tracking WHERE advisory_id = :a"),
                             {"a": advisory_id}).scalar()

    def client_rows(client_id: int) -> list[tuple]:
        with engine.connect() as c:
            return c.execute(text(
                "SELECT is_affected, status, reviewed_at IS NOT NULL FROM client_cve_tracking "
                "WHERE client_id = :c ORDER BY cve_id"), {"c": client_id}).all()

    def saved_filters() -> dict:
        with engine.connect() as c:
            return dict(c.execute(text("SELECT name, filters FROM saved_searches")).all())

    mapped = {status: advisory_status(i) for status, i in mig_ids.items()}
    check("advisory statuses mapped one to one", mapped == {
        "PENDING_REVIEW": "NEW", "REVIEWING": "REVIEWING", "ACTION_REQUIRED": "APPLICABLE",
        "RESOLVED": "COMPLETED", "NOT_APPLICABLE": "NOT_APPLICABLE"}, str(mapped))
    rows = client_rows(fake_id)
    check("client statuses reset: affected -> REVIEWING, not affected -> none",
          rows == [(True, "REVIEWING", True), (True, "REVIEWING", True),
                   (False, None, False), (False, None, False)], str(rows))
    filters = saved_filters()
    check("saved searches mapped, other filters kept",
          filters["old action"] == {"workflow_status": "APPLICABLE", "severity": "High"}
          and filters["old pending"] == {"workflow_status": "NEW"}
          and filters["no status"] == {"severity": "Low"}, str(filters))

    def refused(sql: str) -> bool:
        try:
            with engine.begin() as c:
                c.execute(text(sql), {"c": fake_id})
        except IntegrityError:
            return True
        return False

    check("database refuses a status for a not-affected client",
          refused("UPDATE client_cve_tracking SET status = 'UPDATED' "
                  "WHERE client_id = :c AND NOT is_affected"))
    check("database refuses an affected client without status",
          refused("UPDATE client_cve_tracking SET status = NULL WHERE client_id = :c AND is_affected"))
    check("database refuses an old advisory status",
          refused("UPDATE advisory_tracking SET status = 'RESOLVED' WHERE :c = :c"))

    if alembic("downgrade", BEFORE) is None:
        return 2
    back = {status: advisory_status(i) for status, i in mig_ids.items()}
    check("downgrade maps advisory statuses back", back == {s: s for s in old_statuses}, str(back))
    rows = client_rows(fake_id)
    check("downgrade: client statuses valid again (REVIEWING / PENDING_REVIEW)",
          [r[:2] for r in rows] == [(True, "REVIEWING"), (True, "REVIEWING"),
                                    (False, "PENDING_REVIEW"), (False, "PENDING_REVIEW")], str(rows))
    filters = saved_filters()
    check("downgrade maps saved searches back",
          filters["old action"]["workflow_status"] == "ACTION_REQUIRED"
          and filters["old pending"]["workflow_status"] == "PENDING_REVIEW", str(filters))
    if alembic("upgrade", "head") is None:
        return 2
    check("upgrade again after downgrade", advisory_status(mig_ids["RESOLVED"]) == "COMPLETED")

    # ------------------------------------------------------------------
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendor = Vendor(name="WorkflowVendor")
        db.add(vendor)
        db.flush()
        cve = {n: CVE(cve_id=f"CVE-2026-{n:05d}") for n in range(1, 8)}
        db.add_all(cve.values())
        db.flush()
        ids = {
            # A1 and A2 share CVE 2.
            "A1": make_advisory(db, vendor, "A1", [cve[1], cve[2]]).id,
            "A2": make_advisory(db, vendor, "A2", [cve[2]]).id,
            "A3": make_advisory(db, vendor, "A3", [cve[3]]).id,
            "A4": make_advisory(db, vendor, "A4", [cve[4]]).id,
            "A5": make_advisory(db, vendor, "A5", [cve[5]]).id,
            "A6": make_advisory(db, vendor, "A6", [cve[6]]).id,
            "A7": make_advisory(db, vendor, "A7", [cve[7]]).id,
        }
        db.commit()
        vendor_id = vendor.id

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    def call(method: str, url: str, body=None, expected=(200, 201, 204)):
        response = client.request(method, url, json=body)
        detail = response.json().get("detail") if response.status_code == 409 else None
        if isinstance(detail, dict) and detail.get("code") == "time_spent_required":
            # As the dashboard does: send again with the time spent
            # (tests/test_item_time.py tests the rule itself).
            times = 30  # one remediation time for the item
            response = client.request(method, url, json={**(body or {}), "time_spent": times})
        if response.status_code not in expected:
            raise SystemExit(f"{method} {url} -> {response.status_code}: {response.text[:300]}")
        return response.json() if response.content else {}

    def new_client(name: str) -> int:
        return call("POST", "/api/clients/", {
            "name": name, "vendors": [{"vendor_id": vendor_id, "analysis_enabled": True}],
        })["id"]

    c1, c2, c3 = new_client("Fake One"), new_client("Fake Two"), new_client("Fake Three")

    def track(client_id: int, n: int, advisory: str | None = None, **body) -> dict:
        """The client's status of CVE n in an advisory (default: the
        first one with it, A1 for CVEs 1 and 2)."""
        advisory = advisory or ("A1" if n in (1, 2) else f"A{n}")
        return call("PUT", f"/api/clients/{client_id}/cves/CVE-2026-{n:05d}/tracking",
                    {"advisory_id": ids[advisory], **body})

    def set_status(name: str, status: str) -> dict:
        return call("PUT", f"/api/advisories/{ids[name]}/tracking", {"status": status})

    def status(name: str) -> str:
        return call("GET", f"/api/advisories/{ids[name]}")["workflow_status"]

    def system_entries() -> list[AuditLog]:
        with SessionLocal() as db:
            return list(db.scalars(select(AuditLog).where(AuditLog.username == "system")
                                   .order_by(AuditLog.id)).all())

    print("Per-client workflow")
    data = track(c1, 1, is_affected=True)
    check("marked affected -> REVIEWING", data["is_affected"] and data["status"] == "REVIEWING", str(data))
    impacts = call("GET", f"/api/advisories/{ids['A1']}/clients")
    other = [i for i in impacts if i["client_id"] == c2 and i["cve_id"] == "CVE-2026-00001"]
    check("a not-affected client has no status",
          other and other[0]["status"] is None and not other[0]["is_affected"], str(other))
    response = client.put(f"/api/clients/{c2}/cves/CVE-2026-00001/tracking",
                          json={"advisory_id": ids["A1"], "status": "UPDATED"})
    check("a status for a not-affected client is refused", response.status_code >= 400,
          str(response.status_code))
    response = client.put(f"/api/clients/{c1}/cves/CVE-2026-00001/tracking",
                          json={"advisory_id": ids["A1"], "status": "RESOLVED"})
    check("an old client status is refused", response.status_code == 422, str(response.status_code))
    data = track(c1, 1, is_affected=False)
    check("unmarked -> no status", not data["is_affected"] and data["status"] is None, str(data))
    track(c1, 1, is_affected=True)

    print("Automatic completion")
    track(c1, 1, status="UPDATED")
    check("NEW advisory with all affected clients Updated -> Completed", status("A1") == "COMPLETED")
    entries = system_entries()
    check("automatic change logged by system, no user id, with the reason",
          len(entries) == 1 and entries[0].user_id is None
          and entries[0].action == "AUTO_STATUS_CHANGE"
          and entries[0].entity_type == "ADVISORY_WORKFLOW"
          and entries[0].entity_id == str(ids["A1"])
          and entries[0].changes == {"status": {"old": "NEW", "new": "COMPLETED"},
                                     "reason": "auto-completed: all affected clients updated"},
          str([(e.action, e.changes) for e in entries]))
    set_status("A1", "REVIEWING")
    check("a person setting Reviewing by hand is respected (no bounce back)", status("A1") == "REVIEWING")
    data = set_status("A1", "APPLICABLE")
    check("set Applicable while all affected Updated -> Completed straight away",
          data["status"] == "COMPLETED" and status("A1") == "COMPLETED", str(data))

    data = track(c2, 2, is_affected=True)
    check("new affected client (other CVE) -> back to Applicable", status("A1") == "APPLICABLE")
    check("... audited with the reopen reason", system_entries()[-1].changes["reason"].startswith("auto-reopened:"))
    check("tracking response lists the automatic change",
          {"advisory_id": ids["A1"], "old": "COMPLETED", "new": "APPLICABLE"}
          in data["advisory_status_changes"], str(data["advisory_status_changes"]))
    check("shared CVE: a NEW advisory isn't moved", status("A2") == "NEW")
    track(c2, 2, status="SCHEDULED")
    check("not all Updated yet -> stays Applicable", status("A1") == "APPLICABLE")
    track(c2, 2, status="UPDATED")
    check("all affected clients Updated for all CVEs -> Completed", status("A1") == "COMPLETED")
    check("the NEW advisory sharing that CVE isn't moved (its own statuses)", status("A2") == "NEW")
    track(c1, 1, status="SCHEDULED")
    check("client back from Updated -> Applicable", status("A1") == "APPLICABLE")
    track(c1, 1, status="UPDATED")
    check("Updated again -> Completed", status("A1") == "COMPLETED")
    track(c1, 1, is_affected=False)
    check("removing an Updated client leaves it Completed", status("A1") == "COMPLETED")

    print("Shared CVE")
    set_status("A2", "APPLICABLE")
    check("A2 (no affected client in A2, though CVE 2 is Updated in A1) stays Applicable",
          status("A2") == "APPLICABLE")
    track(c2, 2, "A2", is_affected=True)
    track(c2, 2, "A2", status="UPDATED")
    check("Updated in A2: A2 completes, A1 stays Completed",
          status("A2") == "COMPLETED" and status("A1") == "COMPLETED")
    track(c2, 2, "A1", status="REVIEWING")
    check("a change in A1 reopens only A1", status("A1") == "APPLICABLE" and status("A2") == "COMPLETED")
    track(c2, 2, "A1", status="UPDATED")
    check("and completes only A1", status("A1") == "COMPLETED" and status("A2") == "COMPLETED")

    print("No affected clients")
    set_status("A3", "APPLICABLE")
    check("Applicable without affected clients stays Applicable", status("A3") == "APPLICABLE")
    track(c1, 3, is_affected=True)
    track(c1, 3, is_affected=False)
    check("an affected client that goes away leaves no affected: stays Applicable",
          status("A3") == "APPLICABLE")
    set_status("A3", "REVIEWING")
    track(c1, 3, is_affected=True)
    track(c1, 3, status="UPDATED")
    check("REVIEWING advisory completes by itself", status("A3") == "COMPLETED")
    set_status("A3", "NOT_APPLICABLE")
    track(c1, 3, status="REVIEWING")
    track(c1, 3, status="UPDATED")
    check("NOT_APPLICABLE never completes (nor reopens)", status("A3") == "NOT_APPLICABLE")

    print("Completed by hand")
    track(c1, 4, is_affected=True)
    track(c2, 4, is_affected=True)
    set_status("A4", "COMPLETED")
    track(c2, 4, status="SCHEDULED")
    check("unrelated client change doesn't reopen a hand-made Completed", status("A4") == "COMPLETED")
    track(c3, 4, is_affected=True)
    check("a new affected client reopens it", status("A4") == "APPLICABLE")

    print("Vendor links and client deletion")
    track(c1, 5, is_affected=True)
    track(c1, 5, status="UPDATED")
    track(c2, 5, is_affected=True)
    set_status("A5", "APPLICABLE")
    call("DELETE", f"/api/clients/{c2}/vendors/{vendor_id}")
    check("removing the only non-Updated client's vendor -> Completed", status("A5") == "COMPLETED")
    call("PUT", f"/api/clients/{c2}/vendors/{vendor_id}", {"analysis_enabled": True})
    check("adding the vendor back (client still affected) -> Applicable", status("A5") == "APPLICABLE")
    call("PUT", f"/api/clients/{c2}", {"name": "Fake Two", "vendors": []})
    check("removing the vendor via the client form -> Completed", status("A5") == "COMPLETED")
    call("PUT", f"/api/clients/{c2}", {
        "name": "Fake Two", "vendors": [{"vendor_id": vendor_id, "analysis_enabled": True}]})
    check("adding it back via the client form -> Applicable", status("A5") == "APPLICABLE")

    track(c1, 6, is_affected=True)
    track(c1, 6, status="UPDATED")
    track(c3, 6, is_affected=True)
    set_status("A6", "APPLICABLE")
    call("DELETE", f"/api/clients/{c3}")
    check("deleting the only non-Updated client -> Completed", status("A6") == "COMPLETED")

    print("Audit and filters")
    entries = system_entries()
    with SessionLocal() as db:
        auto_rows = db.scalars(select(AuditLog).where(AuditLog.action == "AUTO_STATUS_CHANGE")).all()
    check("every automatic change is by system",
          len(entries) == len(auto_rows) >= 14
          and all(e.user_id is None and e.changes.get("reason") for e in entries),
          f"{len(entries)} system, {len(auto_rows)} automatic")
    with SessionLocal() as db:
        try:
            create_user(db, username="System", password=PASSWORD)
            reserved = False
        except ValueError:
            reserved = True
    check('"system" can\'t be created as a user', reserved)

    listed = call("GET", "/api/advisories/?workflow_status=NEW&vendor=WorkflowVendor&limit=200")
    check("NEW filter includes advisories without a tracking row",
          {item["advisory_id"] for item in listed["items"]} == {"A7"},
          str([i["advisory_id"] for i in listed["items"]]))
    response = client.get("/api/advisories/", params={"workflow_status": "PENDING_REVIEW"})
    check("an old status filter is refused", response.status_code == 422, str(response.status_code))
    listed = call("GET", "/api/advisories/?workflow_status=COMPLETED&vendor=WorkflowVendor")
    check("COMPLETED filter", {i["advisory_id"] for i in listed["items"]} == {"A1", "A2", "A6"},
          str(sorted(i["advisory_id"] for i in listed["items"])))

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
