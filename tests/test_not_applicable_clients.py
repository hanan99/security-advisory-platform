"""
An analyst's "Not applicable" marks the advisory's clients Not affected
(migration d4f1a7c3e9b2, app/services/not_applicable_clients.py).

- migration: counts only; down (empty) and up again; downgrade refused
  while marked rows exist
- single change: preview counts; not-checked CVEs of clients without work
  become Not affected (by the analyst, marked); clients with work (an
  Affected CVE, an assignment) and hand-set Not affected rows untouched;
  clients without the vendor untouched
- workflow history per row by the analyst; no extra audit entries
- back to Reviewing / New: only the marked rows go back to Not checked
  (a row the analyst changed by hand since stays)
- system changes (set_advisory_status alone, as auto-close / the bulk
  cleanup) mark nothing
- bulk: marks the changed advisories, still skips advisories with client
  work; undo reverts; marks don't count as client work for bulk New

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test), with fake data only.

    .venv/bin/python tests/test_not_applicable_clients.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "a8c4e2f6b1d9"
PASSWORD = "correct horse battery staple 42"
ANALYST, OTHER = "Fake Analyst", "Fake Other"


def main() -> int:
    tmp = temp_dir("na-clients-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    def alembic(*args: str, env: dict | None = None) -> tuple[int, str]:
        result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args], cwd=REPO,
                                env={**os.environ, **(env or {})}, capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr

    code, output = alembic("upgrade", BEFORE)
    if code != 0:
        print(output[-2000:])
        return 2

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Migration")
    code, output = alembic("upgrade", "head")
    check("upgrade: counts only", code == 0 and "auto_not_affected added (0 rows, none marked)" in output,
          output[-600:])
    code, output = alembic("downgrade", BEFORE)
    check("downgrade (empty)", code == 0 and "(0 marked rows)" in output, output[-600:])
    check("... and up again", alembic("upgrade", "head")[0] == 0)

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.db.models import CVE, Advisory, AdvisoryCVE, Client, ClientAssignment, ClientVendor, Vendor
    from app.db.session import SessionLocal
    from app.services.advisory_tracking import set_advisory_status
    from app.services.auth import create_user
    from app.services.workflow_history import system_actor

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc).replace(microsecond=0)

    with SessionLocal() as db:
        analyst = create_user(db, username=ANALYST, password=PASSWORD)
        other = create_user(db, username=OTHER, password=PASSWORD)
        vendor, elsewhere = Vendor(name="Fake NA Vendor"), Vendor(name="Fake Elsewhere")
        db.add_all([vendor, elsewhere])
        db.flush()
        cve = {}
        adv = {}
        for name, cves in (("A", ("X", "Y")), ("B1", ("P",)), ("B2", ("Q",)), ("S", ("Z",))):
            a = Advisory(vendor_id=vendor.id, advisory_id=f"NA-{name}", title=f"NA test {name}", cvss=7.0,
                         severity="High", published_at=now - timedelta(days=1), updated_at=now,
                         source_url=f"https://example.com/{name}", source_type="html", collected_at=now)
            db.add(a)
            db.flush()
            adv[name] = a.id
            for label in cves:
                c = CVE(cve_id=f"CVE-2026-7{len(cve):04d}")
                db.add(c)
                db.flush()
                cve[label] = (c.id, c.cve_id)
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=c.id))
        clients = {}
        for name, vendor_id in (("C1", vendor.id), ("C2", vendor.id), ("C3", vendor.id), ("C4", vendor.id),
                                ("C5", elsewhere.id)):
            client = Client(name=f"Fake {name}")
            db.add(client)
            db.flush()
            db.add(ClientVendor(client_id=client.id, vendor_id=vendor_id, analysis_enabled=True,
                                remediation_enabled=True))
            clients[name] = client.id
        # C3: assigned on A (work).
        db.add(ClientAssignment(advisory_id=adv["A"], client_id=clients["C3"], stage="review",
                                assignee_id=analyst.id, assigned_at=now))
        db.commit()
        analyst_id, other_id = analyst.id, other.id

    from app.main import app

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    an, ot = login(ANALYST), login(OTHER)

    def track(session, client: str, advisory: str, label: str, **body):
        r = session.put(f"/api/clients/{clients[client]}/cves/{cve[label][1]}/tracking",
                        json={"advisory_id": adv[advisory], **body})
        assert r.status_code == 200, r.text
        return r

    # C1: Affected on X (work). C2: Y Not affected by hand (Other).
    track(an, "C1", "A", "X", is_affected=True)
    track(ot, "C2", "A", "Y", not_affected=True)

    def rows(advisory: str) -> dict:
        """(client, cve label) -> (state, auto, by)."""
        out = {}
        for client_id, cve_id, affected, status, na_at, auto, by in sql(
                "SELECT client_id, cve_id, is_affected, status, not_affected_at, auto_not_affected, "
                "not_affected_by_id FROM client_cve_tracking WHERE advisory_id = :a", a=adv[advisory]).all():
            c = next(k for k, v in clients.items() if v == client_id)
            v = next(k for k, val in cve.items() if val[0] == cve_id)
            state = status if affected else ("NOT_AFFECTED" if na_at else "NOT_CHECKED")
            out[(c, v)] = (state, auto, by)
        return out

    def marks() -> tuple[int, int]:
        return (sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar(),
                sql("SELECT COALESCE(max(id), 0) FROM audit_logs").scalar())

    def client_history(mark: int) -> list:
        return sql("SELECT client_id, cve_id, actor_name, old_status, new_status FROM workflow_history "
                   "WHERE kind = 'client_cve_status' AND id > :m", m=mark).all()

    def audit_actions(mark: int) -> list:
        return [r[0] for r in sql("SELECT action FROM audit_logs WHERE id > :m ORDER BY id", m=mark).all()]

    print("Single change: preview")
    p = an.get(f"/api/advisories/{adv['A']}/clients/not-applicable-preview").json()
    check("preview: 3 rows of 2 clients (C2 X, C4 X+Y); 2 clients with work (C1, C3)",
          p == {"rows_to_mark": 3, "clients_to_mark": 2, "clients_with_work": 2}, str(p))

    print("Single change: Not applicable")
    hmark, amark = marks()
    r = an.put(f"/api/advisories/{adv['A']}/tracking", json={"status": "NOT_APPLICABLE"})
    check("set Not applicable", r.status_code == 200, r.text)
    state = rows("A")
    check("C2 X and C4 X, Y: Not affected by the analyst, marked",
          all(state[k] == ("NOT_AFFECTED", True, analyst_id) for k in (("C2", "X"), ("C4", "X"), ("C4", "Y"))),
          str(state))
    check("C2 Y (by hand, by Other) untouched", state[("C2", "Y")] == ("NOT_AFFECTED", False, other_id))
    check("C1 (Affected, Reviewing) untouched; its Y not marked",
          state[("C1", "X")][0] == "REVIEWING" and ("C1", "Y") not in state, str(state))
    check("C3 (assigned) and C5 (no vendor) untouched",
          not any(k[0] in ("C3", "C5") for k in state), str(state))
    hist = client_history(hmark)
    # Old NULL: the row didn't exist (the history's convention).
    check("3 history rows, by the analyst, (none) -> Not affected", len(hist) == 3 and all(
        h[2] == ANALYST and h[3] in (None, "NOT_CHECKED") and h[4] == "NOT_AFFECTED" for h in hist), str(hist))
    check("Recent Changes: only the advisory change", audit_actions(amark) == ["STATUS_CHANGE"],
          str(audit_actions(amark)))

    print("Revert only own rows")
    # C4 Y marked Not affected by hand now: the analyst's own.
    track(an, "C4", "A", "Y", not_affected=True)
    check("a change by hand clears the mark", rows("A")[("C4", "Y")][1] is False)
    hmark, amark = marks()
    an.put(f"/api/advisories/{adv['A']}/tracking", json={"status": "REVIEWING"})
    state = rows("A")
    check("back to Reviewing: C2 X, C4 X Not checked again",
          state[("C2", "X")][0] == "NOT_CHECKED" and state[("C4", "X")][0] == "NOT_CHECKED"
          and not state[("C2", "X")][1], str(state))
    check("... hand-set rows stay Not affected (C2 Y, C4 Y)",
          state[("C2", "Y")][0] == "NOT_AFFECTED" and state[("C4", "Y")][0] == "NOT_AFFECTED", str(state))
    check("... C1 still Reviewing", state[("C1", "X")][0] == "REVIEWING")
    hist = client_history(hmark)
    check("2 history rows Not affected -> Not checked, by the analyst", len(hist) == 2 and all(
        h[2] == ANALYST and (h[3], h[4]) == ("NOT_AFFECTED", "NOT_CHECKED") for h in hist), str(hist))
    check("... and no extra audit entries", audit_actions(amark) == ["STATUS_CHANGE"], str(audit_actions(amark)))
    an.put(f"/api/advisories/{adv['A']}/tracking", json={"status": "NOT_APPLICABLE"})
    an.put(f"/api/advisories/{adv['A']}/tracking", json={"status": "NEW"})
    check("Not applicable -> New also reverts",
          sum(1 for v in rows("A").values() if v[1]) == 0 and rows("A")[("C2", "X")][0] == "NOT_CHECKED")

    print("System changes")
    with SessionLocal() as db:
        with system_actor(db):
            set_advisory_status(db, advisory_id=adv["S"], status="NOT_APPLICABLE")
        db.commit()
    check("system Not applicable (auto-close / bulk cleanup path) marks nothing", rows("S") == {}, str(rows("S")))

    print("Bulk")
    track(an, "C1", "B2", "Q", is_affected=True)  # B2 has client work
    hmark, amark = marks()
    r = an.post("/api/advisories/bulk-status", json={"status": "NOT_APPLICABLE",
                                                     "advisory_ids": [adv["B1"], adv["B2"]]}).json()
    check("bulk Not applicable: B1 changed, B2 (client work) skipped", r["changed"] == 1 and r["skipped"] == 1,
          str(r))
    state = rows("B1")
    check("B1: C1..C4 marked Not affected by the analyst",
          sorted(k[0] for k, v in state.items() if v == ("NOT_AFFECTED", True, analyst_id))
          == ["C1", "C2", "C3", "C4"], str(state))
    check("B2 untouched (C1 Reviewing, no marks)",
          rows("B2") == {("C1", "Q"): ("REVIEWING", False, None)}, str(rows("B2")))
    check("history: 4 rows by the analyst; ONE audit entry",
          len(client_history(hmark)) == 4 and all(h[2] == ANALYST for h in client_history(hmark))
          and audit_actions(amark) == ["BULK_STATUS_CHANGE"], str(audit_actions(amark)))
    undo = an.post(f"/api/advisories/bulk-status/{r['action_id']}/undo").json()
    check("undo: B1 back to New, its marks reverted", undo["changed"] == 1
          and all(v[0] == "NOT_CHECKED" and not v[1] for v in rows("B1").values()), str(rows("B1")))
    r = an.post("/api/advisories/bulk-status", json={"status": "NOT_APPLICABLE", "advisory_ids": [adv["B1"]]}).json()
    r = an.post("/api/advisories/bulk-status", json={"status": "NEW", "advisory_ids": [adv["B1"]]}).json()
    check("bulk New: marks aren't client work (not skipped), reverted",
          r["changed"] == 1 and r["skipped"] == 0
          and all(v[0] == "NOT_CHECKED" for v in rows("B1").values()), str(r))

    print("Migration with data")
    an.put(f"/api/advisories/{adv['A']}/tracking", json={"status": "NOT_APPLICABLE"})
    code, output = alembic("downgrade", BEFORE)
    check("downgrade refused while marked rows exist (nothing changed)", code != 0 and "nothing changed" in output,
          output[-300:])

    print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'All checks passed.'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
