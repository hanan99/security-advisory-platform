"""
Advisory page, "Potentially affected clients": mark many client + CVE
rows at once, changing earlier decisions too
(app/services/client_bulk_marking.py, routes in app/api/advisory_tracking.py).
No migration.

- Not affected (all / one client): not-checked rows and Affected rows at
  Reviewing become Not affected (who = the user, now); Scheduled /
  Updated rows untouched; rows already Not affected untouched
- Affected (all / one client): not-checked rows and Not affected rows
  (by hand or automatic) become Affected, Reviewing (automatic flag
  cleared); Affected rows keep their status
- notes and recorded times are kept and don't block
- preview counts per mark: rows, clients, not checked, switched (of which
  automatic), in work (Scheduled / Updated), already
- one transaction: workflow history per row (who = the user), ONE audit
  entry with the switched count, shown under the "Client CVE" filter
- a new affected client reopens a Completed advisory
- roles: Delivery and Control room get 403, nothing changes; a client
  without the vendor: 404

Throwaway PostgreSQL instance (started and stopped by the test), fake
data only.

    .venv/bin/python tests/test_client_bulk_marking.py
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
PASSWORD = "correct horse battery staple 42"
ANALYST, OTHER, DELIVERY, ROOM = "Fake Analyst", "Fake Other", "Fake Delivery", "Fake Room"


def main() -> int:
    tmp = temp_dir("client-marking-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))
    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"], cwd=REPO,
                            env=os.environ.copy(), capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout[-1500:] + result.stderr[-1500:])
        return 2

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, Client, ClientCVEVersionNote, ClientItemTime, ClientVendor, Vendor,
    )
    from app.db.session import SessionLocal
    from app.services.auth import create_user

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    with SessionLocal() as db:
        analyst = create_user(db, username=ANALYST, password=PASSWORD)
        other = create_user(db, username=OTHER, password=PASSWORD)
        create_user(db, username=DELIVERY, password=PASSWORD, role="delivery")
        create_user(db, username=ROOM, password=PASSWORD, role="control_room")
        vendor, elsewhere = Vendor(name="Fake Mark Vendor"), Vendor(name="Fake Elsewhere")
        db.add_all([vendor, elsewhere])
        db.flush()
        a = Advisory(vendor_id=vendor.id, advisory_id="MK-1", title="Marking test", cvss=7.0, severity="High",
                     published_at=now - timedelta(days=1), updated_at=now, source_url="https://example.com/mk",
                     source_type="html", collected_at=now)
        db.add(a)
        db.flush()
        cve = {}
        for label in ("X", "Y", "Z"):
            c = CVE(cve_id=f"CVE-2026-5{len(cve):04d}")
            db.add(c)
            db.flush()
            cve[label] = (c.id, c.cve_id)
            db.add(AdvisoryCVE(advisory_id=a.id, cve_id=c.id))
        clients = {}
        for name, v in (("C1", vendor), ("C2", vendor), ("C3", vendor), ("C4", elsewhere)):
            client = Client(name=f"Fake {name}")
            db.add(client)
            db.flush()
            db.add(ClientVendor(client_id=client.id, vendor_id=v.id, analysis_enabled=True, remediation_enabled=True))
            clients[name] = client.id
        # Notes / time: C1 X (will be Reviewing), C2 Z (not checked).
        db.add(ClientCVEVersionNote(client_id=clients["C1"], advisory_id=a.id, cve_id=cve["X"][0]))
        db.add(ClientItemTime(client_id=clients["C2"], advisory_id=a.id, minutes=15,
                              recorded_by_name=OTHER, recorded_at=now))
        db.commit()
        adv, analyst_id, other_id = a.id, analyst.id, other.id

    from app.main import app

    def login(name: str) -> TestClient:
        session = TestClient(app)
        assert session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                            follow_redirects=False).status_code == 303
        return session

    an, ot, dl, rm = login(ANALYST), login(OTHER), login(DELIVERY), login(ROOM)

    def track(session, client: str, label: str, **body):
        r = session.put(f"/api/clients/{clients[client]}/cves/{cve[label][1]}/tracking",
                        json={"advisory_id": adv, **body})
        assert r.status_code == 200, r.text

    # Before: C1 X Affected (Reviewing), Y Scheduled, Z Updated; C2 X Not
    # affected by Other, Y Not affected automatically (Not applicable rule);
    # C2 Z and all of C3 not checked.
    for label in "XYZ":
        track(an, "C1", label, is_affected=True)
    # C1's CVEs at different statuses (data from before a status reached
    # every CVE of the advisory at once): set directly, below.
    track(ot, "C2", "X", not_affected=True)
    track(ot, "C2", "Y", not_affected=True)

    def rows() -> dict:
        out = {}
        for client_id, cve_id, affected, status, na_at, by in sql(
                "SELECT client_id, cve_id, is_affected, status, not_affected_at, not_affected_by_id "
                "FROM client_cve_tracking WHERE advisory_id = :a", a=adv).all():
            c = next(k for k, v in clients.items() if v == client_id)
            v = next(k for k, val in cve.items() if val[0] == cve_id)
            out[(c, v)] = (status if affected else ("NOT_AFFECTED" if na_at else "NOT_CHECKED"), by)
        return out

    def marks() -> tuple[int, int]:
        return (sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar(),
                sql("SELECT COALESCE(max(id), 0) FROM audit_logs").scalar())

    def history(mark: int) -> list:
        return sql("SELECT actor_name, old_status, new_status FROM workflow_history "
                   "WHERE kind = 'client_cve_status' AND id > :m", m=mark).all()

    def audits(mark: int) -> list:
        return sql("SELECT action, entity_type, username, changes FROM audit_logs WHERE id > :m", m=mark).all()

    sql("UPDATE client_cve_tracking SET status = 'SCHEDULED' "
        "WHERE client_id = :c AND cve_id = :v AND advisory_id = :a", c=clients["C1"], v=cve["Y"][0], a=adv)
    # Updated needs a recorded time through the API; set directly here.
    sql("UPDATE client_cve_tracking SET status = 'UPDATED' "
        "WHERE client_id = :c AND cve_id = :v AND advisory_id = :a", c=clients["C1"], v=cve["Z"][0], a=adv)
    sql("UPDATE client_cve_tracking SET auto_not_affected = true, not_affected_by_id = NULL "
        "WHERE client_id = :c AND cve_id = :v AND advisory_id = :a", c=clients["C2"], v=cve["Y"][0], a=adv)

    def preview(mark: str, client: str | None = None) -> dict:
        params = {"mark": mark, **({"client_id": clients[client]} if client else {})}
        return an.get(f"/api/advisories/{adv}/clients/marking-preview", params=params).json()

    def counts(**kw) -> dict:
        return {"rows": 0, "clients": 0, "not_checked": 0, "switched": 0, "switched_automatic": 0,
                "in_work": 0, "already": 0, **kw}

    print("Preview (the confirmation's counts)")
    p = preview("not_affected", "C1")
    check("C1 Not affected: 1 row (X, Reviewing) changes; 2 Scheduled / Updated stay",
          p == counts(rows=1, clients=1, switched=1, in_work=2), str(p))
    p = preview("not_affected")
    check("all Not affected: 5 rows of 3 clients (1 switched, 4 not checked); 2 in work, 2 already",
          p == counts(rows=5, clients=3, not_checked=4, switched=1, in_work=2, already=2), str(p))
    p = preview("affected")
    check("all Affected: 6 rows of 2 clients (2 switched, 1 automatic; 4 not checked); 3 already",
          p == counts(rows=6, clients=2, not_checked=4, switched=2, switched_automatic=1, already=3), str(p))
    check("client without the vendor: 404", an.get(f"/api/advisories/{adv}/clients/marking-preview",
                                                    params={"mark": "affected",
                                                            "client_id": clients["C4"]}).status_code == 404)

    print("Roles")
    before = rows()
    codes = [s.post(f"/api/advisories/{adv}/clients/marking", json={"mark": "not_affected"}).status_code
             for s in (dl, rm)]
    check("Delivery and Control room: 403", codes == [403, 403], str(codes))
    check("... nothing changed", rows() == before)

    def note_and_time() -> tuple[int, int]:
        return (sql("SELECT count(*) FROM client_cve_version_notes WHERE advisory_id = :a", a=adv).scalar(),
                sql("SELECT count(*) FROM client_item_times WHERE advisory_id = :a", a=adv).scalar())

    print("Per client: All CVEs Not affected (C1)")
    hmark, amark = marks()
    r = an.post(f"/api/advisories/{adv}/clients/marking", json={"mark": "not_affected", "client_id": clients["C1"]})
    check("1 row changed", r.status_code == 200 and r.json()["rows"] == 1 and r.json()["switched"] == 1, r.text)
    state = rows()
    check("C1 X Reviewing -> Not affected by the analyst (its note doesn't block)",
          state[("C1", "X")] == ("NOT_AFFECTED", analyst_id), str(state))
    check("C1 Y Scheduled, C1 Z Updated untouched",
          state[("C1", "Y")][0] == "SCHEDULED" and state[("C1", "Z")][0] == "UPDATED", str(state))
    check("other clients untouched", {k: v for k, v in state.items() if k[0] != "C1"}
          == {k: v for k, v in before.items() if k[0] != "C1"}, str(state))
    check("note and time kept", note_and_time() == (1, 1), str(note_and_time()))
    h = history(hmark)
    check("1 history row: Reviewing -> Not affected, by the analyst",
          [(x[0], x[1], x[2]) for x in h] == [(ANALYST, "REVIEWING", "NOT_AFFECTED")], str(h))
    a_rows = audits(amark)
    check("ONE audit entry", len(a_rows) == 1 and a_rows[0][0] == "BULK_CLIENT_MARKING"
          and a_rows[0][1] == "ADVISORY_CLIENT_MARKING" and a_rows[0][3]["count"] == 1
          and a_rows[0][3]["switched"] == 1 and a_rows[0][3]["one_client"] is True
          and a_rows[0][3]["advisory_ref"] == "MK-1", str(a_rows))

    print("All clients: Mark all as Affected (switches Not affected back)")
    sql("UPDATE advisory_tracking SET status = 'COMPLETED' WHERE advisory_id = :a", a=adv) \
        if sql("SELECT count(*) FROM advisory_tracking WHERE advisory_id = :a", a=adv).scalar() else \
        sql("INSERT INTO advisory_tracking (advisory_id, status, created_at, updated_at) "
            "VALUES (:a, 'COMPLETED', now(), now())", a=adv)
    hmark, amark = marks()
    r = an.post(f"/api/advisories/{adv}/clients/marking", json={"mark": "affected"})
    check("7 rows of 3 clients, 3 switched (1 automatic)", r.status_code == 200
          and r.json() == counts(rows=7, clients=3, not_checked=4, switched=3, switched_automatic=1, already=2),
          r.text)
    state = rows()
    check("C1 X, C2 X (by hand), C2 Y (automatic), C2 Z, C3 X/Y/Z: Affected, Reviewing",
          all(state[k][0] == "REVIEWING" for k in [("C1", "X"), ("C2", "X"), ("C2", "Y"), ("C2", "Z"),
                                                    ("C3", "X"), ("C3", "Y"), ("C3", "Z")]), str(state))
    check("the automatic flag is cleared",
          not sql("SELECT bool_or(auto_not_affected) FROM client_cve_tracking WHERE advisory_id = :a", a=adv).scalar())
    check("C1 Y Scheduled, C1 Z Updated keep their status",
          state[("C1", "Y")][0] == "SCHEDULED" and state[("C1", "Z")][0] == "UPDATED", str(state))
    check("client without the vendor untouched", not any(k[0] == "C4" for k in state))
    check("note and time kept", note_and_time() == (1, 1), str(note_and_time()))
    check("7 history rows by the analyst; ONE audit entry",
          len(history(hmark)) == 7 and all(x[0] == ANALYST for x in history(hmark))
          and [x[0] for x in audits(amark) if x[1] == "ADVISORY_CLIENT_MARKING"] == ["BULK_CLIENT_MARKING"],
          f"{history(hmark)} {audits(amark)}")
    check("new affected clients reopen the Completed advisory (Applicable, by system)",
          sql("SELECT status FROM advisory_tracking WHERE advisory_id = :a", a=adv).scalar() == "APPLICABLE")
    feed = an.get("/api/audit-logs/", params={"entity_type": "CLIENT_CVE_TRACKING"}).json()
    items = feed.get("items", feed) if isinstance(feed, dict) else feed
    check("shown under the Client CVE filter",
          sum(1 for i in items if i.get("entity_type") == "ADVISORY_CLIENT_MARKING") == 2, str(feed)[:300])

    print("All clients: Mark all as Not affected")
    p = preview("not_affected")
    check("preview: 7 Reviewing rows switch, 2 Scheduled / Updated stay",
          p == counts(rows=7, clients=3, switched=7, in_work=2), str(p))
    r = an.post(f"/api/advisories/{adv}/clients/marking", json={"mark": "not_affected"}).json()
    state = rows()
    check("every Reviewing row Not affected by the analyst; Scheduled / Updated untouched",
          r["rows"] == 7 and all(v == ("NOT_AFFECTED", analyst_id) for k, v in state.items()
                                 if k not in {("C1", "Y"), ("C1", "Z")})
          and state[("C1", "Y")][0] == "SCHEDULED" and state[("C1", "Z")][0] == "UPDATED", str(state))

    print("Nothing left")
    hmark, amark = marks()
    r = an.post(f"/api/advisories/{adv}/clients/marking", json={"mark": "not_affected"}).json()
    check("second run changes nothing, no audit entry", r["rows"] == 0 and audits(amark) == [], str(r))

    print("Confirmation text (dashboard)")
    import types
    sys.path.insert(0, str(REPO / "dashboard"))
    from dashboard.states.advisory_detail import AdvisoryDetailState as S

    def text(name: str, **values) -> str:
        return S.computed_vars[name].fget(types.SimpleNamespace(**{
            "marking_switched_automatic": 0, "marking_in_work": 0, "marking_already": 0, **values}))
    na = {"marking_mark": "not_affected", "marking_switched": 27}
    check("Not affected: '27 are currently Affected (Reviewing) and will be changed.'",
          text("marking_switched_text", **na) == "27 are currently Affected (Reviewing) and will be changed.")
    check("... '0 Scheduled / Updated rows stay as they are.'",
          text("marking_kept_text", **na) == "0 Scheduled / Updated rows stay as they are.")
    af = {"marking_mark": "affected", "marking_switched": 5, "marking_switched_automatic": 2, "marking_already": 3}
    check("Affected: switched back, automatic ones counted",
          text("marking_switched_text", **af)
          == "5 are currently Not affected (2 of them automatic) and will be changed to Affected (Reviewing)."
          and text("marking_kept_text", **af) == "3 rows are already Affected.")

    print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'All checks passed.'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
