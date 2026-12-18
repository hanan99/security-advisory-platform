"""
Client status: all CVEs of the advisory together (2026-11-20, no
migration).

On a throwaway PostgreSQL instance with fake data and throwaway keys only:

- per-CVE route (advisory / client page): a status on one CVE goes to
  every other CVE of that advisory for the client; Not affected ones (by
  hand and automatic) stay Not affected; Not checked ones become Affected
  with it; another advisory with the same CVE keeps its own; the response
  lists the other CVEs changed
- ticking Affected alone (no status) changes only that CVE
- Updated: the time popup once (one entry naming every CVE becoming
  Updated), one remediation time; Analysis only: a "Mark as Updated?"
  confirmation instead, then all Updated
- Scheduled (Calendar on): the scheduling 409 once, one planned date for
  the item, every CVE Scheduled
- item route (Workflow / My Workspace / Calendar): Not affected CVEs stay
  Not affected (before: set too); every CVE Not affected -> 400
- Recent Changes: ONE audit entry per change, the same from both routes
  (CLIENT_ITEM_STATUS "advisory:client"), ids and statuses only; the
  workflow history: one row per CVE changed
- reopen: a Completed advisory reopens when the CVEs go back from Updated
- the dashboard: Recent Changes lines, the advisory page reloads every
  row, the scheduling dialog has no "Set all affected" choice

    .venv/bin/python tests/test_advisory_status_together.py
"""

import os
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
ANALYST = "Fake Analyst"
MARK = "ZZ-TOGETHER-MARK-3307"
C1, C2, C3, C4, C5 = (f"CVE-2026-6100{i}" for i in range(1, 6))


def main() -> int:
    tmp = temp_dir("together-")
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
    sys.path.insert(0, str(REPO / "dashboard"))

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientCVETracking, ClientVendor, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2
    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as connection:
            return connection.execute(text(statement), params)

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username=ANALYST, password=PASSWORD)
        vendor = Vendor(name="TogetherVendor")
        db.add(vendor)
        db.flush()
        cves = {c: CVE(cve_id=c) for c in (C1, C2, C3, C4, C5)}
        adv = dict(vendor_id=vendor.id, cvss=7.5, severity="High", published_at=now, updated_at=now,
                   source_type="html", collected_at=now)
        # A1: four CVEs. A2: C1 (shared with A1) + C5.
        a1 = Advisory(advisory_id="TG-1", title="Advisory one", source_url="https://example.invalid/1", **adv)
        a2 = Advisory(advisory_id="TG-2", title="Advisory two", source_url="https://example.invalid/2", **adv)
        x = Client(name=f"Fake Client X {MARK}", contract_type="Analisi+Remediation")
        y = Client(name=f"Fake Client Y {MARK}")
        z = Client(name=f"Fake Client Z {MARK}", contract_type="Analisi")
        n = Client(name=f"Fake Client N {MARK}")
        db.add_all([*cves.values(), a1, a2, x, y, z, n])
        db.flush()
        db.add_all([AdvisoryCVE(advisory_id=a1.id, cve_id=cves[c].id) for c in (C1, C2, C3, C4)]
                   + [AdvisoryCVE(advisory_id=a2.id, cve_id=cves[c].id) for c in (C1, C5)]
                   + [AdvisoryTracking(advisory_id=a.id, status="APPLICABLE") for a in (a1, a2)]
                   + [ClientVendor(client_id=k.id, vendor_id=vendor.id) for k in (x, y, z, n)])
        db.flush()

        def mark(client, cve, *, affected=None, na=False, auto=False, advisory=a1):
            db.add(ClientCVETracking(client_id=client.id, advisory_id=advisory.id, cve_id=cves[cve].id,
                                     is_affected=affected is not None, status=affected,
                                     not_affected_at=now if na else None, auto_not_affected=auto))

        # X in A1: C1 Reviewing, C2 not checked, C3 Not affected by hand, C4
        # Not affected automatic. X in A2: C1 Reviewing (its own).
        mark(x, C1, affected="REVIEWING")
        mark(x, C3, na=True)
        mark(x, C4, na=True, auto=True)
        mark(x, C1, affected="REVIEWING", advisory=a2)
        # Z (Analysis only): C1 Reviewing, C3 Not affected.
        mark(z, C1, affected="REVIEWING")
        mark(z, C3, na=True)
        # N: every CVE of A1 Not affected.
        for c in (C1, C2, C3, C4):
            mark(n, c, na=True)
        db.commit()
        A1, A2, X, Y, Z, N = a1.id, a2.id, x.id, y.id, z.id, n.id

    session = TestClient(app)
    response = session.post("/api/auth/login", data={"username": ANALYST, "password": PASSWORD},
                            follow_redirects=False)
    assert response.status_code == 303, response.status_code

    def state(client_id, advisory_id=A1) -> dict:
        """CVE -> Not checked / Not affected / status."""
        rows = sql("SELECT c.cve_id, t.is_affected, t.status, t.not_affected_at IS NOT NULL FROM advisory_cves ac "
                   "JOIN cves c ON c.id = ac.cve_id LEFT JOIN client_cve_tracking t ON t.cve_id = ac.cve_id "
                   "AND t.advisory_id = ac.advisory_id AND t.client_id = :c WHERE ac.advisory_id = :a",
                   c=client_id, a=advisory_id).all()
        return {cve: (status if affected else "NOT_AFFECTED" if na else "NOT_CHECKED")
                for cve, affected, status, na in rows}

    def per_cve(client_id, cve, body, advisory_id=A1):
        return session.put(f"/api/clients/{client_id}/cves/{cve}/tracking", json={"advisory_id": advisory_id, **body})

    def item(client_id, status, advisory_id=A1, **extra):
        return session.put(f"/api/workflow/{advisory_id}/{client_id}/status", json={"status": status, **extra})

    def last_id(table):
        return sql(f"SELECT COALESCE(max(id), 0) FROM {table}").scalar()

    def audits_since(mark_id):
        return [tuple(r) for r in sql("SELECT entity_type, entity_id, changes::text FROM audit_logs WHERE id > :m "
                                      "AND entity_type LIKE 'CLIENT%' ORDER BY id", m=mark_id)]

    def history_since(mark_id):
        return sorted(r[0] for r in sql(
            "SELECT c.cve_id FROM workflow_history h JOIN cves c ON c.id = h.cve_id WHERE h.id > :m "
            "AND h.kind = 'client_cve_status'", m=mark_id))

    # ------------------------------------------------------------------
    print("Per-CVE route: a status reaches every CVE of the advisory")
    audit_mark, history_mark = last_id("audit_logs"), last_id("workflow_history")
    response = per_cve(X, C1, {"status": "SCHEDULED"})
    check("C1 -> Scheduled: 200, the response lists the other CVE changed (C2)",
          response.status_code == 200 and response.json()["other_cves_changed"] == [C2], response.text[:300])
    check("C1 and C2 (was Not checked) Scheduled; C3 (by hand) and C4 (automatic) stay Not affected",
          state(X) == {C1: "SCHEDULED", C2: "SCHEDULED", C3: "NOT_AFFECTED", C4: "NOT_AFFECTED"}, str(state(X)))
    check("...the automatic mark stays automatic",
          sql("SELECT auto_not_affected FROM client_cve_tracking t JOIN cves c ON c.id = t.cve_id "
              "WHERE t.client_id = :x AND t.advisory_id = :a AND c.cve_id = :v", x=X, a=A1, v=C4).scalar() is True)
    check("another advisory with C1 (TG-2) keeps its own status", state(X, A2) == {C1: "REVIEWING", C5: "NOT_CHECKED"},
          str(state(X, A2)))
    entries = audits_since(audit_mark)
    check("Recent Changes: ONE entry, the same as the item route's (CLIENT_ITEM_STATUS advisory:client, mixed -> "
          "Scheduled, 2 CVEs), ids and statuses only",
          len(entries) == 1 and entries[0][0] == "CLIENT_ITEM_STATUS" and entries[0][1] == f"{A1}:{X}"
          and '"old": "MIXED"' in entries[0][2] and '"cve_count": 2' in entries[0][2]
          and MARK not in entries[0][2], str(entries))
    check("the history: one row per CVE changed", history_since(history_mark) == [C1, C2],
          str(history_since(history_mark)))

    print("Ticking Affected alone changes only that CVE")
    response = per_cve(Y, C2, {"is_affected": True})
    check("Y: C2 Affected (Reviewing), the others still Not checked", response.status_code == 200
          and response.json()["other_cves_changed"] == []
          and state(Y) == {C1: "NOT_CHECKED", C2: "REVIEWING", C3: "NOT_CHECKED", C4: "NOT_CHECKED"}, str(state(Y)))
    response = per_cve(Y, C2, {"status": "SCHEDULED"})
    check("...a status then: every CVE (all were Not checked or Reviewing) Scheduled",
          set(state(Y).values()) == {"SCHEDULED"} and sorted(response.json()["other_cves_changed"]) == [C1, C3, C4],
          str(state(Y)))

    print("Updated: the time popup once, one remediation time")
    audit_mark, history_mark = last_id("audit_logs"), last_id("workflow_history")
    response = per_cve(X, C2, {"status": "UPDATED"})
    detail = response.json().get("detail") if response.status_code == 409 else {}
    check("409 once, ONE entry naming every CVE becoming Updated (C1, C2)",
          isinstance(detail, dict) and [tuple(i["cve_ids"]) for i in detail.get("items", [])] == [(C1, C2)],
          response.text[:300])
    check("...nothing saved", state(X)[C1] == "SCHEDULED" and audits_since(audit_mark) == [])
    response = per_cve(X, C2, {"status": "UPDATED", "time_spent": 40})
    check("with the time: C1 and C2 Updated, Not affected ones untouched, one remediation time",
          response.status_code == 200
          and state(X) == {C1: "UPDATED", C2: "UPDATED", C3: "NOT_AFFECTED", C4: "NOT_AFFECTED"}
          and sql("SELECT count(*), max(minutes) FROM client_item_times WHERE client_id = :x AND advisory_id = :a",
                  x=X, a=A1).one() == (1, 40), response.text[:300])
    check("...one status line in Recent Changes (plus the time's), one history row per CVE",
          [e[0] for e in audits_since(audit_mark) if e[0] in ("CLIENT_ITEM_STATUS", "CLIENT_CVE_TRACKING")]
          == ["CLIENT_ITEM_STATUS"] and history_since(history_mark) == [C1, C2], str(audits_since(audit_mark)))

    print("Analysis only: no time popup, the 'Mark as Updated?' confirmation, every CVE Updated")
    response = per_cve(Z, C1, {"status": "UPDATED"})
    check("Z: the confirmation once (409), naming every CVE becoming Updated; nothing saved",
          response.status_code == 409 and response.json()["detail"]["code"] == "updated_confirm_required"
          and [tuple(i["cve_ids"]) for i in response.json()["detail"]["items"]] == [(C1, C2, C4)]
          and state(Z)[C1] == "REVIEWING", response.text[:300])
    response = per_cve(Z, C1, {"status": "UPDATED", "confirmed": True})
    check("Z confirmed: 200 without a time; C1, C2, C4 Updated, C3 Not affected, no time recorded",
          response.status_code == 200
          and state(Z) == {C1: "UPDATED", C2: "UPDATED", C3: "NOT_AFFECTED", C4: "UPDATED"}
          and sql("SELECT count(*) FROM client_item_times WHERE client_id = :z", z=Z).scalar() == 0,
          response.text[:300])

    print("Reopen: back from Updated")
    sql("UPDATE advisory_tracking SET status = 'COMPLETED' WHERE advisory_id = :a", a=A1)
    response = per_cve(X, C1, {"status": "REVIEWING"})
    check("C1 -> Reviewing: C2 too; the Completed advisory reopens", response.status_code == 200
          and state(X)[C1] == "REVIEWING" and state(X)[C2] == "REVIEWING"
          and sql("SELECT status FROM advisory_tracking WHERE advisory_id = :a", a=A1).scalar() == "APPLICABLE",
          response.text[:300])

    print("Scheduled with the Calendar on: the dialog once, one date")
    os.environ["PATCH_CALENDAR_ENABLED"] = "1"
    response = per_cve(X, C2, {"status": "SCHEDULED"})
    check("409 planned date once, for TG-1; nothing saved", response.status_code == 409
          and response.json()["detail"]["advisory_ids"] == [A1] and state(X)[C1] == "REVIEWING", response.text[:300])
    day = (date.today() + timedelta(days=3)).isoformat()
    response = per_cve(X, C2, {"status": "SCHEDULED", "planned": {"date": day, "slots": ["10:30"]}})
    check("with the date: C1 and C2 Scheduled, ONE planned date for the item",
          response.status_code == 200 and state(X)[C1] == "SCHEDULED" and state(X)[C2] == "SCHEDULED"
          and sql("SELECT count(*) FROM patch_schedules WHERE client_id = :x AND advisory_id = :a",
                  x=X, a=A1).scalar() == 1, response.text[:300])
    response = per_cve(X, C1, {"status": "SCHEDULED", "all_affected": True})
    check("an older page's all_affected is still accepted (ignored)", response.status_code == 200, response.text[:200])
    os.environ.pop("PATCH_CALENDAR_ENABLED")

    print("Item route (Workflow / My Workspace / Calendar)")
    audit_mark, history_mark = last_id("audit_logs"), last_id("workflow_history")
    response = item(X, "UPDATED", time_spent=25)
    check("item -> Updated: C1 and C2; C3 and C4 stay Not affected (before: set too)",
          response.status_code == 200
          and state(X) == {C1: "UPDATED", C2: "UPDATED", C3: "NOT_AFFECTED", C4: "NOT_AFFECTED"}, response.text[:300])
    entries = audits_since(audit_mark)
    item_entries = [e for e in entries if e[0] == "CLIENT_ITEM_STATUS"]
    check("Recent Changes: ONE CLIENT_ITEM_STATUS entry (advisory:client, Scheduled -> Updated, 2 CVEs), no "
          "per-CVE entries", len(item_entries) == 1 and item_entries[0][1] == f"{A1}:{X}"
          and '"old": "SCHEDULED"' in item_entries[0][2] and '"new": "UPDATED"' in item_entries[0][2]
          and '"cve_count": 2' in item_entries[0][2] and not any(e[0] == "CLIENT_CVE_TRACKING" for e in entries),
          str(entries))
    check("...the history: each CVE", history_since(history_mark) == [C1, C2], str(history_since(history_mark)))
    per_cve(Y, C1, {"status": "REVIEWING"})
    # C2 Updated, the others Reviewing: the CVEs that change had different statuses.
    sql("UPDATE client_cve_tracking SET status = 'UPDATED' WHERE client_id = :y AND advisory_id = :a "
        "AND cve_id = (SELECT id FROM cves WHERE cve_id = :v)", y=Y, a=A1, v=C2)
    audit_mark = last_id("audit_logs")
    item(Y, "SCHEDULED")
    entry = audits_since(audit_mark)
    check("CVEs with different statuses before: 'MIXED' in the entry", len(entry) == 1
          and '"old": "MIXED"' in entry[0][2] and '"cve_count": 4' in entry[0][2], str(entry))
    response = item(N, "REVIEWING")
    check("every CVE Not affected: 400, nothing changed", response.status_code == 400
          and set(state(N).values()) == {"NOT_AFFECTED"}, response.text[:200])

    # ------------------------------------------------------------------
    print("Dashboard")
    from dashboard.components.schedule_dialog import schedule_dialog
    from dashboard.states.activity import ActivityState
    from dashboard.states.advisory_detail import AdvisoryDetailState
    import inspect

    activity = ActivityState(_reflex_internal_init=True)
    line = activity._change_summary({"action": "UPDATE", "entity_type": "CLIENT_ITEM_STATUS", "entity_id": f"{A1}:{X}",
                                     "changes": {"status": {"old": "SCHEDULED", "new": "UPDATED"}, "cve_count": 2}})
    mixed = activity._change_summary({"action": "UPDATE", "entity_type": "CLIENT_ITEM_STATUS",
                                      "entity_id": f"{A1}:{X}",
                                      "changes": {"status": {"old": "MIXED", "new": "SCHEDULED"}, "cve_count": 3}})
    per = activity._change_summary({"action": "UPDATE", "entity_type": "CLIENT_CVE_TRACKING",
                                    "entity_id": f"{X}:{A1}:{C1}",
                                    "changes": {"status": {"old": "REVIEWING", "new": "SCHEDULED"}, "cve_count": 2}})
    check("Recent Changes lines: one per change, with the CVE count",
          line == "Status: Scheduled → Updated · 2 CVEs of the advisory"
          and mixed == "Status: mixed → Scheduled · 3 CVEs of the advisory"
          and per.endswith("· 2 CVEs of the advisory") and per.startswith("Status: "), f"{line} | {mixed} | {per}")
    check("...labelled with the advisory and client, linked to the advisory",
          activity._item_label("CLIENT_ITEM_STATUS", f"{A1}:{X}", {}, {str(X): "Fake X"}) == f"Advisory {A1} · Fake X"
          and activity._item_href("CLIENT_ITEM_STATUS", f"{A1}:{X}") == f"/advisories/{A1}")
    source = inspect.getsource(AdvisoryDetailState.update_client_cve_status.fn)
    check("advisory page: the shared status change, then every row reloaded", "send_status_change" in source
          and "load_advisory" in source)
    check("scheduling dialog: no 'Set all affected' choice any more",
          "Set all affected" not in str(schedule_dialog().render()))

    raw.dispose()
    engine.dispose()
    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
