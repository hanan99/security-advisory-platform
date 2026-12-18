"""
Advisories page: bulk workflow status change (migrations a8c4e2f6b1d9 and
b5e1d8a3c7f2, app/services/advisory_bulk_status.py,
app/api/advisory_tracking.py).

- migration: counts only; down (empty) and up again; downgrade refused
  while bulk actions exist; workflow history unchanged (no reason)
- selecting: the rows given, or every advisory matching the search (the
  count is the list's total for the same filters, all pages)
- skip rules: with New / Not applicable as target, advisories with client
  work (client status decision, assignment, recorded time, note, planned
  date) are skipped and counted; a client row back to Not checked isn't
  work; Reviewing / Applicable change them; already at the target: left
- an unknown status refused; limit (422, nothing changed)
- Completed (since b5e1d8a3c7f2), like a single change: client work not
  skipped, one history row each, ONE audit entry, not reopened by the
  completion rules; undo sets back the previous statuses; the downgrade
  of b5e1d8a3c7f2 is refused while a Completed action exists
- roles: Delivery and Control room get 403 on apply and undo
- records: one workflow_history row per changed advisory (who, old ->
  new); ONE audit entry per action, shown under the "Advisory
  workflow" filter; an analyst decision (bulk_closed_at cleared)
- undo: by the author only, once, within the window; sets back, skips
  advisories changed since; recorded the same way

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test), with fake data only.

    .venv/bin/python tests/test_bulk_advisory_status.py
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
BEFORE = "1c4e7a9b3d2f"
PASSWORD = "correct horse battery staple 42"
ANALYST, OTHER, DELIVERY, ROOM = "Fake Analyst", "Fake Other", "Fake Delivery", "Fake Room"


def main() -> int:
    tmp = temp_dir("bulk-status-")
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
    check("upgrade: counts only", code == 0 and "advisory_bulk_action_items created (0 advisory_tracking rows, "
          "none changed)" in output, output[-800:])
    code, output = alembic("downgrade", BEFORE)
    check("downgrade (empty)", code == 0 and "0 bulk action(s) dropped" in output, output[-800:])
    check("... and up again", alembic("upgrade", "head")[0] == 0)

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientAssignment, ClientCVETracking,
        ClientCVEVersionNote, ClientItemTime, ClientVendor, PatchSchedule, Vendor,
    )
    from app.db.session import SessionLocal
    from app.services import advisory_bulk_status as bulk
    from app.services.auth import create_user

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc).replace(microsecond=0)

    # 25 "Bulk test" advisories of one vendor (BK-01 .. BK-25), plus 3
    # others that never match the search.
    with SessionLocal() as db:
        analyst = create_user(db, username=ANALYST, password=PASSWORD)
        create_user(db, username=OTHER, password=PASSWORD)
        create_user(db, username=DELIVERY, password=PASSWORD, role="delivery")
        create_user(db, username=ROOM, password=PASSWORD, role="control_room")
        vendor, other_vendor = Vendor(name="Fake Bulk Vendor"), Vendor(name="Fake Other Vendor")
        db.add_all([vendor, other_vendor])
        db.flush()
        ids: dict[str, int] = {}
        cves: dict[str, int] = {}
        for n in range(1, 29):
            name = f"BK-{n:02d}" if n <= 25 else f"OT-{n:02d}"
            a = Advisory(vendor_id=(vendor if n <= 25 else other_vendor).id, advisory_id=name,
                         title=f"{'Bulk test' if n <= 25 else 'Unrelated'} {name}", cvss=7.5, severity="High",
                         published_at=now - timedelta(days=n), updated_at=now - timedelta(days=n),
                         source_url=f"https://example.com/{name}", source_type="html", collected_at=now)
            cve = CVE(cve_id=f"CVE-2026-8{n:04d}")
            db.add_all([a, cve])
            db.flush()
            db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cve.id))
            ids[name], cves[name] = a.id, cve.id
        client = Client(name="Fake Bulk Client")
        db.add(client)
        db.flush()
        db.add(ClientVendor(client_id=client.id, vendor_id=vendor.id, analysis_enabled=True,
                            remediation_enabled=True))
        # Client work on BK-01 .. BK-06; BK-07 a row back to Not checked.
        db.add(ClientCVETracking(client_id=client.id, advisory_id=ids["BK-01"], cve_id=cves["BK-01"],
                                 is_affected=True, status="REVIEWING"))
        db.add(ClientAssignment(advisory_id=ids["BK-02"], client_id=client.id, stage="review",
                                assignee_id=analyst.id, assigned_at=now))
        db.add(ClientItemTime(advisory_id=ids["BK-03"], minutes=0, recorded_by_name=ANALYST, recorded_at=now))
        note = ClientCVEVersionNote(client_id=client.id, advisory_id=ids["BK-04"], cve_id=cves["BK-04"])
        db.add(note)
        db.add(PatchSchedule(advisory_id=ids["BK-05"], client_id=client.id, starts_at=now + timedelta(days=2),
                             set_at=now))
        db.add(ClientCVETracking(client_id=client.id, advisory_id=ids["BK-06"], cve_id=cves["BK-06"],
                                 is_affected=False, not_affected_at=now))
        db.add(ClientCVETracking(client_id=client.id, advisory_id=ids["BK-07"], cve_id=cves["BK-07"],
                                 is_affected=False))
        # BK-10: closed by the go-live cleanup.
        db.add(AdvisoryTracking(advisory_id=ids["BK-10"], status="NOT_APPLICABLE", bulk_closed_at=now))
        db.commit()
        analyst_id, client_id = analyst.id, client.id

    from app.main import app

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst_c, other_c, delivery_c, room_c = login(ANALYST), login(OTHER), login(DELIVERY), login(ROOM)
    SEARCH = {"search": "Bulk test"}

    def statuses() -> dict[str, str]:
        rows = sql("SELECT a.advisory_id, COALESCE(t.status, 'NEW') FROM advisories a "
                   "LEFT JOIN advisory_tracking t ON t.advisory_id = a.id").all()
        return dict(rows)

    def history(mark: int) -> list:
        return sql("SELECT advisory_id, actor_user_id, actor_name, old_status, new_status "
                   "FROM workflow_history WHERE kind = 'advisory_status' AND id > :m ORDER BY id", m=mark).all()

    def marks() -> tuple[int, int]:
        return (sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar(),
                sql("SELECT COALESCE(max(id), 0) FROM audit_logs").scalar())

    def audits(mark: int) -> list:
        return sql("SELECT action, entity_type, username, changes FROM audit_logs WHERE id > :m ORDER BY id",
                   m=mark).all()

    def apply(params=None, **body):
        return analyst_c.post("/api/advisories/bulk-status", params=params or {}, json=body)

    print("Roles")
    page = analyst_c.get("/api/advisories/", params={**SEARCH, "limit": 10}).json()
    page_ids = [item["id"] for item in page["items"]]
    before = statuses()
    for label, session in (("Delivery", delivery_c), ("Control room", room_c)):
        codes = [
            session.post("/api/advisories/bulk-status", json={"status": "REVIEWING",
                                                             "advisory_ids": page_ids}).status_code,
            session.post("/api/advisories/bulk-status", params=SEARCH, json={"status": "REVIEWING",
                                                                            "all_matching": True}).status_code,
            session.post("/api/advisories/bulk-status/1/undo").status_code,
        ]
        check(f"{label}: 403 on apply (rows / all matching) and undo", codes == [403, 403, 403], str(codes))
    check("... nothing changed", statuses() == before)
    check("unknown status refused (422)", apply(status="RESOLVED", advisory_ids=page_ids).status_code == 422)

    print("Limit")
    bulk.BULK_LIMIT = 20
    r = apply(SEARCH, status="REVIEWING", all_matching=True)
    check("all matching over the limit: 422 with the exact count", r.status_code == 422
          and "25 advisories selected" in r.json()["detail"] and "Narrow the search" in r.json()["detail"], r.text)
    r = apply(status="REVIEWING", advisory_ids=list(ids.values()))
    check("rows over the limit: 422", r.status_code == 422, r.text)
    check("... nothing changed", statuses() == before)
    bulk.BULK_LIMIT = 2000

    print("Selecting: the page's rows")
    check("list: 25 match the search, 10 on the page", page["total"] == 25 and len(page_ids) == 10, str(page["total"]))
    hmark, amark = marks()
    r = apply(status="APPLICABLE", advisory_ids=page_ids).json()
    check("10 rows: 10 changed (Applicable: client work not skipped)",
          r["selected"] == 10 and r["changed"] == 10 and r["skipped"] == 0, str(r)[:300])
    check("... exactly those rows", sorted(row[0] for row in history(hmark)) == sorted(page_ids))
    undo = analyst_c.post(f"/api/advisories/bulk-status/{r['action_id']}/undo").json()
    check("... undone (BK-10 back to Not applicable, others to New)", undo["changed"] == 10
          and statuses() == before, str(undo))

    print("Selecting: all matching (with a date filter)")
    narrow = {**SEARCH, "published_from": (now - timedelta(days=12)).date().isoformat(),
              "published_to": (now - timedelta(days=8)).date().isoformat()}
    total = analyst_c.get("/api/advisories/", params={**narrow, "limit": 1}).json()["total"]
    r = apply(narrow, status="REVIEWING", all_matching=True).json()
    check("all matching: the list's total for the same filters", r["selected"] == total and 0 < total < 25
          and r["changed"] == total, f"{r.get('selected')} vs {total}")
    analyst_c.post(f"/api/advisories/bulk-status/{r['action_id']}/undo")
    check("... undone", statuses() == before)

    print("Apply: Not applicable to all matching (skip rules)")
    hmark, amark = marks()
    r = apply(SEARCH, status="NOT_APPLICABLE", all_matching=True)
    data = r.json()
    skipped = sorted(item["advisory_id"] for item in data["skipped_items"])
    check("25 selected: 18 changed, 6 with client work skipped (not BK-07), BK-10 unchanged",
          r.status_code == 200 and data["selected"] == 25 and data["changed"] == 18 and data["skipped"] == 6
          and data["unchanged"] == 1 and skipped == [f"BK-0{n}" for n in range(1, 7)], r.text[:500])
    check("undo offered", bool(data["action_id"] and data["undo_until"]))
    action_1 = data["action_id"]
    now_statuses = statuses()
    check("the 18 are Not applicable, skipped and other advisories untouched",
          all(now_statuses[f"BK-{n:02d}"] == "NOT_APPLICABLE" for n in range(7, 26))
          and all(now_statuses[f"BK-0{n}"] == "NEW" for n in range(1, 7))
          and all(now_statuses[f"OT-{n}"] == "NEW" for n in (26, 27, 28)), str(now_statuses))
    rows = history(hmark)
    check("one history row per changed advisory: who, old -> new, no reason", len(rows) == 18 and all(
        row[1] == analyst_id and row[2] == ANALYST and (row[3], row[4]) == ("NEW", "NOT_APPLICABLE")
        for row in rows), str(rows[:2]))
    entries = audits(amark)
    check("ONE audit entry for the action", len(entries) == 1 and entries[0][0] == "BULK_STATUS_CHANGE"
          and entries[0][1] == "ADVISORY_WORKFLOW_BULK" and entries[0][2] == ANALYST
          and entries[0][3]["count"] == 18 and entries[0][3]["skipped"] == 6
          and entries[0][3]["status"]["new"] == "NOT_APPLICABLE" and "reason" not in entries[0][3],
          str(entries)[:400])
    feed = analyst_c.get("/api/audit-logs/", params={"entity_type": "ADVISORY_WORKFLOW"}).json()
    items = feed.get("items", feed) if isinstance(feed, dict) else feed
    check("shown in Recent Changes under 'Advisory workflow'",
          any(item.get("entity_type") == "ADVISORY_WORKFLOW_BULK" for item in items), str(feed)[:300])

    print("Undo")
    check("someone else can't undo it (403)",
          other_c.post(f"/api/advisories/bulk-status/{action_1}/undo").status_code == 403)
    # Changed since: kept by the undo.
    analyst_c.put(f"/api/advisories/{ids['BK-20']}/tracking", json={"status": "REVIEWING"})
    hmark, amark = marks()
    r = analyst_c.post(f"/api/advisories/bulk-status/{action_1}/undo")
    data = r.json()
    check("undo: 17 set back, 1 changed since kept", r.status_code == 200 and data["changed"] == 17
          and data["skipped"] == 1, r.text[:300])
    now_statuses = statuses()
    check("... back to New; BK-20 stays Reviewing", all(
        now_statuses[f"BK-{n:02d}"] == "NEW" for n in range(7, 26) if n not in (10, 20))
        and now_statuses["BK-20"] == "REVIEWING" and now_statuses["BK-10"] == "NOT_APPLICABLE", str(now_statuses))
    rows = history(hmark)
    check("undo recorded: 17 history rows (who, Not applicable -> New)", len(rows) == 17 and all(
        row[2] == ANALYST and (row[3], row[4]) == ("NOT_APPLICABLE", "NEW") for row in rows), str(rows[:2]))
    entries = audits(amark)
    check("... and ONE audit entry", len(entries) == 1 and entries[0][0] == "BULK_STATUS_UNDO", str(entries)[:300])
    check("undo twice refused (409)", analyst_c.post(f"/api/advisories/bulk-status/{action_1}/undo").status_code == 409)

    print("Analyst decision, undo window")
    r = apply(status="REVIEWING", advisory_ids=[ids["BK-10"], ids["BK-01"], ids["BK-11"]]).json()
    check("Reviewing: advisories with client work change too", r["changed"] == 3 and r["skipped"] == 0, str(r))
    check("BK-10 no longer 'closed by the cleanup'",
          sql("SELECT bulk_closed_at FROM advisory_tracking WHERE advisory_id = :a", a=ids["BK-10"]).scalar() is None)
    action_2 = r["action_id"]
    # Client work added to BK-11 after the change.
    with SessionLocal() as db:
        db.add(ClientAssignment(advisory_id=ids["BK-11"], client_id=client_id, stage="review",
                                assignee_id=analyst_id, assigned_at=now))
        db.commit()
    undo = analyst_c.post(f"/api/advisories/bulk-status/{action_2}/undo").json()
    now_statuses = statuses()
    check("undo: BK-10 back to Not applicable, BK-01 back to New (its work was already there)",
          now_statuses["BK-10"] == "NOT_APPLICABLE" and now_statuses["BK-01"] == "NEW", str(now_statuses))
    check("... BK-11 got client work since: kept Reviewing", undo["changed"] == 2 and undo["skipped"] == 1
          and now_statuses["BK-11"] == "REVIEWING", str(undo))
    check("... BK-10 Not applicable now as an analyst decision (not bulk-closed)",
          sql("SELECT bulk_closed_at FROM advisory_tracking WHERE advisory_id = :a", a=ids["BK-10"]).scalar() is None)

    r = apply(status="APPLICABLE", advisory_ids=page_ids).json()
    sql("UPDATE advisory_bulk_actions SET created_at = now() - interval '11 minutes' WHERE id = :i", i=r["action_id"])
    check("undo after the window refused (409)",
          analyst_c.post(f"/api/advisories/bulk-status/{r['action_id']}/undo").status_code == 409)
    check("unknown action: 404", analyst_c.post("/api/advisories/bulk-status/99999/undo").status_code == 404)
    r = analyst_c.post("/api/advisories/bulk-status", json={"status": "APPLICABLE", "advisory_ids": page_ids}).json()
    check("nothing to change: no action, no undo", r["changed"] == 0 and r["action_id"] is None, str(r))

    print("Completed")
    chosen = [ids["BK-01"], ids["BK-12"], ids["BK-13"]]
    before = statuses()
    hmark, amark = marks()
    r = apply(status="COMPLETED", advisory_ids=chosen)
    data = r.json()
    check("Completed: 3 changed, the one with client work too (not guarded)",
          r.status_code == 200 and data["changed"] == 3 and data["skipped"] == 0, r.text[:300])
    now_statuses = statuses()
    check("... all three Completed, not reopened (BK-01's client isn't Updated)",
          all(now_statuses[name] == "COMPLETED" for name in ("BK-01", "BK-12", "BK-13")), str(now_statuses))
    rows = history(hmark)
    check("... one history row each by the analyst, -> Completed",
          len(rows) == 3 and all(row[2] == ANALYST and row[4] == "COMPLETED" for row in rows), str(rows))
    entries = audits(amark)
    check("... ONE audit entry, status Completed", len(entries) == 1 and entries[0][0] == "BULK_STATUS_CHANGE"
          and entries[0][3]["status"]["new"] == "COMPLETED" and entries[0][3]["count"] == 3, str(entries)[:300])
    completed_action = data["action_id"]
    undo = analyst_c.post(f"/api/advisories/bulk-status/{completed_action}/undo").json()
    check("undo: the previous statuses back", undo["changed"] == 3 and statuses() == before, str(undo))
    r = apply(status="COMPLETED", advisory_ids=chosen).json()
    check("Completed again (kept for the migration check)", r["changed"] == 3, str(r))

    print("Migration with data")
    # Later migrations (e.g. 9c4f1e7a2b8d) first, so the next step is
    # b5e1d8a3c7f2's own downgrade.
    code, output = alembic("downgrade", "b5e1d8a3c7f2")
    check("down to b5e1d8a3c7f2 (later migrations, no data)", code == 0, output[-400:])
    code, output = alembic("downgrade", "e7b2c9d4f6a1")
    check("b5e1d8a3c7f2 downgrade refused while a Completed action exists (nothing changed)",
          code != 0 and "set Completed: nothing changed" in output
          and sql("SELECT version_num FROM alembic_version").scalar() == "b5e1d8a3c7f2", output[-400:])
    code, output = alembic("downgrade", BEFORE)
    check("downgrade refused while bulk actions exist (nothing changed)", code != 0
          and ("cannot be rebuilt" in output or "set Completed" in output), output[-400:])
    check("... still at head", sql("SELECT version_num FROM alembic_version").scalar() != BEFORE)

    print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'All checks passed.'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
