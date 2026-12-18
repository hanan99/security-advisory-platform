"""
Note per client + advisory + CVE ("Note" in the app; migrations
e4b7c2a9d5f1 and a6d3f8b2c5e7, app/services/version_notes.py,
dashboard states/version_note.py): one free-text note.

- migrations: e4b7c2a9d5f1 then a6d3f8b2c5e7 (drops product_id,
  current_version_enc and target_version_enc; counts only; the history
  trigger no longer reads them); a6d3f8b2c5e7 down and up again; the
  text only in note_enc; downgrade below e4b7c2a9d5f1 stops while notes
  exist (nothing changed)
- encryption: note_enc holds ciphertext, the API reads it back; no text
  in the app's log output
- roles: CVE users save / clear; Delivery and Control room read (GET
  200) but can't change (403)
- the API has no product / version fields any more (extra fields
  ignored)
- hover summary: the note's first 60 characters, "…" when longer
- only for a client marked Affected (400 otherwise); unticking Affected
  keeps the note but hides it on the pages; re-ticking shows it again
- per-CVE independence across advisories: CVE X in A2 and A3, one note
  each; changing / clearing one leaves the other
- popup on Affected: the dashboard opens it after marking Affected
  (advisory page, client page; item changes via newly_affected on My
  Workspace / Workflow)
- visible on all pages: advisory page, client page, Workflow, My
  Workspace (one entry per affected CVE)
- audit CLIENT_CVE_VERSION_NOTE: note_changed / cleared, never the text;
  workflow history kind version_note (ids only, SET / NULL)

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test), with fake data and throwaway keys only.

    .venv/bin/python tests/test_version_notes.py
"""

import io
import json
import logging
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "5f2d8b3e6a1c"
WITH_VERSIONS = "e4b7c2a9d5f1"
PASSWORD = "correct horse battery staple 42"
ANALYST, DELIVERY, ROOM = "Fake Analyst", "Fake Delivery", "Fake Room"
X, Y = "CVE-2026-60001", "CVE-2026-60002"
# Distinctive fake texts, looked for in the database, logs and audit.
NOTE = "Fake note: FAKECUR-8.0U2 to FAKETGT-8.0U3e, maintenance window Friday"
OTHER = "Fake other note for A2"
LONG = "Fake long note " + "x" * 100


def main() -> int:
    tmp = temp_dir("version-notes-")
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

    def alembic(*args: str, env: dict | None = None) -> tuple[int, str]:
        result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args], cwd=REPO,
                                env={**os.environ, **(env or {})}, capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr

    code, output = alembic("upgrade", BEFORE)
    if code != 0:
        print(output[-2000:])
        return 2

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, select, text

    from app.db.models import AuditLog, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientVendor, Vendor
    from app.db.session import SessionLocal
    from app.services.auth import create_user

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def columns() -> set[str]:
        return {r[0] for r in sql("SELECT column_name FROM information_schema.columns "
                                  "WHERE table_name = 'client_cve_version_notes'")}

    print("Migrations")
    code, output = alembic("upgrade", WITH_VERSIONS)
    check("e4b7c2a9d5f1: counts only", code == 0 and "client_cve_version_notes created (0 rows); history trigger "
          "added" in output, output[-800:])

    # ------------------------------------------------------------------
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username=ANALYST, password=PASSWORD)
        create_user(db, username=DELIVERY, password=PASSWORD, role="delivery")
        create_user(db, username=ROOM, password=PASSWORD, role="control_room")
        v2, v3 = Vendor(name="Vendor Two"), Vendor(name="Vendor Three")
        db.add_all([v2, v3])
        db.flush()
        cve = {ident: db.execute(text("INSERT INTO cves (cve_id) VALUES (:c) RETURNING id"),
                                 {"c": ident}).scalar_one() for ident in (X, Y)}

        def advisory(vendor, advisory_id, cves):
            a = Advisory(vendor_id=vendor.id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                         cvss=7.5, severity="High", published_at=now, updated_at=now,
                         source_url=f"https://example.com/{advisory_id}", source_type="html", collected_at=now)
            db.add(a)
            db.flush()
            for ident in cves:
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cve[ident]))
            # SQL, not the model: the schema here is older than the model.
            db.execute(text("INSERT INTO advisory_tracking (advisory_id, status, created_at, updated_at) "
                            "VALUES (:a, 'APPLICABLE', now(), now())"), {"a": a.id})
            return a

        a3 = advisory(v3, "V3-1", [X, Y])
        a2 = advisory(v2, "V2-1", [X])
        k1 = Client(name="Fake Client One")
        db.add(k1)
        db.flush()
        db.add_all([ClientVendor(client_id=k1.id, vendor_id=v2.id), ClientVendor(client_id=k1.id, vendor_id=v3.id)])
        product_id = db.execute(text("INSERT INTO products (vendor_id, name) VALUES (:v, 'Fake Product') "
                                     "RETURNING id"), {"v": v3.id}).scalar_one()
        db.commit()
        A2, A3, K1 = a2.id, a3.id, k1.id
        analyst_id = db.scalar(text("SELECT id FROM users WHERE username = :u"), {"u": ANALYST})

    # A row as e4b7c2a9d5f1 left it: product and versions, no note text
    # (placeholders: the migration only counts them).
    sql("INSERT INTO client_cve_version_notes (client_id, advisory_id, cve_id, product_id, current_version_enc, "
        "target_version_enc, created_at, updated_at) VALUES (:k, :a, :c, :p, 'x', 'y', now(), now())",
        k=K1, a=A3, c=cve[Y], p=product_id)
    code, output = alembic("upgrade", "head")
    check("a6d3f8b2c5e7: counts only", code == 0 and "client_cve_version_notes: 1 rows; product / current / target "
          "version dropped from 1 of them; 1 with no note text" in output, output[-800:])
    check("columns dropped, note_enc kept", "note_enc" in columns()
          and not {"product_id", "current_version_enc", "target_version_enc", "note"} & columns(), str(columns()))
    code, output = alembic("downgrade", WITH_VERSIONS)
    check("a6d3f8b2c5e7 down: columns back, empty", code == 0 and {"product_id", "current_version_enc",
          "target_version_enc"} <= columns() and sql("SELECT count(*) FROM client_cve_version_notes "
                                                    "WHERE product_id IS NOT NULL").scalar() == 0, output[-400:])
    check("... and up again", alembic("upgrade", "head")[0] == 0 and "product_id" not in columns())
    sql("DELETE FROM client_cve_version_notes")
    history_mark = sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar()

    # The app's log output, to look for the texts afterwards.
    log_buffer = io.StringIO()
    handler = logging.StreamHandler(log_buffer)
    handler.setLevel(logging.DEBUG)
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.DEBUG)

    from app.main import app

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, delivery, room = login(ANALYST), login(DELIVERY), login(ROOM)

    def path(ident, client_id=K1):
        return f"/api/clients/{client_id}/cves/{ident}/version-note"

    def get(session, advisory_id, ident):
        return session.get(path(ident), params={"advisory_id": advisory_id})

    def put(session, advisory_id, ident, **body):
        return session.put(path(ident), json={"advisory_id": advisory_id, **body})

    def affected(advisory_id, ident, value=True):
        response = analyst.put(f"/api/clients/{K1}/cves/{ident}/tracking",
                               json={"advisory_id": advisory_id, "is_affected": value})
        assert response.status_code == 200, response.text

    def stored():
        return sql("SELECT advisory_id, cve_id, note_enc FROM client_cve_version_notes "
                   "ORDER BY advisory_id, cve_id").all()

    # ------------------------------------------------------------------
    print("Empty, and only while Affected")
    response = get(analyst, A3, X)
    data = response.json()
    check("GET with no note: 200, empty", response.status_code == 200 and data["exists"] is False
          and data["note"] == "" and data["is_affected"] is False, response.text)
    check("no product / version fields", not {"products", "product_id", "current_version", "target_version"}
          & set(data), str(sorted(data)))
    response = put(analyst, A3, X, note=NOTE)
    check("not Affected yet: 400, nothing saved", response.status_code == 400 and not stored(), response.text)

    affected(A3, X)
    print("Roles")
    for name, session in (("Delivery", delivery), ("Control room", room)):
        check(f"{name}: PUT 403", put(session, A3, X, note=NOTE).status_code == 403)
        check(f"{name}: DELETE 403", session.delete(path(X), params={"advisory_id": A3}).status_code == 403)
    check("... nothing saved", not stored())

    print("Save")
    response = put(analyst, A3, X, note=NOTE, product_id=1, current_version="ignored")
    data = response.json()
    check("CVE user: 200, read back, who", response.status_code == 200 and data["exists"]
          and data["note"] == NOTE and data["updated_by"] == ANALYST and data["updated_at"], response.text)
    check("old fields ignored", "product_id" not in data and "current_version" not in data)
    check("summary: first 60 characters + …", data["summary"] == NOTE[:60].rstrip() + "…", data["summary"])
    for name, session in (("Delivery", delivery), ("Control room", room)):
        response = get(session, A3, X)
        check(f"{name}: reads it", response.status_code == 200 and response.json()["note"] == NOTE)

    print("Encryption")
    row = stored()[0]
    check("stored: ciphertext only", row[2] and NOTE not in row[2] and "FAKE" not in row[2], str(row[2])[:80])
    dump = " ".join(str(v) for r in sql("SELECT * FROM client_cve_version_notes") for v in r)
    check("no plain text anywhere in the row", "FAKECUR" not in dump and "Friday" not in dump)

    print("Refused")
    check("too long: 400", put(analyst, A3, X, note="x" * 2001).status_code == 400)
    check("CVE not in the advisory: 404", get(analyst, A2, Y).status_code == 404
          and put(analyst, A2, Y, note="x").status_code == 404)
    check("no advisory_id: 422", analyst.put(path(X), json={"note": "x"}).status_code == 422)
    check("... unchanged", get(analyst, A3, X).json()["note"] == NOTE)

    print("Per CVE, per advisory")
    affected(A2, X)
    response = put(analyst, A2, X, note=OTHER)
    check("X in A2: own note, short summary = the note", response.status_code == 200
          and response.json()["summary"] == OTHER, response.text)
    check("X in A3 unchanged", get(analyst, A3, X).json()["note"] == NOTE)
    check("Y in A3: none", get(analyst, A3, Y).json()["exists"] is False)
    put(analyst, A3, X, note=LONG)
    check("change in A3: A2 untouched", get(analyst, A2, X).json()["note"] == OTHER
          and get(analyst, A3, X).json()["note"] == LONG)
    check("clear A2", analyst.delete(path(X), params={"advisory_id": A2}).status_code == 204
          and get(analyst, A2, X).json()["exists"] is False and get(analyst, A3, X).json()["exists"] is True)
    check("an empty note clears too", put(analyst, A2, X, note=OTHER).status_code == 200
          and put(analyst, A2, X, note="  ").json()["exists"] is False)

    print("Visible on all pages")

    def advisory_page(advisory_id):
        return {(r["client_id"], r["cve_id"]): r["version_note"]
                for r in analyst.get(f"/api/advisories/{advisory_id}/clients").json()}

    def client_page():
        return {(i["advisory_db_id"], i["cve_id"]): i["version_note"]
                for i in analyst.get(f"/api/clients/{K1}/cves", params={"limit": 50}).json()["items"]}

    def workflow(session=analyst, route="/api/workflow/"):
        items = session.get(route, params={"limit": 50, "client_id": K1}).json()["items"]
        return {i["advisory_id"]: {n["cve_id"]: n["summary"] for n in i["version_notes"]} for i in items}

    summary_x = LONG[:60].rstrip() + "…"
    check("advisory page", advisory_page(A3) == {(K1, X): summary_x, (K1, Y): ""}, str(advisory_page(A3)))
    check("client page", client_page()[(A3, X)] == summary_x and client_page()[(A2, X)] == "", str(client_page()))
    check("Workflow: one entry per affected CVE", workflow()[A3] == {X: summary_x} and workflow()[A2] == {X: ""},
          str(workflow()))
    check("Delivery sees it on the Workflow page", workflow(delivery)[A3] == {X: summary_x})
    assign = analyst.put(f"/api/assignments/{A3}/{K1}/review", json={"assignee_id": analyst_id})
    mine = workflow(route="/api/workflow/mine")
    check("My Workspace", assign.status_code in (200, 204) and mine.get(A3) == {X: summary_x}, f"{assign.text} {mine}")

    print("Affected unticked: kept, hidden; re-ticked: shown")
    affected(A3, X, False)
    check("hidden on the advisory page", advisory_page(A3)[(K1, X)] == "")
    check("hidden on the client page", client_page()[(A3, X)] == "")
    check("no Workflow entry", X not in workflow().get(A3, {}))
    check("kept in the database", len([r for r in stored() if r[0] == A3]) == 1)
    check("GET still reads it (not Affected)", get(analyst, A3, X).json()["is_affected"] is False
          and get(analyst, A3, X).json()["note"] == LONG)
    check("can't save while not Affected", put(analyst, A3, X, note="changed").status_code == 400)
    affected(A3, X)
    check("shown again", advisory_page(A3)[(K1, X)] == summary_x)

    print("Item change: newly affected CVEs (popup on My Workspace / Workflow)")
    response = analyst.put(f"/api/workflow/{A3}/{K1}/status", json={"status": "REVIEWING"})
    check("Y newly affected", response.status_code == 200 and response.json()["newly_affected"] == [Y],
          response.text)
    response = analyst.put(f"/api/workflow/{A3}/{K1}/status", json={"status": "REVIEWING"})
    check("again: none", response.json()["newly_affected"] == [])

    print("Audit and history")
    with SessionLocal() as db:
        entries = db.scalars(select(AuditLog).where(AuditLog.entity_type == "CLIENT_CVE_VERSION_NOTE")
                             .order_by(AuditLog.id)).all()
        audit = [(e.action, e.entity_id, e.changes) for e in entries]
    check("audit: create, create, update, delete, create, delete", [(a[0], a[1]) for a in audit] == [
        ("CREATE", f"{K1}:{A3}:{X}"), ("CREATE", f"{K1}:{A2}:{X}"), ("UPDATE", f"{K1}:{A3}:{X}"),
        ("DELETE", f"{K1}:{A2}:{X}"), ("CREATE", f"{K1}:{A2}:{X}"), ("DELETE", f"{K1}:{A2}:{X}")], str(audit))
    check("audit: only that it changed / was cleared", [a[2] for a in audit] == [
        {"note_changed": True}, {"note_changed": True}, {"note_changed": True}, {"cleared": True},
        {"note_changed": True}, {"cleared": True}], str(audit))
    check("audit: never the text", all(t not in json.dumps(audit) for t in ("FAKECUR", "Friday", OTHER, "x" * 20)))
    history = sql("SELECT advisory_id, client_id, cve_id, old_status, new_status, actor_name FROM workflow_history "
                  "WHERE kind = 'version_note' AND id > :m ORDER BY id", m=history_mark).all()
    check("history: set, set, changed, cleared, set, cleared", [(h[0], h[3], h[4]) for h in history] == [
        (A3, None, "SET"), (A2, None, "SET"), (A3, "SET", "SET"), (A2, "SET", None), (A2, None, "SET"),
        (A2, "SET", None)], str(history))
    check("history: ids and who", all(h[1] == K1 and h[2] == cve[X] and h[5] == ANALYST for h in history))
    check("saving the same note again: no history, no audit", put(analyst, A3, X, note=LONG).status_code == 200
          and sql("SELECT count(*) FROM workflow_history WHERE kind = 'version_note' AND id > :m",
                  m=history_mark).scalar() == len(history)
          and sql("SELECT count(*) FROM audit_logs WHERE entity_type = 'CLIENT_CVE_VERSION_NOTE'").scalar()
          == len(audit))

    logging.getLogger().removeHandler(handler)
    logs = log_buffer.getvalue()
    check("no text in the log output", all(t not in logs for t in ("FAKECUR", "Friday", OTHER)))

    print("Dashboard: popup after Affected")
    check_dashboard(check)

    print("Downgrade")
    code, output = alembic("downgrade", BEFORE)
    # The later migrations may already be undone (one transaction per
    # migration), or none of them; the notes stay either way.
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    script = ScriptDirectory.from_config(Config(str(REPO / "alembic.ini")))
    between = {rev.revision for rev in script.iterate_revisions("head", WITH_VERSIONS)}
    check("stops while notes exist, notes kept", code != 0 and "cannot be rebuilt" in output
          and sql("SELECT version_num FROM alembic_version").scalar() in between
          and sql("SELECT count(*) FROM client_cve_version_notes").scalar() == 1, output[-400:])
    code, output = alembic("downgrade", BEFORE, env={"VERSION_NOTES_DROP": "yes"})
    check("with VERSION_NOTES_DROP=yes: counts only", code == 0 and "1 notes removed" in output
          and "Fake" not in output, output[-400:])
    check("upgrade again", alembic("upgrade", "head")[0] == 0)

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def check_dashboard(check) -> None:
    """The dashboard side, without a browser: the pages open the popup
    after marking Affected, and a status change opens it for each CVE it
    marked Affected, from every page that changes a status (Calendar
    included) and from either route."""
    import ast
    import httpx

    dashboard = REPO / "dashboard/dashboard"

    def calls_open_after_affected(file: str, function: str) -> bool:
        tree = ast.parse((dashboard / file).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.AsyncFunctionDef) and node.name == function:
                return "VersionNoteState.open_after_affected" in ast.unparse(node)
        return False

    check("advisory page: after Affected", calls_open_after_affected("states/advisory_detail.py",
                                                                      "update_client_affected"))
    check("client page: after Affected", calls_open_after_affected("states/client_detail.py",
                                                                    "update_client_cve_affected"))
    for page in ("advisory_detail_page.py", "client_detail_page.py", "workflow_page.py", "workspace_page.py"):
        source = (dashboard / "pages" / page).read_text()
        check(f"{page}: icon and popup", "version_note_dialog()" in source
              and any(f in source for f in ("version_note_icon(", "cve_note_list(")))
    popup = (dashboard / "components/version_note.py").read_text() + (dashboard / "states/version_note.py").read_text()
    check("popup: the note only, called Note", 'rx.dialog.title("Note")' in popup and all(
        word not in popup for word in ("product", "current_version", "target_version", "suggestion")))

    sys.path.insert(0, str(REPO / "dashboard"))
    try:
        from dashboard.states.version_note import after_item_change
    except ImportError as exc:  # the dashboard's Reflex isn't installed here
        print(f"  (skipped after_item_change: {exc})")
        return

    def response(body):
        return httpx.Response(200, json=body)

    events = after_item_change("/api/workflow/7/9/status", response({"newly_affected": [X, Y]}), "workspace")
    check("item change: popup for each newly affected CVE", len(events) == 1
          and "open_after_affected" in str(events[0]) and X in str(events[0]), str(events))
    check("nothing newly affected: no popup",
          after_item_change("/api/workflow/7/9/status", response({"newly_affected": []}), "workflow") == [])
    calendar_events = after_item_change("/api/workflow/7/9/status", response({"newly_affected": [X]}), "calendar")
    check("calendar: popup too (same procedure everywhere)", len(calendar_events) == 1
          and "open_after_affected" in str(calendar_events[0]) and X in str(calendar_events[0]), str(calendar_events))
    check("calendar page: has the popup",
          "version_note_dialog()" in (dashboard / "pages/calendar_page.py").read_text())
    cve_events = after_item_change("/api/clients/9/cves/" + X + "/tracking", response({"newly_affected": [X]}),
                                   "advisory", {"advisory_id": 7})
    check("per-CVE route: popup, advisory from the request", len(cve_events) == 1
          and X in str(cve_events[0]), str(cve_events))
    check("page without the popup: none",
          after_item_change("/api/workflow/7/9/status", response({"newly_affected": [X]}), "reports") == [])
    check("other path: none",
          after_item_change("/api/advisories/7", response({"newly_affected": [X]}), "workflow") == [])


if __name__ == "__main__":
    raise SystemExit(main())
