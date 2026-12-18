"""
One-time backfill of the Not applicable -> Not affected rule (migration
e7b2c9d4f6a1, app/scripts/not_applicable_backfill.py).

- migration: counts only; down (empty) and up again; downgrade refused
  while backfilled rows exist
- --dry-run: counts per group (analyst / cleanup / auto-closed), history
  rows; nothing changed
- real run: analyst-closed -> by that analyst at the time of the Not
  applicable, history by the analyst; no history row -> who unknown,
  "system: Not applicable backfill"; cleanup -> nobody at bulk_closed_at,
  history "system: go-live cleanup"; auto-closed and other statuses
  untouched; clients with work and hand-set rows untouched; no audit
  entries; re-run changes nothing
- advisory page: the cleanup's rows show "by system (go-live cleanup)"
- an analyst's status change reverts; the cleanup's reopen on a vendor
  update reverts (history "system")
- --undo: only backfilled rows nobody changed since; the live rule's
  marks stay

Throwaway PostgreSQL instance (started and stopped by the test), fake
data only.

    .venv/bin/python tests/test_not_applicable_backfill.py
"""

import io
import os
import subprocess
import sys
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "d4f1a7c3e9b2"
PASSWORD = "correct horse battery staple 42"
ANALYST = "Fake Analyst"


def main() -> int:
    tmp = temp_dir("na-backfill-")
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
    check("upgrade: counts only", code == 0 and "not_affected_backfill added (0 rows, none marked); "
          "cleanup reopen reverts marks" in output, output[-600:])
    code, output = alembic("downgrade", BEFORE)
    check("downgrade (empty)", code == 0 and "(0 backfilled rows)" in output, output[-600:])
    check("... and up again", alembic("upgrade", "head")[0] == 0)

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.db.models import CVE, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientVendor, Vendor
    from app.db.session import SessionLocal
    from app.scripts import not_applicable_backfill as backfill
    from app.services.advisory_tracking import set_advisory_status
    from app.services.auth import create_user
    from app.services.workflow_history import set_actor, system_actor

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    cleanup_at = now - timedelta(days=20)

    with SessionLocal() as db:
        analyst = create_user(db, username=ANALYST, password=PASSWORD)
        vendor, lonely = Vendor(name="Fake BF Vendor"), Vendor(name="Fake No Clients")
        db.add_all([vendor, lonely])
        db.flush()
        adv, cve = {}, {}
        for name, v, labels in (("AN1", vendor, ("X", "Y")), ("AN2", vendor, ("Z",)), ("CL", vendor, ("P",)),
                                ("AC", lonely, ("Q",)), ("NW", vendor, ("R",)), ("LIVE", vendor, ("S",))):
            a = Advisory(vendor_id=v.id, advisory_id=f"BF-{name}", title=f"BF {name}", cvss=5.0, severity="Medium",
                         published_at=now - timedelta(days=30), updated_at=now - timedelta(days=30),
                         source_url=f"https://example.com/{name}", source_type="html", collected_at=now)
            db.add(a)
            db.flush()
            adv[name] = a.id
            for label in labels:
                c = CVE(cve_id=f"CVE-2026-6{len(cve):04d}")
                db.add(c)
                db.flush()
                cve[label] = (c.id, c.cve_id)
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=c.id))
        clients = {}
        for name in ("C1", "C2", "C3"):
            client = Client(name=f"Fake {name}")
            db.add(client)
            db.flush()
            db.add(ClientVendor(client_id=client.id, vendor_id=vendor.id, analysis_enabled=True,
                                remediation_enabled=True))
            clients[name] = client.id
        db.commit()
        analyst_id = analyst.id

    from app.main import app
    an = TestClient(app)
    assert an.post("/api/auth/login", data={"username": ANALYST, "password": PASSWORD},
                   follow_redirects=False).status_code == 303

    def track(client: str, advisory: str, label: str, **body):
        r = an.put(f"/api/clients/{clients[client]}/cves/{cve[label][1]}/tracking",
                   json={"advisory_id": adv[advisory], **body})
        assert r.status_code == 200, r.text

    # Work / hand rows before the closes: C2 Affected on AN1 X; C3 Not
    # affected by hand on AN1 Y.
    track("C2", "AN1", "X", is_affected=True)
    track("C3", "AN1", "Y", not_affected=True)

    # The closes as they happened before the rule existed (no marks).
    with SessionLocal() as db:
        set_actor(db, user_id=analyst_id, name=ANALYST)
        set_advisory_status(db, advisory_id=adv["AN1"], status="NOT_APPLICABLE")
        db.commit()
    an1_closed_at = sql("SELECT max(changed_at) FROM workflow_history WHERE kind = 'advisory_status' "
                        "AND advisory_id = :a", a=adv["AN1"]).scalar()
    # AN2: Not applicable set in the database by hand (no person in the history).
    sql("INSERT INTO advisory_tracking (advisory_id, status, created_at, updated_at) "
        "VALUES (:a, 'NOT_APPLICABLE', now(), now())", a=adv["AN2"])
    with SessionLocal() as db:
        with system_actor(db):
            set_advisory_status(db, advisory_id=adv["CL"], status="NOT_APPLICABLE")
            set_advisory_status(db, advisory_id=adv["AC"], status="NOT_APPLICABLE")
        db.get(AdvisoryTracking, db.get(Advisory, adv["CL"]).tracking.id).bulk_closed_at = cleanup_at
        db.get(Advisory, adv["AC"]).tracking.auto_closed_at = now
        db.commit()

    def rows(advisory: str) -> dict:
        out = {}
        for client_id, cve_id, affected, status, na_at, by, auto, bf in sql(
                "SELECT client_id, cve_id, is_affected, status, not_affected_at, not_affected_by_id, "
                "auto_not_affected, not_affected_backfill FROM client_cve_tracking WHERE advisory_id = :a",
                a=adv[advisory]).all():
            c = next(k for k, v in clients.items() if v == client_id)
            state = status if affected else ("NOT_AFFECTED" if na_at else "NOT_CHECKED")
            out[c] = out.get(c, {}) | {next(k for k, v in cve.items() if v[0] == cve_id): (state, na_at, by, auto, bf)}
        return out

    def history_actors(mark: int) -> dict:
        return dict(sql("SELECT actor_name, count(*) FROM workflow_history WHERE kind = 'client_cve_status' "
                        "AND id > :m GROUP BY actor_name", m=mark).all())

    def marks() -> tuple[int, int, int]:
        return (sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar(),
                sql("SELECT count(*) FROM audit_logs").scalar(),
                sql("SELECT count(*) FROM client_cve_tracking").scalar())

    def script(*args: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = backfill.main(list(args))
        return code, out.getvalue()

    print("Dry run")
    before = marks()
    code, out = script("--dry-run")
    print("    " + out.strip().replace("\n", "\n    "))
    check("counts per group", code == 0
          and "analyst: advisories 2, who unknown 1, clients skipped (work) 1, advisories with rows to mark 2, "
              "clients 5, client + CVE rows 6" in out
          and "cleanup: advisories 1, who unknown 0, clients skipped (work) 0, advisories with rows to mark 1, "
              "clients 3, client + CVE rows 3" in out
          and "auto-closed: advisories 1" in out
          and "workflow history rows it would write: 9" in out, out)
    check("nothing changed", marks() == before, f"{before} -> {marks()}")

    print("Real run")
    hmark, audits, _ = marks()
    code, out = script()
    check("runs in batches", code == 0 and "batch 1: committed" in out, out)
    r = rows("AN1")
    check("AN1: C1 X, Y and C3 X marked, by the analyst at the time of the Not applicable",
          all(r[c][v] == ("NOT_AFFECTED", an1_closed_at, analyst_id, True, True)
              for c, v in (("C1", "X"), ("C1", "Y"), ("C3", "X"))), str(r))
    check("AN1: C2 (work) untouched, C3 Y (by hand) untouched",
          r["C2"] == {"X": ("REVIEWING", None, None, False, False)} and r["C3"]["Y"][3:] == (False, False), str(r))
    r = rows("CL")
    check("cleanup: all 3 clients marked by nobody, at the cleanup time",
          sorted(r) == ["C1", "C2", "C3"] and all(v["P"] == ("NOT_AFFECTED", cleanup_at, None, True, True)
                                                  for v in r.values()), str(r))
    check("AN2 (who unknown): marked by nobody", all(v["Z"][2] is None and v["Z"][3] for v in rows("AN2").values()))
    check("auto-closed and New advisories untouched", rows("AC") == {} and rows("NW") == {})
    actors = history_actors(hmark)
    check("history: 3 by the analyst, 3 'system: go-live cleanup', 3 'system: Not applicable backfill'",
          actors == {ANALYST: 3, "system: go-live cleanup": 3, "system: Not applicable backfill": 3}, str(actors))
    check("no audit entries (Recent Changes)", marks()[1] == audits)

    def shown_by(advisory: str) -> set:
        """Who the advisory page shows for its Not affected rows."""
        items = an.get(f"/api/advisories/{adv[advisory]}/clients").json()
        return {item["not_affected_by"] for item in items if item["not_affected"]}

    check("advisory page: cleanup rows 'by system (go-live cleanup)'",
          shown_by("CL") == {"system (go-live cleanup)"}, str(shown_by("CL")))
    check("... analyst rows by the analyst; who-unknown rows still unknown",
          shown_by("AN1") == {ANALYST} and shown_by("AN2") == {None}, f"{shown_by('AN1')} {shown_by('AN2')}")
    after = marks()
    code, out = script()
    check("re-run changes nothing", marks() == after and "client + CVE rows" not in out.split("analyst:")[1]
          .split("\n")[0], out)

    print("Reverts")
    an.put(f"/api/advisories/{adv['AN1']}/tracking", json={"status": "REVIEWING"})
    r = rows("AN1")
    check("analyst sets AN1 Reviewing: backfilled rows back to Not checked, hand row stays",
          r["C1"]["X"][0] == "NOT_CHECKED" and r["C3"]["X"][0] == "NOT_CHECKED"
          and r["C3"]["Y"][0] == "NOT_AFFECTED" and not r["C1"]["X"][4], str(r))
    hmark = marks()[0]
    sql("INSERT INTO advisory_events (advisory_id, event_type, detected_at, changes, visible_change) "
        "VALUES (:a, 'updated', now(), CAST('{}' AS JSON), true)", a=adv["CL"])
    check("vendor update reopens the cleanup advisory", sql(
        "SELECT status FROM advisory_tracking WHERE advisory_id = :a", a=adv["CL"]).scalar() == "NEW")
    check("... and its marks are reverted, recorded as 'system'",
          all(v["P"][0] == "NOT_CHECKED" and not v["P"][3] for v in rows("CL").values())
          and history_actors(hmark) == {"system": 3}, f"{rows('CL')} {history_actors(hmark)}")

    print("Undo")
    an.put(f"/api/advisories/{adv['LIVE']}/tracking", json={"status": "NOT_APPLICABLE"})  # the live rule
    track("C1", "AN2", "Z", not_affected=True)  # changed by hand since: kept
    code, out = script("--undo", "--dry-run")
    check("undo dry run: 2 rows (AN2 C2, C3)", "Would put back 2 client + CVE rows of 1 advisories" in out, out)
    code, out = script("--undo")
    r = rows("AN2")
    check("undo: AN2 C2, C3 back to Not checked; C1 (changed by hand) kept",
          r["C2"]["Z"][0] == "NOT_CHECKED" and r["C3"]["Z"][0] == "NOT_CHECKED"
          and r["C1"]["Z"][0] == "NOT_AFFECTED", str(r))
    check("... the live rule's marks stay", all(v["S"][3] and not v["S"][4] for v in rows("LIVE").values())
          and len(rows("LIVE")) == 3, str(rows("LIVE")))

    print("Migration with data")
    script()  # backfills AN2 again
    code, output = alembic("downgrade", BEFORE)
    check("downgrade refused while backfilled rows exist", code != 0 and "nothing changed" in output, output[-300:])

    print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'All checks passed.'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
