"""
Advisory page: manual severity and "CVSS N/A" (migration 1c4e7a9b3d2f,
app/services/advisory_tracking.py, app/api/advisory_tracking.py).

- migration: counts only; down and up again; downgrade refused (nothing
  changed) while a manual severity / N/A exists
- manual severity wins over the vendor's rating, over the severity from
  the CVSS (Microsoft rule) and over a CVSS override; Clear restores
- CVSS override alone: the severity follows the CVSS as before
- CVSS N/A: shows N/A (cvss None, cvss_na), severity = manual, else the
  vendor's own rating (MSRC for Microsoft), else "None"; Clear restores
  the collected score
- a collector run (save_advisory_record with a new CVSS / severity)
  overwrites neither
- N/A excluded from Min CVSS 7 and the Priority queue, last when sorted
  by CVSS (both directions); severity filter uses the manual severity
- PDF export shows "N/A"
- roles: CVE user sets / clears; Delivery and Control room get 403,
  nothing changes
- audit log old -> new (no client data); workflow history kinds
  advisory_cvss / advisory_severity with the user's name
- no advisory event, updated_at unchanged: not a vendor update

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test), with fake data only.

    .venv/bin/python tests/test_manual_severity.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_advisory_export_pdf import pdf_text  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
BEFORE = "f3b8d2a6c9e1"
PASSWORD = "correct horse battery staple 42"
ANALYST, DELIVERY, ROOM = "Fake Analyst", "Fake Delivery", "Fake Room"


def main() -> int:
    tmp = temp_dir("manual-severity-")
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
    check("upgrade: counts only", code == 0 and "cvss_na and manual_severity added (0 rows, 0 with a CVSS "
          "override); history trigger added" in output, output[-800:])
    code, output = alembic("downgrade", BEFORE)
    check("downgrade (empty)", code == 0 and "0 CVSS N/A and 0 manual severities dropped" in output, output[-800:])
    check("... and up again", alembic("upgrade", "head")[0] == 0)

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, func, select, text

    from app.collectors.microsoft import MicrosoftCollector
    from app.db.models import Advisory, AdvisoryEvent, AuditLog, MonitoredProduct, Product
    from app.db.session import SessionLocal
    from app.models.advisory import AdvisoryRecord, ProductImpact
    from app.services.advisory_persistence import save_advisory_record
    from app.services.auth import create_user

    raw = create_engine(url)

    def sql(statement: str, **params):
        with raw.begin() as c:
            return c.execute(text(statement), params)

    now = datetime.now(timezone.utc).replace(microsecond=0)

    def record(advisory_id: str, cvss, severity, vendor="Fake Vendor", products=("Fake Product",)):
        return AdvisoryRecord(
            vendor=vendor, advisory_id=advisory_id, title=f"Title {advisory_id}", cvss=cvss, severity=severity,
            products=[ProductImpact(name=name) for name in products],
            published_at=now - timedelta(days=3), updated_at=now - timedelta(days=3),
            source_url=f"https://example.com/{advisory_id}", source_type="html", collected_at=now,
            # A vendor with its own word (kept since the one severity rule,
            # 2026-11-13; ours is the band of the score).
            source_data={"vendor_severity": severity},
        )

    ms = MicrosoftCollector()
    ms_entry = {"cveNumber": "CVE-2026-99301", "cveTitle": "Fake MS", "severity": "Important",
                "impact": "Denial of Service", "baseScore": "5.5", "releaseDate": "2026-10-14T07:00:00Z",
                "tag": "Microsoft Windows"}

    with SessionLocal() as db:
        create_user(db, username=ANALYST, password=PASSWORD)
        create_user(db, username=DELIVERY, password=PASSWORD, role="delivery")
        create_user(db, username=ROOM, password=PASSWORD, role="control_room")
        ids = {}
        for rec in (record("FV-HIGH", 9.8, "Critical"), record("FV-MID", 5.0, "Medium"),
                    record("FV-NA", 9.0, "High"), record("FV-LOW", 2.0, "Low"),
                    ms._build_record("CVE-2026-99301", ms_entry, [], now)):
            ids[rec.advisory_id] = save_advisory_record(db, rec).id
        db.flush()
        for product in db.scalars(select(Product)).all():
            db.add(MonitoredProduct(product_id=product.id, enabled=True))
        db.commit()
    HIGH, MID, NA, LOW, MS = (ids[k] for k in ("FV-HIGH", "FV-MID", "FV-NA", "FV-LOW", "CVE-2026-99301"))

    def events() -> int:
        return sql("SELECT count(*) FROM advisory_events").scalar()

    def updated_ats() -> list:
        return sql("SELECT id, updated_at FROM advisories ORDER BY id").all()

    events_before, dates_before = events(), updated_ats()
    history_mark = sql("SELECT COALESCE(max(id), 0) FROM workflow_history").scalar()
    audit_mark = sql("SELECT COALESCE(max(id), 0) FROM audit_logs").scalar()

    from app.main import app

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, delivery, room = login(ANALYST), login(DELIVERY), login(ROOM)

    def detail(advisory_id: int) -> dict:
        response = analyst.get(f"/api/advisories/{advisory_id}")
        assert response.status_code == 200, response.text
        return response.json()

    def ok(response) -> bool:
        return response.status_code == 200

    print("Manual severity")
    check("Microsoft 5.5 / Important: Medium from the CVSS", detail(MS)["severity"] == "Medium")
    check("set Critical on the Microsoft one",
          ok(analyst.put(f"/api/advisories/{MS}/manual-severity", json={"severity": "Critical"})))
    d = detail(MS)
    check("wins over the CVSS rule; set by / at", d["severity"] == "Critical" and d["manual_severity"] == "Critical"
          and d["manual_severity_set_by"] == ANALYST and d["manual_severity_set_at"], str(d)[:300])
    check("unknown severity refused (422)",
          analyst.put(f"/api/advisories/{MS}/manual-severity", json={"severity": "Huge"}).status_code == 422)

    check("set Low on FV-HIGH (vendor Critical)",
          ok(analyst.put(f"/api/advisories/{HIGH}/manual-severity", json={"severity": "Low"})))
    check("wins over the vendor's rating", detail(HIGH)["severity"] == "Low")
    check("CVSS override 9.9 on FV-HIGH", ok(analyst.put(f"/api/advisories/{HIGH}/cvss-override",
                                                         json={"cvss": 9.9})))
    d = detail(HIGH)
    check("manual severity still wins over the CVSS override", d["cvss"] == 9.9 and d["severity"] == "Low", str(d)[:200])
    check("CVSS override alone: severity follows it (FV-MID 9.5 -> Critical)",
          ok(analyst.put(f"/api/advisories/{MID}/cvss-override", json={"cvss": 9.5}))
          and detail(MID)["severity"] == "Critical")

    print("Collector run")
    with SessionLocal() as db:
        save_advisory_record(db, record("FV-HIGH", 4.0, "Medium"))
        db.commit()
    d = detail(HIGH)
    check("vendor changes CVSS/severity: manual values stay", d["severity"] == "Low" and d["cvss"] == 9.9
          and d["manual_severity"] == "Low", str(d)[:200])
    check("clear manual severity", ok(analyst.delete(f"/api/advisories/{HIGH}/manual-severity")))
    d = detail(HIGH)
    check("Clear: back to the CVSS override's severity", d["severity"] == "Critical"
          and d["manual_severity"] is None, str(d)[:200])
    analyst.delete(f"/api/advisories/{HIGH}/cvss-override")
    check("Clear both: back to the (new) collected values", (detail(HIGH)["cvss"], detail(HIGH)["severity"])
          == (4.0, "Medium"), str(detail(HIGH))[:200])
    analyst.delete(f"/api/advisories/{MS}/manual-severity")
    check("Microsoft Clear: Medium again", detail(MS)["severity"] == "Medium")

    print("CVSS N/A")
    check("number and N/A together refused (400)", analyst.put(
        f"/api/advisories/{NA}/cvss-override", json={"cvss": 5.0, "na": True}).status_code == 400)
    check("neither refused (400)", analyst.put(f"/api/advisories/{NA}/cvss-override", json={}).status_code == 400)
    check("set N/A on FV-NA (9.0 High)", ok(analyst.put(f"/api/advisories/{NA}/cvss-override", json={"na": True})))
    d = detail(NA)
    check("shows N/A, manual, set by", d["cvss"] is None and d["cvss_na"] and d["cvss_is_manual"]
          and d["cvss_override_set_by"] == ANALYST, str(d)[:300])
    check("severity: the vendor's own rating (High)", d["severity"] == "High", d["severity"])
    analyst.put(f"/api/advisories/{NA}/manual-severity", json={"severity": "Medium"})
    check("severity: the manual one when set", detail(NA)["severity"] == "Medium")
    analyst.delete(f"/api/advisories/{NA}/manual-severity")

    analyst.put(f"/api/advisories/{MS}/cvss-override", json={"na": True})
    check("Microsoft N/A: MSRC's rating (Important -> High)", detail(MS)["severity"] == "High",
          detail(MS)["severity"])
    sql("UPDATE advisories SET severity = NULL, source_data = '{}' WHERE id = :i", i=LOW)  # no vendor word
    analyst.put(f"/api/advisories/{LOW}/cvss-override", json={"na": True})
    check("no vendor rating: None", detail(LOW)["severity"] == "None", detail(LOW)["severity"])

    with SessionLocal() as db:
        save_advisory_record(db, record("FV-NA", 9.6, "Critical"))
        db.commit()
    check("collector run: N/A stays", detail(NA)["cvss_na"] and detail(NA)["cvss"] is None)

    print("Lists, filters, sort")

    def listed(**params) -> list[dict]:
        response = analyst.get("/api/advisories/", params={"limit": 100, **params})
        assert response.status_code == 200, response.text
        return response.json()["items"]

    def names(items) -> list[str]:
        return [item["advisory_id"] for item in items]

    na_ids = {"FV-NA", "CVE-2026-99301", "FV-LOW"}
    check("Min CVSS 7 leaves N/A out (FV-NA was 9.0 / 9.6)", not na_ids & set(names(listed(min_cvss=7))),
          str(names(listed(min_cvss=7))))
    check("Priority queue leaves N/A out", not na_ids & set(names(listed(priority=True)))
          and "FV-MID" in names(listed(priority=True)), str(names(listed(priority=True))))
    for order in ("desc", "asc"):
        got = names(listed(sort_by="cvss", sort_order=order))
        check(f"sort by CVSS {order}: N/A last", set(got[-3:]) == na_ids, str(got))
    summary = {item["advisory_id"]: item for item in listed()}
    check("list item: cvss_na, cvss None", summary["FV-NA"]["cvss_na"] and summary["FV-NA"]["cvss"] is None)
    analyst.put(f"/api/advisories/{MID}/manual-severity", json={"severity": "Low"})
    check("severity filter uses the manual severity", "FV-MID" in names(listed(severity="Low"))
          and "FV-MID" not in names(listed(severity="Critical")))
    check("Today's CVEs item carries cvss_na", any(
        item["cvss_na"] for item in analyst.get("/api/advisory-events/today").json()["items"]))

    print("PDF export")
    pdf = pdf_text(analyst.get("/api/advisories/export.pdf", params={"search": "FV-NA"}).content)
    check("PDF shows N/A", "FV-NA" in pdf and " N/A " in f" {pdf} ", pdf[-300:])
    check("Clear N/A", ok(analyst.delete(f"/api/advisories/{NA}/cvss-override")))
    d = detail(NA)
    check("Clear: the collected score back (9.6 Critical)", (d["cvss"], d["severity"], d["cvss_na"],
          d["cvss_is_manual"]) == (9.6, "Critical", False, False), str(d)[:300])

    print("Roles")
    snapshot = sql("SELECT id, cvss_override, cvss_na, manual_severity FROM advisory_tracking ORDER BY id").all()
    for label, session in (("Delivery", delivery), ("Control room", room)):
        for method, path, body in (
            ("PUT", f"/api/advisories/{HIGH}/manual-severity", {"severity": "High"}),
            ("DELETE", f"/api/advisories/{MID}/manual-severity", None),
            ("PUT", f"/api/advisories/{HIGH}/cvss-override", {"na": True}),
            ("DELETE", f"/api/advisories/{MS}/cvss-override", None),
        ):
            response = session.request(method, path, json=body)
            check(f"{label}: {method} {path.split('/')[-1]} -> 403", response.status_code == 403,
                  str(response.status_code))
        check(f"{label}: can read", session.get(f"/api/advisories/{NA}").status_code == 200)
    check("nothing changed", snapshot == sql(
        "SELECT id, cvss_override, cvss_na, manual_severity FROM advisory_tracking ORDER BY id").all())

    print("Audit log and workflow history")
    with SessionLocal() as db:
        entries = db.scalars(select(AuditLog).where(AuditLog.id > audit_mark).order_by(AuditLog.id)).all()
        audit = [(e.action, int(e.entity_id), e.changes) for e in entries]
    check("audit: manual severity set", ("SEVERITY_OVERRIDE", MS, {"manual_severity": {"old": None,
          "new": "Critical"}}) in audit, str(audit)[:400])
    check("audit: manual severity cleared", ("SEVERITY_OVERRIDE_CLEARED", HIGH, {"manual_severity": {"old": "Low",
          "new": None}}) in audit)
    check("audit: N/A set", ("CVSS_OVERRIDE", NA, {"cvss_override": {"old": None, "new": "N/A"}}) in audit)
    check("audit: N/A cleared", ("CVSS_OVERRIDE_CLEARED", NA, {"cvss_override": {"old": "N/A", "new": None}})
          in audit)
    check("audit: only advisory entities", {e.entity_type for e in entries} <= {"ADVISORY_CVSS", "ADVISORY_SEVERITY"},
          str({e.entity_type for e in entries}))
    history = sql("SELECT kind, advisory_id, old_status, new_status, actor_name FROM workflow_history "
                  "WHERE id > :m ORDER BY id", m=history_mark).all()
    rows = [tuple(r) for r in history]
    check("history: severity set / cleared", ("advisory_severity", MS, None, "Critical", ANALYST) in rows
          and ("advisory_severity", HIGH, "Low", None, ANALYST) in rows, str(rows)[:500])
    check("history: CVSS 9.9, N/A, cleared", ("advisory_cvss", HIGH, None, "9.9", ANALYST) in rows
          and ("advisory_cvss", NA, None, "N/A", ANALYST) in rows
          and ("advisory_cvss", NA, "N/A", None, ANALYST) in rows, str(rows)[:500])
    check("history: no client ids", all(r[0] in ("advisory_cvss", "advisory_severity") for r in rows)
          and sql("SELECT count(*) FROM workflow_history WHERE id > :m AND client_id IS NOT NULL",
                  m=history_mark).scalar() == 0)

    print("Not a vendor update")
    # The two collector runs above (FV-HIGH, FV-NA) are real updates.
    check("no advisory event from manual changes", events() == events_before + 2,
          f"{events_before} -> {events()}")
    changed = {row.id for row, old in zip(updated_ats(), dates_before) if row.updated_at != old.updated_at}
    check("advisories.updated_at untouched (but by the collector)", changed <= {HIGH, NA}, str(changed))

    print("Migration with data")
    code, output = alembic("downgrade", BEFORE)
    check("downgrade refused while data exists (nothing changed)", code != 0 and "cannot be rebuilt" in output
          and sql("SELECT count(*) FROM advisory_tracking WHERE manual_severity IS NOT NULL").scalar() == 1,
          output[-400:])
    code, output = alembic("downgrade", BEFORE, env={"MANUAL_SEVERITY_DROP": "yes"})
    check("downgrade with MANUAL_SEVERITY_DROP=yes", code == 0, output[-400:])
    check("... and up again", alembic("upgrade", "head")[0] == 0)

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
