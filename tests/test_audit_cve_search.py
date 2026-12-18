"""
Recent Changes: search by CVE number (app/services/audit_search.py,
GET /api/audit-logs/?cve=...). No migration, no index.

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), fake data only:

- entries about the CVE itself (client status, time, version note), in
  every advisory that has it; a real per-CVE status change is found too
- entries about the advisories that contain it: status, CVSS, severity,
  advisory work, bulk marking, assignment, Done on, planned date,
  product, planned-date note (advisory id in the details), bulk status
  change (through its items)
- not: other CVEs, advisories without it
- "CVE-2026-12345", lower case, spaces, "2026-12345", "12345", part of
  it (2026-1234 -> both CVEs)
- with the type and user filters and paging (server side: total counts
  all matches); nothing found: empty; old report exports stay hidden
- refused (400): not a CVE number (e.g. a client name), fewer than 4
  digits, too many advisories
- the page: the search box, the URL, the "No changes for this CVE in the
  last 7 days" message, the API's reason on a 400

    .venv/bin/python tests/test_audit_cve_search.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
MARK = "ZZ-CVE-SEARCH-MARK-3317"
C1, C2, C3 = "CVE-2026-12345", "CVE-2026-12346", "CVE-2025-99999"


def main() -> int:
    tmp = temp_dir("cve-search-")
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
    from sqlalchemy import select

    from app.db.models import (
        CVE, Advisory, AdvisoryBulkAction, AdvisoryBulkActionItem, AdvisoryCVE, AdvisoryTracking, Client,
        ClientVendor, User, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services import audit_search
    from app.services.audit import add_audit_log
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username="Fake Analyst", password=PASSWORD)
        create_user(db, username="Fake Other", password=PASSWORD)
        vendor = Vendor(name="SearchVendor")
        db.add(vendor)
        db.flush()
        cves = {c: CVE(cve_id=c) for c in (C1, C2, C3)}
        common = dict(vendor_id=vendor.id, cvss=7.0, severity="High", published_at=now, updated_at=now,
                      source_type="html", collected_at=now)
        # A1: C1 + C3. A2: C2. A3: C1 too (a CVE in two advisories).
        a1, a2, a3 = (Advisory(advisory_id=f"SR-{n}", title=f"Advisory {n}", source_url=f"https://example.invalid/{n}",
                               **common) for n in (1, 2, 3))
        x = Client(name=f"Fake Client X {MARK}")
        db.add_all([*cves.values(), a1, a2, a3, x])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=a1.id, cve_id=cves[C1].id), AdvisoryCVE(advisory_id=a1.id, cve_id=cves[C3].id),
            AdvisoryCVE(advisory_id=a2.id, cve_id=cves[C2].id), AdvisoryCVE(advisory_id=a3.id, cve_id=cves[C1].id),
            *[AdvisoryTracking(advisory_id=a.id, status="APPLICABLE") for a in (a1, a2, a3)],
            ClientVendor(client_id=x.id, vendor_id=vendor.id),
        ])
        db.flush()
        analyst = db.scalar(select(User).where(User.username == "Fake Analyst"))
        other = db.scalar(select(User).where(User.username == "Fake Other"))
        A1, A2, A3, X = a1.id, a2.id, a3.id, x.id

        def entry(entity_type, entity_id, user=analyst, **changes):
            add_audit_log(db, user=user, action="UPDATE", entity_type=entity_type, entity_id=entity_id,
                          changes=changes or {"status": {"old": None, "new": "x"}})

        # The formats the app writes (see app/services/audit_search.py).
        for advisory in (A1, A2, A3):
            cve = C2 if advisory == A2 else C1
            entry("CLIENT_CVE_TIME", f"{X}:{advisory}:{cve}", minutes={"old": None, "new": 30})
            entry("CLIENT_CVE_VERSION_NOTE", f"{X}:{advisory}:{cve}", note_changed=True)
            entry("ADVISORY_WORKFLOW", advisory)
            entry("ADVISORY_CVSS", advisory)
            entry("ADVISORY_SEVERITY", advisory, user=other)
            entry("ADVISORY_WORK_TIME", advisory, minutes={"old": None, "new": 10})
            entry("ADVISORY_CLIENT_MARKING", advisory, count=1)
            entry("CLIENT_ASSIGNMENT", f"{advisory}:{X}:review", assignee_id={"old": None, "new": 1})
            entry("CLIENT_DONE_ON", f"{advisory}:{X}", starts_at={"old": None, "new": now.isoformat()})
            entry("CLIENT_PATCH_SCHEDULE", f"{advisory}:{X}", starts_at={"old": None, "new": now.isoformat()})
            entry("ADVISORY_PRODUCT", f"{advisory}:7", hidden={"old": False, "new": True})
            entry("CLIENT_PATCH_SCHEDULE_NOTE", str(1000 + advisory), advisory_id=advisory, client_id=X)
        entry("CLIENT_CVE_TRACKING", f"{X}:{A1}:{C3}")   # another CVE of A1: not "about" C1
        # A bulk status change: one summary entry, its advisories in items.
        for advisory in (A1, A2):
            action = AdvisoryBulkAction(username="Fake Analyst", user_id=analyst.id, created_at=now,
                                        target_status="COMPLETED", changed_count=1, skipped_count=0)
            db.add(action)
            db.flush()
            db.add(AdvisoryBulkActionItem(action_id=action.id, advisory_id=advisory, old_status="APPLICABLE",
                                          new_status="COMPLETED"))
            entry("ADVISORY_WORKFLOW_BULK", action.id, count=1)
        # An old report export entry: never listed.
        add_audit_log(db, user=analyst, action="EXPORT", entity_type="REPORT", entity_id=None, changes={"format": "pdf"})
        db.commit()

    session = TestClient(app)
    response = session.post("/api/auth/login", data={"username": "Fake Analyst", "password": PASSWORD},
                            follow_redirects=False)
    assert response.status_code == 303, response.status_code
    # A real per-CVE status change: its entry is found by the search too.
    real = session.put(f"/api/clients/{X}/cves/{C1}/tracking",
                       json={"advisory_id": A3, "is_affected": True, "status": "REVIEWING"})
    check("a real client CVE change", real.status_code == 200, real.text[:200])

    def search(cve, **params):
        return session.get("/api/audit-logs/", params={"cve": cve, "limit": 200, **params})

    def found(cve, **params) -> set[tuple[str, str]]:
        response = search(cve, **params)
        assert response.status_code == 200, response.text[:300]
        return {(i["entity_type"], i["entity_id"]) for i in response.json()["items"]}

    # ------------------------------------------------------------------
    print("What is found")
    hits = found(C1)
    advisory_types = {"ADVISORY_WORKFLOW", "ADVISORY_CVSS", "ADVISORY_SEVERITY", "ADVISORY_WORK_TIME",
                      "ADVISORY_CLIENT_MARKING", "CLIENT_ASSIGNMENT", "CLIENT_DONE_ON", "CLIENT_PATCH_SCHEDULE",
                      "ADVISORY_PRODUCT", "CLIENT_PATCH_SCHEDULE_NOTE"}
    check("the CVE itself: time, version note, client status, in both advisories that have it",
          {(f"{X}:{A1}:{C1}"), f"{X}:{A3}:{C1}"} <= {i for t, i in hits if t == "CLIENT_CVE_TIME"}
          and {f"{X}:{A1}:{C1}", f"{X}:{A3}:{C1}"} <= {i for t, i in hits if t == "CLIENT_CVE_VERSION_NOTE"}
          # A status change is one line for the item (advisory:client), found
          # through the advisory that contains the CVE.
          and ("CLIENT_ITEM_STATUS", f"{A3}:{X}") in hits, str(sorted(hits))[:400])
    check("the advisories containing it (A1, A3): every kind of advisory entry",
          all(any(t == kind and (i == str(a) or i.startswith(f"{a}:") or kind == "CLIENT_PATCH_SCHEDULE_NOTE")
                  for t, i in hits) for kind in advisory_types for a in (A1, A3))
          and ("CLIENT_PATCH_SCHEDULE_NOTE", str(1000 + A1)) in hits
          and ("CLIENT_PATCH_SCHEDULE_NOTE", str(1000 + A3)) in hits, str(sorted(hits))[:400])
    check("a bulk status change that included A1 (through its items), not the one for A2",
          sum(1 for t, _ in hits if t == "ADVISORY_WORKFLOW_BULK") == 1)
    check("not: A2 (no C1), another CVE of A1, the old export entry",
          not any(i == str(A2) or i.startswith(f"{A2}:") or i.endswith(C2) or i.endswith(C3) for _, i in hits)
          and ("CLIENT_PATCH_SCHEDULE_NOTE", str(1000 + A2)) not in hits
          and not any(t == "REPORT" for t, _ in hits))

    print("How it can be typed")
    for typed in (" cve-2026-12345 ", "CVE-2026-12345", "2026-12345", "Cve 2026-12345", "12345"):
        check(f"{typed!r}: the same entries", found(typed) == hits)
    partial = found("2026-1234")
    check("part of it (2026-1234): both CVEs and A2 too", hits < partial
          and any(i == str(A2) for _, i in partial) and any(i.endswith(C2) for _, i in partial))
    check("nothing matches: empty", search("2026-77777").json() == {"items": [], "total": 0, "limit": 200,
                                                                    "offset": 0})

    print("With the other filters and paging (server side)")
    only_workflow = found(C1, entity_type="ADVISORY_WORKFLOW")
    check("type filter", only_workflow == {("ADVISORY_WORKFLOW", str(A1)), ("ADVISORY_WORKFLOW", str(A3)),
                                           ("ADVISORY_WORKFLOW_BULK", next(i for t, i in hits
                                                                           if t == "ADVISORY_WORKFLOW_BULK"))},
          str(only_workflow))
    check("user filter", found(C1, username="fake other") == {("ADVISORY_SEVERITY", str(A1)),
                                                              ("ADVISORY_SEVERITY", str(A3))})
    first = search(C1, limit=5, offset=0).json()
    second = search(C1, limit=5, offset=5).json()
    check("paging: the total counts every match, pages don't overlap", first["total"] == len(hits)
          and len(first["items"]) == 5 and not {i["id"] for i in first["items"]} & {i["id"] for i in second["items"]})

    print("Refused")
    for label, typed in (("a client name", f"Fake Client X {MARK}"), ("letters", "abc-def"),
                         ("fewer than 4 digits", "CVE-12"), ("only CVE", "CVE-")):
        response = search(typed)
        check(f"{label}: 400 with the reason", response.status_code == 400 and response.json()["detail"], typed)
    audit_search.MAX_ADVISORIES = 1
    response = search("2026-1234")
    check("too many advisories: 400, type more", response.status_code == 400 and "type more" in response.text)
    audit_search.MAX_ADVISORIES = 300
    check("no login: 401", TestClient(app).get("/api/audit-logs/", params={"cve": C1}).status_code == 401)

    # ------------------------------------------------------------------
    print("Dashboard")
    from dashboard.pages.activity_page import activity_page
    from dashboard.states.activity import ActivityState

    rendered = str(activity_page().render())
    check("the search box", "Search by CVE" in rendered and "cve_key_down" in rendered)
    state = ActivityState(_reflex_internal_init=True)
    check("empty message without a CVE", state.empty_title == "No recent changes")
    state.cve_filter = " CVE-2026-12345 "
    check("empty message with a CVE", state.empty_title == "No changes for this CVE in the last 7 days")
    import inspect

    source = inspect.getsource(ActivityState._fetch_activity)
    check("sent to the API, kept in the URL, the API's reason on a 400",
          'params["cve"]' in source and '("cve", self.cve_filter.strip())' in source
          and "status_code == 400" in source)
    check("Clear empties it", 'self.cve_filter = ""' in inspect.getsource(ActivityState.clear_filters.fn))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
