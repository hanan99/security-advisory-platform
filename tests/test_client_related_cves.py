"""
The client page's "Recent related CVEs": filters, sort and paging in the
backend (GET /api/clients/{id}/cves, app/services/client_cves.py).

- every related CVE counts, not only the most recent: a filter finds an old
  row beyond the first page; total / total_all / pages agree, no overlap
- filters: client status (Reviewing / Scheduled / Updated / Not checked,
  several at once), affected yes/no, vendor and severity (case ignored,
  "UNKNOWN" = none), CVSS minimum, published / updated / last change
  ranges, review and update assignee (a person or "unassigned")
- the vendor and severity options are the values present (one per
  severity whatever its case, Unknown last)
- sort on every column, both ways, empty values last; CVE numbers sort as
  numbers; bad sort, order, filter or range refused (400)
- another client's statuses don't show; another vendor's advisories don't
- a login is required; unknown client 404

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_client_related_cves.py
"""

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

PASSWORD = "correct horse battery staple 42"
OLD_COUNT = 30  # CVEs of the oldest advisory


def main() -> int:
    tmp = temp_dir("client-cves-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr[-500:])
        return 1

    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app.db.models import (
        Advisory, AdvisoryCVE, Client, ClientCVETracking, ClientVendor, CVE, User, Vendor,
    )
    from app.db.session import SessionLocal
    from app.main import app
    from app.services.auth import create_user

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def day(text: str) -> datetime:
        return datetime.fromisoformat(text).replace(hour=12, tzinfo=timezone.utc)

    with SessionLocal() as db:
        for name in ("Alice", "Bob"):
            create_user(db, username=name, password=PASSWORD)
        acme, other, zeta = Vendor(name="Acme"), Vendor(name="Other"), Vendor(name="Zeta")
        db.add_all([acme, other, zeta])
        one, two = Client(name="Fake Client One"), Client(name="Fake Client Two")
        db.add_all([one, two])
        db.flush()
        db.add_all([
            ClientVendor(client_id=one.id, vendor_id=acme.id, analysis_enabled=True, remediation_enabled=True),
            ClientVendor(client_id=one.id, vendor_id=other.id, analysis_enabled=True, remediation_enabled=False),
            ClientVendor(client_id=two.id, vendor_id=acme.id, analysis_enabled=True, remediation_enabled=True),
        ])

        cves: dict[str, CVE] = {}

        def cve(ident: str) -> CVE:
            if ident not in cves:
                cves[ident] = CVE(cve_id=ident)
                db.add(cves[ident])
                db.flush()
            return cves[ident]

        def advisory(vendor, ident, published, updated, links, severity=None, cvss=None):
            a = Advisory(vendor_id=vendor.id, advisory_id=ident, title=f"Title {ident}", severity=severity,
                         cvss=cvss, published_at=published, updated_at=updated,
                         source_url=f"https://example.com/{ident}", source_type="html",
                         collected_at=published)
            db.add(a)
            db.flush()
            for ident_cve, link_cvss, link_severity in links:
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cve(ident_cve).id, cvss=link_cvss,
                                   severity=link_severity))
            return a

        a1 = advisory(acme, "ACME-1", day("2026-01-10"), day("2026-02-01"),
                      [("CVE-2026-10001", 9.8, "Critical"), ("CVE-2026-10002", None, None)],
                      severity="Medium", cvss=5.0)
        a2 = advisory(acme, "ACME-2", day("2026-03-05"), None, [("CVE-2026-9999", None, None)])
        a3 = advisory(other, "OTHER-1", day("2026-02-15"), None,
                      [("CVE-2026-10001", 8.1, "HIGH"), ("CVE-2026-10004", 7.5, "High")])
        advisory(zeta, "ZETA-1", day("2026-04-01"), None, [("CVE-2026-10005", 9.0, "Critical")])
        old_cves = [f"CVE-2025-{1000 + i}" for i in range(OLD_COUNT)]
        a5 = advisory(acme, "ACME-OLD", day("2025-12-01"), None,
                      [(c, None, None) for c in old_cves], severity="Low", cvss=3.1)

        def track(client, advisories, ident, status, changed, affected=True):
            # The status is per client + advisory + CVE.
            for a in advisories:
                db.add(ClientCVETracking(client_id=client.id, advisory_id=a.id, cve_id=cves[ident].id,
                                         is_affected=affected, status=status if affected else None,
                                         reviewed_at=changed, not_affected_at=None if affected else changed,
                                         created_at=changed, updated_at=changed))

        # The same status in both advisories with the CVE.
        track(one, [a1, a3], "CVE-2026-10001", "REVIEWING", day("2026-04-01"))
        track(one, [a3], "CVE-2026-10004", None, day("2026-05-01"), affected=False)
        old_updated = old_cves[-1]
        track(one, [a5], old_updated, "UPDATED", day("2026-06-01"))
        # Another client's status: never on client One's page.
        track(two, [a2], "CVE-2026-9999", "SCHEDULED", day("2026-06-02"))
        db.commit()
        ids = {u.username: u.id for u in db.scalars(select(User))}
        C1, C2 = one.id, two.id
        A1, A2, A3, A5 = a1.id, a2.id, a3.id, a5.id

    def login(name: str) -> TestClient:
        client = TestClient(app)
        response = client.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                               follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return client

    alice, anonymous = login("Alice"), TestClient(app)

    for a, stage, who in ((A1, "review", "Alice"), (A1, "update", "Bob"), (A3, "review", "Bob")):
        response = alice.put(f"/api/assignments/{a}/{C1}/{stage}", json={"assignee_id": ids[who]})
        assert response.status_code == 204, response.text
    today = datetime.now(timezone.utc).date().isoformat()

    def get(params=(), client_id=None, who=None):
        return (who or alice).get(f"/api/clients/{client_id or C1}/cves", params=list(params))

    def page(params=(), **kw):
        response = get(params, **kw)
        assert response.status_code == 200, response.text
        return response.json()

    def total(*params) -> int:
        return page([*params, ("limit", 200)])["total"]

    def keys(data) -> list[tuple[int, str]]:
        return [(i["advisory_db_id"], i["cve_id"]) for i in data["items"]]

    ALL = 2 + 1 + 2 + OLD_COUNT

    print("Default list and paging")
    first = page()
    check("total_all = every related CVE row", first["total_all"] == ALL, first["total_all"])
    check("unfiltered total = total_all", first["total"] == ALL)
    check("default page size 20", len(first["items"]) == 20)
    check("newest advisory first", keys(first)[0] == (A2, "CVE-2026-9999"), keys(first)[:2])
    check("vendor options: the client's vendors present", first["vendors"] == ["Acme", "Other"], first["vendors"])
    check("severity options: one per name, by rank, Unknown last",
          first["severities"] == ["Critical", "HIGH", "Medium", "Low", "UNKNOWN"]
          or first["severities"] == ["Critical", "High", "Medium", "Low", "UNKNOWN"], first["severities"])
    second = page([("offset", 20)])
    check("second page has the rest", len(second["items"]) == ALL - 20)
    check("pages don't overlap and cover everything",
          len(set(keys(first)) | set(keys(second))) == ALL)
    row = next(i for i in first["items"] if i["advisory_db_id"] == A1 and i["cve_id"] == "CVE-2026-10001")
    check("row: assignees of both stages", (row["review_assignee"], row["update_assignee"]) == ("Alice", "Bob"),
          (row["review_assignee"], row["update_assignee"]))
    check("row: last change = latest assignment", (row["last_change"] or "")[:10] == today, row["last_change"])
    check("row: status, affected, updated date",
          row["client_status"] == "REVIEWING" and row["is_affected"] and row["updated_at"][:10] == "2026-02-01")
    zeta = [i for i in first["items"] + second["items"] if i["vendor_name"] == "Zeta"]
    check("no advisories of a vendor the client doesn't have", not zeta)

    print("Client status / affected")
    updated = page([("status", "UPDATED")])
    check("Updated finds the old row beyond the most recent ones",
          keys(updated) == [(A5, old_updated)] and updated["total"] == 1, keys(updated))
    check("Scheduled: none (another client's status doesn't count)", total(("status", "SCHEDULED")) == 0)
    check("Not checked = nothing tracked", total(("status", "NOT_CHECKED")) == ALL - 4)
    check("several statuses", total(("status", "REVIEWING"), ("status", "NOT_CHECKED")) == ALL - 2)
    check("affected yes", total(("affected", "true")) == 3)
    check("affected no (not affected + unchecked)", total(("affected", "false")) == ALL - 3)

    print("Vendor / severity / CVSS")
    check("vendor Other", total(("vendor", "Other")) == 2)
    check("vendor case ignored", total(("vendor", "acme")) == ALL - 2)
    check("several vendors", total(("vendor", "Acme"), ("vendor", "Other")) == ALL)
    check("vendor not present: none", total(("vendor", "Zeta")) == 0)
    check("severity High, any case", total(("severity", "high")) == 2)
    check("severity Critical", total(("severity", "Critical")) == 1)
    check("severity falls back to the advisory's", total(("severity", "Medium")) == 1)
    check("severity Unknown = none", total(("severity", "UNKNOWN")) == 1)
    check("severity Low + Unknown", total(("severity", "Low"), ("severity", "UNKNOWN")) == OLD_COUNT + 1)
    check("CVSS minimum 7.5", total(("min_cvss", "7.5")) == 3)
    check("CVSS minimum leaves out rows without one", total(("min_cvss", "0")) == ALL - 1)

    print("Dates")
    check("published range", total(("published_from", "2026-02-01"), ("published_to", "2026-03-31")) == 3)
    check("updated on one day", total(("updated_from", "2026-02-01"), ("updated_to", "2026-02-01")) == 2)
    check("last change: status change", total(("changed_from", "2026-06-01"), ("changed_to", "2026-06-01")) == 1)
    check("last change: assignments", total(("changed_from", today)) == 4)
    check("range ending before it starts refused",
          get([("published_from", "2026-03-01"), ("published_to", "2026-02-01")]).status_code == 400)

    print("Assignees")
    check("review: Alice", total(("review_assignee", ids["Alice"])) == 2)
    check("review: Bob", total(("review_assignee", ids["Bob"])) == 2)
    check("review: unassigned", total(("review_assignee", "unassigned")) == ALL - 4)
    check("scheduled: Bob", total(("update_assignee", ids["Bob"])) == 2)
    check("scheduled: unassigned", total(("update_assignee", "unassigned")) == ALL - 2)
    check("bad assignee refused", get([("review_assignee", "abc")]).status_code == 400)

    print("Filters, count and paging agree")
    filtered = [("status", "NOT_CHECKED"), ("vendor", "Acme"), ("limit", 10)]
    count = page(filtered)["total"]
    seen = []
    for offset in range(0, count + 10, 10):
        seen += keys(page([*filtered, ("offset", offset)]))
    check("filtered pages add up to the count", len(seen) == len(set(seen)) == count == ALL - 4,
          (len(seen), count))
    check("total_all ignores filters", page(filtered)["total_all"] == ALL)

    print("Sort")

    def column(sort, order, field):
        # The open rows; the Not affected one is always last (checked below).
        items = page([("sort", sort), ("order", order), ("limit", 200)])["items"]
        return [i[field] for i in items if not i["not_affected"]]

    print("Not affected last, whatever the sort")
    for sort in ("cve", "cvss", "severity", "affected", "status", "published", "last_change", "review"):
        for order in ("asc", "desc"):
            items = page([("sort", sort), ("order", order), ("limit", 200)])["items"]
            flags = [i["not_affected"] for i in items]
            check(f"{sort} {order}: Not affected row last", flags == [False] * (ALL - 1) + [True], str(flags[-3:]))

    cvss_desc, cvss_asc = column("cvss", "desc", "cvss"), column("cvss", "asc", "cvss")
    check("CVSS desc", cvss_desc[:3] == [9.8, 8.1, 5.0] and cvss_desc[-1] is None, cvss_desc[:3])
    check("CVSS asc, empty last", cvss_asc[0] == 3.1 and cvss_asc[-1] is None, (cvss_asc[0], cvss_asc[-1]))
    cve_asc = column("cve", "asc", "cve_id")
    check("CVE asc: by year, then number",
          cve_asc[0] == "CVE-2025-1000" and cve_asc.index("CVE-2026-9999") < cve_asc.index("CVE-2026-10001"),
          cve_asc[:2])
    check("CVE desc", column("cve", "desc", "cve_id")[0] == "CVE-2026-10002", column("cve", "desc", "cve_id")[:2])
    statuses = column("status", "asc", "client_status")
    check("status asc: Reviewing, Updated, then none",
          statuses[:3] == ["REVIEWING", "REVIEWING", "UPDATED"] and statuses[-1] is None, statuses[:4])
    check("status desc: Updated first, none last",
          column("status", "desc", "client_status")[0] == "UPDATED")
    check("severity desc: Critical first", column("severity", "desc", "severity")[0] == "Critical")
    check("severity asc: Low first, Unknown last",
          column("severity", "asc", "severity")[0] == "Low" and column("severity", "asc", "severity")[-1] is None)
    review = column("review", "asc", "review_assignee")
    check("review asc: Alice, Bob, then unassigned",
          review[:4] == ["Alice", "Alice", "Bob", None] and review[-1] is None, review[:5])
    check("review desc: Bob first", column("review", "desc", "review_assignee")[0] == "Bob")
    check("scheduled asc: Bob first", column("update", "asc", "update_assignee")[0] == "Bob")
    changes = column("last_change", "desc", "last_change")
    check("last change desc: today first, empty last",
          changes[0][:10] == today and changes[-1] is None, (changes[0], changes[-1]))
    check("last change asc: oldest first", column("last_change", "asc", "last_change")[0][:10] == "2026-06-01")
    check("affected desc: affected first", column("affected", "desc", "is_affected")[:3] == [True] * 3)
    check("published asc: oldest first", column("published", "asc", "published_at")[0][:10] == "2025-12-01")
    updated_desc = column("updated", "desc", "updated_at")
    check("updated desc, empty last", updated_desc[0][:10] == "2026-02-01" and updated_desc[-1] is None)
    check("vendor desc", column("vendor", "desc", "vendor_name")[0] == "Other")
    check("advisory asc", column("advisory", "asc", "advisory_reference")[0] == "ACME-1")
    check("bad sort refused", get([("sort", "client_name")]).status_code == 400)
    check("bad order refused", get([("order", "sideways")]).status_code == 422)
    check("bad status refused", get([("status", "DONE")]).status_code == 400)

    print("Other client, login")
    other_client = page([("limit", 200)], client_id=C2)
    check("client Two: its own rows", other_client["total_all"] == 3 + OLD_COUNT)
    check("client Two: its own status only",
          [(i["cve_id"], i["client_status"]) for i in other_client["items"] if i["client_status"]]
          == [("CVE-2026-9999", "SCHEDULED")])
    check("client Two: client One's assignments don't show",
          not any(i["review_assignee"] or i["update_assignee"] for i in other_client["items"]))
    check("login required", anonymous.get(f"/api/clients/{C1}/cves").status_code == 401)
    check("login required with filters",
          anonymous.get(f"/api/clients/{C1}/cves", params={"status": "UPDATED"}).status_code == 401)
    check("unknown client 404", get(client_id=999999).status_code == 404)

    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_client_related_cves() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
