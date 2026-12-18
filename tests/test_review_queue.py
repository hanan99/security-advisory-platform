"""
Review Queue, "By client" view (GET /api/review-queue/clients).

- one row per affected client + advisory, only for advisories in the
  workflow (New / Reviewing / Applicable)
- a client's status over several CVEs is the least advanced one
- not-affected clients, clients without the advisory's vendor, and
  completed / not-applicable advisories are left out
- client names come decrypted; no other client field is returned
- every filter (client, client status, CVSS, severity, vendor, monitoring
  products, published / updated ranges with the OR rule) narrows the
  list, the total and the pages alike; paging covers each row once
- the advisory filters match the Advisories page's (/api/advisories/)
- bad filters are refused; a login is required

Fixture (vendor RQVendor unless noted; client status per CVE):
    A-MIX     NEW, 2 CVEs, published 2026-03-10, CVSS 9.8 Critical, monitored
              Alpha: Updated + Scheduled -> Scheduled; Beta: both Updated
    A-REV     REVIEWING, published 2025-01-05, updated 2026-06-15, 5.0 Medium
              Alpha: Reviewing; Beta: not affected
    A-APP     APPLICABLE, no published date, updated 2026-06-20, no CVSS
              Delta: Reviewing; Gamma: Reviewing but no RQVendor
    B-OTHER   vendor OtherVendor, NEW, same CVE as A-APP, published
              2026-03-20, 7.5 High; Gamma: Reviewing (has OtherVendor)
    A-DONE    COMPLETED (Alpha Updated)       -> not listed
    A-NA      NOT_APPLICABLE (Alpha Reviewing) -> not listed
    A-NOCL    NEW, no affected clients         -> not listed

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test; schema built by the project's
migrations), with fake data only.

    .venv/bin/python tests/test_review_queue.py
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

USERNAME = "Review Queue Tester"
PASSWORD = "correct horse battery staple 42"

URL = "/api/review-queue/clients"

ALL_ROWS = [
    ("B-OTHER", "Fake Gamma", "REVIEWING"),
    ("A-MIX", "Fake Alpha", "SCHEDULED"),
    ("A-MIX", "Fake Beta", "UPDATED"),
    ("A-REV", "Fake Alpha", "REVIEWING"),
    ("A-APP", "Fake Delta", "REVIEWING"),
]

MARCH = {"published_from": "2026-03-01", "published_to": "2026-03-31"}
JUNE = {"updated_from": "2026-06-01", "updated_to": "2026-06-30"}


def main() -> int:
    tmp = temp_dir("reviewqueue-")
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
        print(result.stderr[-2000:])
        return 2

    from fastapi.testclient import TestClient

    from app.db.models import (
        Advisory, AdvisoryCVE, AdvisoryProduct, AdvisoryTracking, Client, ClientCVETracking,
        ClientVendor, CVE, MonitoredProduct, Product, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def day(text: str | None) -> datetime | None:
        return datetime.fromisoformat(text).replace(tzinfo=timezone.utc) if text else None

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)

        rq, other = Vendor(name="RQVendor"), Vendor(name="OtherVendor")
        db.add_all([rq, other])
        db.flush()

        cve = {name: CVE(cve_id=f"CVE-2026-8{i:04d}")
               for i, name in enumerate(["mix1", "mix2", "rev", "done", "na", "shared"])}
        db.add_all(cve.values())
        db.flush()

        def advisory(advisory_id, vendor, cves, *, status=None, published=None, updated=None,
                     cvss=None, severity=None) -> Advisory:
            a = Advisory(vendor_id=vendor.id, advisory_id=advisory_id, title=f"Title {advisory_id}",
                         cvss=cvss, severity=severity, published_at=day(published),
                         updated_at=day(updated), source_url=f"https://example.com/{advisory_id}",
                         source_type="html", collected_at=datetime.now(timezone.utc))
            db.add(a)
            db.flush()
            for c in cves:
                db.add(AdvisoryCVE(advisory_id=a.id, cve_id=cve[c].id))
            if status is not None:
                db.add(AdvisoryTracking(advisory_id=a.id, status=status))
            return a

        mix = advisory("A-MIX", rq, ["mix1", "mix2"], published="2026-03-10",
                       updated="2026-03-10", cvss=9.8, severity="Critical")
        rev = advisory("A-REV", rq, ["rev"], status="REVIEWING", published="2025-01-05",
                       updated="2026-06-15", cvss=5.0, severity="Medium")
        app_ = advisory("A-APP", rq, ["shared"], status="APPLICABLE", updated="2026-06-20")
        b_other = advisory("B-OTHER", other, ["shared"], published="2026-03-20", updated="2026-03-20",
                           cvss=7.5, severity="High")
        done = advisory("A-DONE", rq, ["done"], status="COMPLETED", published="2026-03-15", cvss=9.0,
                        severity="Critical")
        na = advisory("A-NA", rq, ["na"], status="NOT_APPLICABLE", published="2026-03-15", cvss=9.0,
                      severity="Critical")
        advisory("A-NOCL", rq, [], published="2026-03-12", cvss=3.0, severity="Low")

        product = Product(vendor_id=rq.id, name="RQ Firewall")
        db.add(product)
        db.flush()
        db.add(MonitoredProduct(product_id=product.id, enabled=True))
        db.add(AdvisoryProduct(advisory_id=mix.id, product_id=product.id))

        clients = {}
        for name, vendors in [("Alpha", [rq]), ("Beta", [rq]), ("Gamma", [other]),
                              ("Delta", [rq])]:
            c = Client(name=f"Fake {name}")
            db.add(c)
            db.flush()
            for v in vendors:
                db.add(ClientVendor(client_id=c.id, vendor_id=v.id))
            clients[name] = c

        # The status is per client + advisory + CVE: Delta's "shared" is
        # in A-APP, Gamma's in B-OTHER (the vendor each one has).
        for client, a, c, status in [
            ("Alpha", mix, "mix1", "UPDATED"), ("Alpha", mix, "mix2", "SCHEDULED"),
            ("Beta", mix, "mix1", "UPDATED"), ("Beta", mix, "mix2", "UPDATED"),
            ("Alpha", rev, "rev", "REVIEWING"), ("Beta", rev, "rev", None),
            ("Delta", app_, "shared", "REVIEWING"), ("Gamma", b_other, "shared", "REVIEWING"),
            ("Alpha", done, "done", "UPDATED"), ("Alpha", na, "na", "REVIEWING"),
        ]:
            db.add(ClientCVETracking(client_id=clients[client].id, advisory_id=a.id, cve_id=cve[c].id,
                                     is_affected=status is not None, status=status))
        db.commit()
        alpha_id = clients["Alpha"].id

    client = TestClient(app)

    print("Login")
    response = client.get(URL)
    check("refused without a login", response.status_code in (401, 403), str(response.status_code))

    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    def get(params=None) -> dict:
        response = client.get(URL, params=params or {})
        if response.status_code != 200:
            raise SystemExit(f"GET {URL} {params} -> {response.status_code}: {response.text[:300]}")
        return response.json()

    def rows(data: dict) -> list[tuple]:
        return [(i["advisory"]["advisory_id"], i["client_name"], i["client_status"])
                for i in data["items"]]

    def expect(label: str, params: dict, expected: list[tuple]) -> None:
        data = get(params)
        got = rows(data)
        check(label, got == expected and data["total"] == len(expected),
              f"total {data['total']}, rows {got}")

    print("Rows")
    data = get()
    check("one row per affected client + advisory in the workflow, newest first",
          rows(data) == ALL_ROWS and data["total"] == len(ALL_ROWS), str(rows(data)))
    item = data["items"][1]
    # review / update: who works on it (user ids, names, dates; no client
    # values).
    check("only id, name and status of the client are returned (and who works on it)",
          set(item) == {"advisory", "client_id", "client_name", "client_status", "review", "update"}
          and set(item["review"]) == {"assignee_id", "assignee", "assigned_by", "assigned_at"},
          str(set(item)))
    check("the advisory carries ID, title, CVEs, CVSS, both dates",
          item["advisory"]["title"] == "Title A-MIX"
          and item["advisory"]["cves"] == ["CVE-2026-80000", "CVE-2026-80001"]
          and item["advisory"]["cvss"] == 9.8
          and item["advisory"]["published_at"].startswith("2026-03-10")
          and item["advisory"]["updated_at"].startswith("2026-03-10"), str(item["advisory"]))

    print("Filters")
    expect("client status: Still open (Reviewing + Scheduled)",
           {"client_status": ["REVIEWING", "SCHEDULED"]},
           [r for r in ALL_ROWS if r[2] != "UPDATED"])
    expect("client status: Updated", {"client_status": "UPDATED"},
           [("A-MIX", "Fake Beta", "UPDATED")])
    expect("client", {"client_id": alpha_id},
           [("A-MIX", "Fake Alpha", "SCHEDULED"), ("A-REV", "Fake Alpha", "REVIEWING")])
    expect("client + status", {"client_id": alpha_id, "client_status": "REVIEWING"},
           [("A-REV", "Fake Alpha", "REVIEWING")])
    expect("CVSS minimum (no CVSS left out)", {"min_cvss": 7},
           [r for r in ALL_ROWS if r[0] in ("B-OTHER", "A-MIX")])
    expect("severity (any case)", {"severity": "critical"},
           [r for r in ALL_ROWS if r[0] == "A-MIX"])
    expect("vendor (any case)", {"vendor": "rqvendor"},
           [r for r in ALL_ROWS if r[0] != "B-OTHER"])
    expect("monitoring products only", {"relevant_only": True},
           [r for r in ALL_ROWS if r[0] == "A-MIX"])
    expect("published range", MARCH, [r for r in ALL_ROWS if r[0] in ("B-OTHER", "A-MIX")])
    expect("updated range", JUNE, [r for r in ALL_ROWS if r[0] in ("A-REV", "A-APP")])
    expect("both ranges: published OR updated", {**MARCH, **JUNE}, ALL_ROWS)
    expect("other filters still narrow the OR", {**MARCH, **JUNE, "client_status": "UPDATED"},
           [("A-MIX", "Fake Beta", "UPDATED")])

    print("Same advisory filters as the Advisories page")
    for params in [{"min_cvss": 7}, {"severity": "High"}, {"vendor": "RQVendor"},
                   {"relevant_only": True}, MARCH, JUNE, {**MARCH, **JUNE}]:
        ours = {r[0] for r in rows(get(params))}
        listed = set()
        for status in ("NEW", "REVIEWING", "APPLICABLE"):
            response = client.get("/api/advisories/", params={**params, "workflow_status": status,
                                                              "limit": 200})
            listed |= {i["advisory_id"] for i in response.json()["items"]}
        check(f"{params}: advisories are a subset of the Advisories page's", ours <= listed,
              f"{sorted(ours)} vs {sorted(listed)}")

    print("Paging")
    pages, totals = [], set()
    for offset in (0, 2, 4):
        data = get({"limit": 2, "offset": offset})
        pages += rows(data)
        totals.add(data["total"])
    check("pages cover every row once, in order", pages == ALL_ROWS, str(pages))
    check("total is the same on every page", totals == {len(ALL_ROWS)}, str(totals))
    data = get({"limit": 2, "offset": 2, "client_status": ["REVIEWING", "SCHEDULED"]})
    check("filtered paging", rows(data) == [r for r in ALL_ROWS if r[2] != "UPDATED"][2:4]
          and data["total"] == 4, str(rows(data)))
    data = get({"offset": 50})
    check("past the last page: no rows, total kept", data["items"] == [] and data["total"] == 5,
          str(data))

    print("Bad filters")
    for params in [{"client_status": "NEW"}, {"min_cvss": 11}, {"limit": 0},
                   {"published_from": "not-a-date"}]:
        response = client.get(URL, params=params)
        check(f"refused: {params}", response.status_code == 422, str(response.status_code))

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
