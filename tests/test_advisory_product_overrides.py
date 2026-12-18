"""
Analysts' corrections of an advisory's affected products
(app/services/advisory_products.py, app/api/advisory_products.py).

- migration e7b3c9d1f4a2: upgrade, downgrade, upgrade again
- the advisory page shows the effective products: vendor's, edited
  (edited fields, the vendor's original values, edited by/at), added;
  hidden ones apart
- add (only the advisory vendor's products), edit (versions cleaned up;
  a value equal to the vendor's is no edit), hide, revert
- who/when from the session; every change in the audit log with the user
- no advisory event and no change of the advisory's own dates
- a collector run keeps the overrides and updates the vendor's values
  underneath; a product the vendor drops keeps its analyst edit (added)
- effective products count in "Monitoring products" (Advisories page),
  the Priority queue, Today's CVEs, the Review Queue and the product
  filter
- bad requests 400/404; no session 401

Runs the FastAPI app in-process against a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; schema built by
the project's migrations), with fake data only.

    .venv/bin/python tests/test_advisory_product_overrides.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

ALICE = "Alice Analyst"
BOB = "Bob Analyst"
PASSWORD = "correct horse battery staple 42"
BEFORE = "d4a7c2e9f1b3"
REVISION = "e7b3c9d1f4a2"


def main() -> int:
    tmp = temp_dir("product-overrides-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))

    def alembic(*args: str) -> bool:
        result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                                cwd=REPO, env=os.environ, capture_output=True, text=True)
        if result.returncode != 0:
            print(result.stderr[-2000:])
        return result.returncode == 0

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Migration")
    check("upgrade to before", alembic("upgrade", BEFORE))
    check("upgrade", alembic("upgrade", REVISION))
    check("downgrade", alembic("downgrade", BEFORE))
    check("upgrade again", alembic("upgrade", "head"))
    if failures:
        return 1

    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    from app.db.models import (
        Advisory, AdvisoryEvent, AdvisoryProductOverride, AuditLog, Client,
        ClientCVETracking, ClientVendor, CVE, MonitoredProduct, Product, User, Vendor,
    )
    from app.db.session import SessionLocal
    from app.main import app
    from app.models.advisory import AdvisoryRecord, CVEImpact, ProductImpact
    from app.services.advisory_persistence import save_advisory_record
    from app.services.auth import create_user
    from app.services.review_queue import list_client_rows

    now = datetime.now(timezone.utc)

    def record(products: list[ProductImpact], updated_at: datetime) -> AdvisoryRecord:
        return AdvisoryRecord(
            vendor="Acme", advisory_id="ACME-1", title="Acme advisory",
            cves=["CVE-2026-11111"], cve_details=[CVEImpact(cve_id="CVE-2026-11111", cvss=8.1)],
            products=products, cvss=8.1, severity="High",
            published_at=now - timedelta(days=1), updated_at=updated_at,
            source_url="https://example.com/acme-1", source_type="html", collected_at=now,
        )

    with SessionLocal() as db:
        create_user(db, username=ALICE, password=PASSWORD)
        create_user(db, username=BOB, password=PASSWORD)
        acme = Vendor(name="Acme")
        other = Vendor(name="Other")
        db.add_all([acme, other])
        db.flush()
        products = {name: Product(vendor_id=acme.id, name=name)
                    for name in ("Gateway", "Agent", "Console", "Spare")}
        products["OtherThing"] = Product(vendor_id=other.id, name="OtherThing")
        db.add_all(products.values())
        db.flush()
        # Gateway and Console are monitored.
        db.add_all([MonitoredProduct(product_id=products[n].id, enabled=True) for n in ("Gateway", "Console")])
        db.commit()
        advisory = save_advisory_record(db, record([
            ProductImpact(name="Gateway", affected_versions=["7.0"], remediation="Upgrade to 7.1"),
            ProductImpact(name="Agent", affected_versions=["2.0", "2.1"], not_affected_versions=["3.0"]),
        ], now - timedelta(days=1)))
        db.commit()
        a = advisory.id
        ids = {name: p.id for name, p in products.items()}
        user_ids = dict(db.execute(select(User.username, User.id)).all())
        # A fake client on the Review Queue: Acme customer, affected by the CVE.
        client = Client(name="Fake Client")
        db.add(client)
        db.flush()
        cve = db.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-11111"))
        db.add_all([
            ClientVendor(client_id=client.id, vendor_id=acme.id, analysis_enabled=True, remediation_enabled=True),
            ClientCVETracking(client_id=client.id, advisory_id=a, cve_id=cve.id, is_affected=True,
                              status="REVIEWING", reviewed_at=now),
        ])
        db.commit()

    def logged_in(username: str) -> TestClient:
        client = TestClient(app)
        response = client.post("/api/auth/login", data={"username": username, "password": PASSWORD},
                               follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return client

    alice, bob, anonymous = logged_in(ALICE), logged_in(BOB), TestClient(app)
    base = f"/api/advisories/{a}/products"

    def detail() -> dict:
        response = alice.get(f"/api/advisories/{a}")
        assert response.status_code == 200, response.text
        return response.json()

    def product(name: str) -> dict | None:
        return next((p for p in detail()["products"] if p["product"] == name), None)

    def counted() -> dict[str, bool]:
        """Is ACME-1 counted where products matter?"""
        def listed(**params) -> bool:
            items = alice.get("/api/advisories/", params={"limit": 200, **params}).json()["items"]
            return any(i["id"] == a for i in items)
        today = alice.get("/api/advisory-events/today", params={"relevant_only": True}).json()
        with SessionLocal() as db:
            rows, _ = list_client_rows(
                db, limit=50, client_id=None, client_statuses=None, relevant_only=True,
                min_cvss=None, vendor=None, severity=None, published_from=None,
                published_to=None, updated_from=None, updated_to=None)
        return {
            "monitoring": listed(relevant_only=True),
            "priority": listed(priority=True),
            "today": any(i["advisory_id"] == a for i in today["items"]),
            "review_queue": any(adv.id == a for adv, _, _ in rows),
        }

    def product_filter(name: str) -> bool:
        items = alice.get("/api/advisories/", params={"product": name}).json()["items"]
        return any(i["id"] == a for i in items)

    def events() -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(AdvisoryEvent).where(AdvisoryEvent.advisory_id == a))

    def advisory_dates():
        with SessionLocal() as db:
            adv = db.get(Advisory, a)
            return adv.updated_at, adv.published_at

    def audits() -> list:
        with SessionLocal() as db:
            return db.execute(
                select(AuditLog.action, AuditLog.entity_id, AuditLog.user_id, AuditLog.changes)
                .where(AuditLog.entity_type == "ADVISORY_PRODUCT").order_by(AuditLog.id)
            ).all()

    all_counted = {"monitoring": True, "priority": True, "today": True, "review_queue": True}
    none_counted = {k: False for k in all_counted}
    events_before, dates_before = events(), advisory_dates()

    # ------------------------------------------------------------------
    print("Vendor data only")
    names = [p["product"] for p in detail()["products"]]
    check("vendor products, vendor order", names == ["Gateway", "Agent"], str(names))
    check("all vendor-sourced, nothing hidden",
          all(p["source"] == "vendor" and p["edited_fields"] == [] for p in detail()["products"])
          and detail()["hidden_products"] == [])
    check("counted everywhere (Gateway is monitored)", counted() == all_counted, str(counted()))
    check("product filter: Gateway", product_filter("Gateway"))

    # ------------------------------------------------------------------
    print("Hide")
    response = alice.post(f"{base}/{ids['Gateway']}/hide")
    check("hide Gateway", response.status_code == 204, str(response.status_code))
    d = detail()
    check("Gateway gone from products", "Gateway" not in [p["product"] for p in d["products"]])
    hidden = d["hidden_products"]
    check("... listed as hidden, by Alice, with the vendor's values",
          len(hidden) == 1 and hidden[0]["product"] == "Gateway" and hidden[0]["hidden_by"] == ALICE
          and hidden[0]["vendor"]["affected_versions"] == ["7.0"], str(hidden))
    check("no longer counted anywhere", counted() == none_counted, str(counted()))
    check("product filter: Gateway no longer matches", not product_filter("Gateway"))

    # ------------------------------------------------------------------
    print("Add")
    options = {o["product"] for o in alice.get(f"/api/advisories/{a}/product-options").json()}
    check("options: the vendor's products not on the advisory (hidden one included)",
          options == {"Gateway", "Console", "Spare"}, str(options))
    check("options search", [o["product"] for o in alice.get(
        f"/api/advisories/{a}/product-options", params={"search": "cons"}).json()] == ["Console"])
    response = bob.put(f"{base}/{ids['Console']}",
                       json={"status": "under_investigation", "affected_versions": ["5.0", " 5.0 ", "", "5.1"],
                             "updated_by": "Mallory"})
    check("Bob adds Console", response.status_code == 204, str(response.status_code))
    console = product("Console")
    check("Console added: status, versions cleaned up, by Bob (sent name ignored)",
          console is not None and console["source"] == "added"
          and console["status"] == "under_investigation"
          and console["affected_versions"] == ["5.0", "5.1"]
          and console["updated_by"] == BOB and console["vendor"] is None, str(console))
    check("counted again (Console is monitored)", counted() == all_counted, str(counted()))
    check("product filter: Console matches", product_filter("Console"))
    response = alice.put(f"{base}/{ids['OtherThing']}", json={"status": "affected"})
    check("another vendor's product: 404", response.status_code == 404, str(response.status_code))
    response = alice.put(f"{base}/999999", json={"status": "affected"})
    check("unknown product: 404", response.status_code == 404, str(response.status_code))

    # ------------------------------------------------------------------
    print("Edit")
    response = alice.put(f"{base}/{ids['Agent']}", json={
        "status": "affected", "affected_versions": ["2.0", "2.1", "2.2"],
        "not_affected_versions": ["3.0"], "remediation": "Patch 2.3"})
    check("edit Agent", response.status_code == 204, str(response.status_code))
    agent = product("Agent")
    check("only fields that differ from the vendor are edits",
          agent["edited_fields"] == ["affected_versions", "remediation"], str(agent["edited_fields"]))
    check("effective values, vendor's originals kept",
          agent["affected_versions"] == ["2.0", "2.1", "2.2"] and agent["remediation"] == "Patch 2.3"
          and agent["vendor"]["affected_versions"] == ["2.0", "2.1"] and agent["vendor"]["remediation"] is None,
          str(agent))
    check("edited by Alice, with a date", agent["source"] == "edited" and agent["updated_by"] == ALICE
          and agent["updated_at"])
    response = alice.put(f"{base}/{ids['Agent']}", json={"status": "bogus"})
    check("bad status: 400", response.status_code == 400, str(response.status_code))
    response = alice.put(f"{base}/{ids['Agent']}", json={"affected_versions": ["2.0", "2.1"], "remediation": ""})
    agent = product("Agent")
    check("values equal to the vendor's again: no longer edited, override removed",
          agent["source"] == "vendor" and agent["edited_fields"] == [], str(agent))
    with SessionLocal() as db:
        left = db.scalar(select(func.count()).select_from(AdvisoryProductOverride)
                         .where(AdvisoryProductOverride.product_id == ids["Agent"]))
    check("... no override row left", left == 0, str(left))
    alice.put(f"{base}/{ids['Agent']}", json={"status": "not_affected", "remediation": "Not shipped in EU"})

    # not_affected on a monitored product stops it counting.
    alice.put(f"{base}/{ids['Console']}", json={"status": "not_affected"})
    check("Console not_affected: no longer counted", counted() == none_counted, str(counted()))
    alice.put(f"{base}/{ids['Console']}", json={"status": "affected"})
    check("Console affected again: counted", counted() == all_counted, str(counted()))

    # ------------------------------------------------------------------
    print("Not a vendor update; audit log")
    check("no advisory events made by analyst changes", events() == events_before,
          f"{events()} vs {events_before}")
    check("advisory's own dates unchanged", advisory_dates() == dates_before)
    entries = audits()
    actions = [e.action for e in entries]
    check("every change audited",
          actions == ["PRODUCT_HIDE", "PRODUCT_ADD", "PRODUCT_EDIT", "PRODUCT_EDIT", "PRODUCT_EDIT",
                      "PRODUCT_EDIT", "PRODUCT_EDIT"], str(actions))
    check("audit entries name the session's user",
          [e.user_id for e in entries][:2] == [user_ids[ALICE], user_ids[BOB]], str([e.user_id for e in entries]))
    first = entries[0]
    check("audit entry: advisory:product, old and new values",
          first.entity_id == f"{a}:{ids['Gateway']}" and first.changes["new"] == {"hidden": True}
          and first.changes["old"]["affected_versions"] == ["7.0"], str(first))
    check("failed requests not audited", "bogus" not in str([e.changes for e in entries]))

    # ------------------------------------------------------------------
    print("Collector run underneath")
    with SessionLocal() as db:
        save_advisory_record(db, record([
            ProductImpact(name="Gateway", affected_versions=["7.0", "7.0.1"]),
            ProductImpact(name="Agent", affected_versions=["2.0", "2.1", "2.5"], remediation="Upgrade to 2.6"),
        ], now))
        db.commit()
    agent = product("Agent")
    check("Agent: analyst's status and remediation kept, vendor's new versions show",
          agent["status"] == "not_affected" and agent["remediation"] == "Not shipped in EU"
          and agent["affected_versions"] == ["2.0", "2.1", "2.5"]
          and agent["vendor"]["remediation"] == "Upgrade to 2.6", str(agent))
    d = detail()
    check("Gateway still hidden; vendor's new versions underneath",
          d["hidden_products"][0]["vendor"]["affected_versions"] == ["7.0", "7.0.1"], str(d["hidden_products"]))
    check("Console still added", product("Console")["source"] == "added")

    with SessionLocal() as db:
        save_advisory_record(db, record([ProductImpact(name="Gateway", affected_versions=["7.0"])],
                                        now + timedelta(minutes=1)))
        db.commit()
    agent = product("Agent")
    check("vendor drops Agent: the analyst's edit keeps it (as added)",
          agent is not None and agent["source"] == "added" and agent["status"] == "not_affected", str(agent))

    # ------------------------------------------------------------------
    print("Revert")
    response = alice.delete(f"{base}/{ids['Gateway']}/override")
    check("revert Gateway", response.status_code == 204, str(response.status_code))
    gateway = product("Gateway")
    check("Gateway back with the vendor's values",
          gateway is not None and gateway["source"] == "vendor" and gateway["affected_versions"] == ["7.0"]
          and detail()["hidden_products"] == [], str(gateway))
    alice.delete(f"{base}/{ids['Agent']}/override")
    check("revert Agent (vendor no longer lists it): gone", product("Agent") is None)
    response = alice.delete(f"{base}/{ids['Spare']}/override")
    check("revert without changes: 404", response.status_code == 404, str(response.status_code))
    response = alice.post(f"{base}/{ids['Console']}/hide")
    check("'hide' an added product removes it", response.status_code == 204 and product("Console") is None)
    check("last actions audited", [e.action for e in audits()][-3:] ==
          ["PRODUCT_REVERT", "PRODUCT_REVERT", "PRODUCT_REVERT"], str([e.action for e in audits()][-3:]))

    # ------------------------------------------------------------------
    print("No session")
    for method, path in [("PUT", f"{base}/{ids['Spare']}"), ("POST", f"{base}/{ids['Gateway']}/hide"),
                         ("DELETE", f"{base}/{ids['Gateway']}/override"),
                         ("GET", f"/api/advisories/{a}/product-options")]:
        response = anonymous.request(method, path, json={"status": "affected"} if method == "PUT" else None)
        check(f"{method} {path.split('/products')[-1] or path} without session: 401",
              response.status_code == 401, str(response.status_code))
    with SessionLocal() as db:
        count = db.scalar(select(func.count()).select_from(AdvisoryProductOverride))
    check("nothing saved by them", count == 0, str(count))

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_advisory_product_overrides() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
