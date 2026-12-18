"""
Dashboard "To check" card and the Advisories page's "Has potentially
affected clients" filter (app/services/advisory_relevance.py,
dashboard/dashboard/states/dashboard_state.py).

On a throwaway PostgreSQL instance with fake data and throwaway keys only:

- the card's query (TO_CHECK_PARAMS): New advisories whose vendor at
  least one client has, newest detected first; monitoring not needed;
  no client -> excluded; decided (Reviewing, Completed, Not applicable
  by hand) and auto-closed ones -> excluded
- "Show all" (TO_CHECK_HREF, read by the Advisories page's own URL code)
  sends the same API parameters: the page total equals the card count
- each row: how many clients could be affected (a count; no client
  value anywhere in the response) and the detected date
- the filter in saved searches and the PDF export (described in words)

    .venv/bin/python tests/test_to_check_card.py
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
MARK = "ZZ-CLIENT-MARK-4417"


def main() -> int:
    tmp = temp_dir("to-check-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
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
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2

    from fastapi.testclient import TestClient

    from app.db.models import (
        Advisory, AdvisoryEvent, AdvisoryProduct, AdvisoryTracking, Client, ClientVendor, MonitoredProduct,
        Product, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.advisory_export import describe_filters
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username="Fake Analyst", password=PASSWORD)
        two, one, none = Vendor(name="TwoClients"), Vendor(name="OneClient"), Vendor(name="NoClient")
        db.add_all([two, one, none])
        db.flush()
        x, y = Client(name=f"Fake X {MARK}"), Client(name=f"Fake Y {MARK}")
        db.add_all([x, y])
        db.flush()
        db.add_all([ClientVendor(client_id=x.id, vendor_id=two.id, remediation_notes=f"n {MARK}"),
                    ClientVendor(client_id=y.id, vendor_id=two.id),
                    ClientVendor(client_id=x.id, vendor_id=one.id)])

        ids: dict[str, int] = {}

        def advisory(key: str, vendor: Vendor, hours_ago: int, status: str | None = None, **tracking):
            a = Advisory(vendor_id=vendor.id, advisory_id=key, title=f"Title {key}", cvss=7.5, severity="High",
                         published_at=now, updated_at=now, source_url=f"https://example.com/{key}",
                         source_type="html", collected_at=now, created_at=now - timedelta(days=30))
            db.add(a)
            db.flush()
            db.add(AdvisoryEvent(advisory_id=a.id, event_type="created",
                                 detected_at=now - timedelta(hours=hours_ago), visible_change=True))
            if status:
                db.add(AdvisoryTracking(advisory_id=a.id, status=status, **tracking))
            ids[key] = a.id

        advisory("NEW-OLD", two, 50)                        # in, oldest
        advisory("NEW-ONE", one, 10, "NEW")                 # in, tracking row still New
        advisory("NEW-MONITORED", two, 5)                   # in, newest, monitored
        advisory("NEW-NOCLIENT", none, 1)                   # out: no client has the vendor
        advisory("REVIEWING", two, 2, "REVIEWING")          # out: decided
        advisory("COMPLETED", two, 2, "COMPLETED")          # out
        advisory("NA-BY-HAND", two, 2, "NOT_APPLICABLE")    # out
        advisory("AUTO-CLOSED", two, 2, "NOT_APPLICABLE", auto_closed_at=now)  # out
        db.flush()
        product = Product(vendor_id=two.id, name="Watched product")
        db.add(product)
        db.flush()
        db.add_all([AdvisoryProduct(advisory_id=ids["NEW-MONITORED"], product_id=product.id),
                    MonitoredProduct(product_id=product.id, enabled=True)])
        db.commit()

    analyst = TestClient(app)
    analyst.post("/api/auth/login", data={"username": "Fake Analyst", "password": PASSWORD}, follow_redirects=False)

    from dashboard.pages.dashboard_page import TO_CHECK_HREF
    from dashboard.states.advisories import AdvisoriesState
    from dashboard.states.dashboard_state import TO_CHECK_PARAMS, TO_CHECK_ROWS, _to_check_row

    # ------------------------------------------------------------------
    print("The card's query")
    card = analyst.get("/api/advisories/", params={**TO_CHECK_PARAMS, "limit": TO_CHECK_ROWS, "offset": 0})
    data = card.json()
    order = [item["advisory_id"] for item in data.get("items", [])]
    check("New + a client has the vendor, newest detected first; monitoring not needed",
          card.status_code == 200 and data["total"] == 3 and order == ["NEW-MONITORED", "NEW-ONE", "NEW-OLD"],
          f"{card.status_code} {data.get('total')} {order}")
    check("no client / decided / auto-closed: excluded", not {"NEW-NOCLIENT", "REVIEWING", "COMPLETED",
                                                               "NA-BY-HAND", "AUTO-CLOSED"} & set(order))
    check("counts of potentially affected clients per row",
          [item["potential_clients"] for item in data["items"]] == [2, 1, 2])
    rows = [_to_check_row(item) for item in data["items"]]
    check("row: ID, vendor, title, CVSS / severity, clients, detected date",
          rows[0]["advisory_id"] == "NEW-MONITORED" and rows[0]["vendor"] == "TwoClients"
          and rows[0]["cvss"] == "CVSS 7.5" and rows[0]["severity"] == "High"
          and rows[0]["clients"] == "2 clients" and rows[1]["clients"] == "1 client"
          and rows[0]["detected"] != "" and rows[0]["href"] == f"/advisories/{ids['NEW-MONITORED']}", str(rows[0]))
    check("no client value in the response", MARK not in card.text)
    monitored = analyst.get("/api/advisories/", params={**TO_CHECK_PARAMS, "relevant_only": True}).json()
    check("(monitoring would have hidden two of them)", monitored["total"] == 1)

    # ------------------------------------------------------------------
    print('"Show all": the Advisories page with the same filters')
    page = SimpleNamespace(page_size=20)
    AdvisoriesState._reset_filters(page)
    AdvisoriesState._apply_url(page, parse_qs(urlparse(TO_CHECK_HREF).query))
    params = AdvisoriesState._filter_params(page)
    check("the page's parameters are the card's", params == TO_CHECK_PARAMS, str(params))
    check("monitoring off on the page", page.relevant_only is False)
    listed = analyst.get("/api/advisories/", params={**params, "limit": page.page_size, "offset": 0}).json()
    check("page total = card count", listed["total"] == data["total"], f"{listed['total']} vs {data['total']}")
    check("the URL keeps it (Back / reload)",
          ("potential_clients", "1") in AdvisoriesState._url_pairs(page)
          and ("sort", "detected_at") in AdvisoriesState._url_pairs(page))
    AdvisoriesState._reset_filters(page)
    check("Clear filters / the badge's x turns it off", page.potential_clients is False)

    # ------------------------------------------------------------------
    print("Saved searches and Export PDF")
    response = analyst.post("/api/saved-searches/", json={"name": "to check", "filters": {
        "relevant_only": False, "workflow_status": "NEW", "potential_clients": True, "sort_by": "detected_at"}})
    saved = analyst.get(f"/api/saved-searches/{response.json().get('id')}").json()
    check("saved search keeps the filter", response.status_code in (200, 201)
          and saved["filters"].get("potential_clients") is True, response.text[:200])
    pdf = analyst.get("/api/advisories/export.pdf", params=TO_CHECK_PARAMS)
    check("Export PDF with the filter: a PDF", pdf.status_code == 200 and pdf.content[:4] == b"%PDF",
          f"{pdf.status_code} {pdf.text[:200] if pdf.status_code != 200 else ''}")
    check("... the filter described in its header",
          "Has potentially affected clients" in describe_filters({"potential_clients": True}))

    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("All passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
