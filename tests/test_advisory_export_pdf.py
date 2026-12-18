"""
Advisories page: "Export PDF" (GET /api/advisories/export.pdf).

- login required; every role (CVE, Delivery, Control room) may export
- the same filters and order as the list (GET /api/advisories/), every
  matching advisory, not just one page
- the columns, "+N more" for long CVE / product lists, dates dd-mm-yyyy,
  CVSS / severity overrides as on the screen, effective products only
- the header: the filters in words, the number of results, who
- an empty result is still a PDF; more than 5,000 matches is refused with
  a message asking to narrow the filters
- the file name advisories_<date>.pdf

The PDF's text is read with the standard library only (zlib), no PDF
package needed. Runs the FastAPI app in-process against a throwaway SQLite
database with fake data only -- never the production database or the
running services.

    .venv/bin/python tests/test_advisory_export_pdf.py
"""

import base64
import os
import re
import subprocess
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

PASSWORD = "correct horse battery staple 42"
EXPORT = "/api/advisories/export.pdf"


def pdf_text(content: bytes) -> str:
    """The text drawn in a PDF (reportlab's: literal strings in ASCII85 +
    Flate streams), as one whitespace-normalised string."""
    pieces = []
    for match in re.finditer(rb"/Filter \[ /ASCII85Decode /FlateDecode \].*?stream\r?\n(.*?)endstream",
                             content, re.S):
        data = zlib.decompress(base64.a85decode(match.group(1).strip().removesuffix(b"~>")))
        for literal in re.findall(rb"\(((?:\\.|[^\\)])*)\)\s*Tj", data):
            text = re.sub(rb"\\([0-7]{1,3})", lambda m: bytes([int(m.group(1), 8)]), literal)
            text = re.sub(rb"\\(.)", rb"\1", text)
            pieces.append(text.decode("cp1252"))
    return re.sub(r"\s+", " ", " ".join(pieces))


def main() -> int:
    db_path = temp_dir("exportpdf-") / "test.db"

    # Must be set before the app (and its engine) is imported.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient

    from app.db.base import Base
    from app.db.models import (
        CVE,
        Advisory,
        AdvisoryCVE,
        AdvisoryProduct,
        AdvisoryProductOverride,
        AdvisoryTracking,
        Product,
        Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.advisory_events import LOCAL_TZ
    from app.services.auth import create_user

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    Base.metadata.create_all(engine)

    def at(day: int, hour: int = 0) -> datetime:
        return datetime(2026, 10, day, hour, tzinfo=timezone.utc)

    with SessionLocal() as db:
        for username, role in (("cve user", "cve"), ("delivery user", "delivery"),
                               ("control room user", "control_room")):
            create_user(db, username=username, password=PASSWORD, role=role)
        vendors = {name: Vendor(name=name) for name in ("Alpha", "Beta")}
        db.add_all(vendors.values())
        db.flush()
        advisories = {}
        # (vendor, id, severity, cvss, published, updated)
        for vendor, advisory_id, severity, cvss, published, updated in (
            ("Alpha", "A-1", "Critical", 9.8, at(2, 10), at(3)),
            ("Alpha", "A-2", "Low", 3.1, at(5), at(20, 23)),
            ("Alpha", "A-3", "Critical", 9.1, at(8), at(8)),
            ("Beta", "B-1", "High", 7.5, at(12), at(12)),
            ("Beta", "B-2", "Critical", 10.0, datetime(2026, 9, 1, tzinfo=timezone.utc),
             datetime(2026, 9, 1, tzinfo=timezone.utc)),
        ):
            advisories[advisory_id] = Advisory(
                vendor_id=vendors[vendor].id, advisory_id=advisory_id, title=f"Title of {advisory_id}",
                severity=severity, cvss=cvss, published_at=published, updated_at=updated,
                source_url=f"https://example.com/{advisory_id}", source_type="html", collected_at=at(20),
            )
        db.add_all(advisories.values())
        db.flush()

        # A-1: five CVEs (three shown, "+2 more"), and five products: one
        # not affected and one hidden (left out), one added by an analyst.
        for n in range(1, 6):
            cve = CVE(cve_id=f"CVE-2026-000{n}")
            db.add(cve)
            db.flush()
            db.add(AdvisoryCVE(advisory_id=advisories["A-1"].id, cve_id=cve.id))
        products = {}
        for name in ("Router", "Switch", "Firewall", "Old Box", "Wrong One", "Added One", "Gateway"):
            products[name] = Product(vendor_id=vendors["Alpha"].id, name=name)
        db.add_all(products.values())
        db.flush()
        for name, status in (("Router", "affected"), ("Switch", "affected"), ("Firewall", "affected"),
                             ("Gateway", "under_investigation"), ("Old Box", "not_affected"),
                             ("Wrong One", "affected")):
            db.add(AdvisoryProduct(advisory_id=advisories["A-1"].id, product_id=products[name].id,
                                   status=status))
        db.add(AdvisoryProductOverride(advisory_id=advisories["A-1"].id, product_id=products["Wrong One"].id,
                                       hidden=True, updated_by="cve user"))
        db.add(AdvisoryProductOverride(advisory_id=advisories["A-1"].id, product_id=products["Added One"].id,
                                       updated_by="cve user"))
        # A-3: two products, both shown. B-1: an analyst's CVSS / severity.
        for name in ("Router", "Switch"):
            db.add(AdvisoryProduct(advisory_id=advisories["A-3"].id, product_id=products[name].id))
        db.add(AdvisoryTracking(advisory_id=advisories["B-1"].id, cvss_override=4.2,
                                severity_override="Medium", status="REVIEWING"))
        db.commit()

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def login(username: str) -> TestClient:
        client = TestClient(app)
        response = client.post("/api/auth/login", data={"username": username, "password": PASSWORD},
                               follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return client

    print("Login and roles")
    response = TestClient(app).get(EXPORT)
    check("no session: 401", response.status_code == 401, str(response.status_code))
    for username in ("cve user", "delivery user", "control room user"):
        response = login(username).get(EXPORT)
        check(f"{username}: a PDF", response.status_code == 200
              and response.headers["content-type"] == "application/pdf"
              and response.content.startswith(b"%PDF-"), str(response.status_code))
        check(f"{username}: named in the header", f"by {username}" in pdf_text(response.content))

    client = login("cve user")
    response = client.get(EXPORT)
    today = datetime.now(LOCAL_TZ).date().isoformat()
    check("file name advisories_<today>.pdf",
          response.headers["content-disposition"] == f'attachment; filename="advisories_{today}.pdf"',
          response.headers["content-disposition"])

    print("Same filters and order as the list")

    def list_ids(params) -> list[str]:
        data = client.get("/api/advisories/", params=list(params) + [("limit", 200)]).json()
        return [item["advisory_id"] for item in data["items"]]

    def pdf_ids(params) -> list[str]:
        text = pdf_text(client.get(EXPORT, params=params).content)
        # The Advisory column's number, not its title ("Title of A-1").
        return re.findall(r"(?<!of )\b[AB]-\d\b", text)

    for label, params in (
        ("no filters", []),
        ("two vendors", [("vendor", "Alpha"), ("vendor", "Beta")]),
        ("severity", [("severity", "critical")]),
        ("severity override (Medium)", [("severity", "Medium")]),
        ("min CVSS", [("min_cvss", 9)]),
        ("search", [("search", "of a-")]),
        ("CVE search", [("search", "CVE-2026-0003")]),
        ("product (hidden one doesn't match)", [("product", "Wrong One")]),
        ("product (added one matches)", [("product", "added one")]),
        ("published range", [("published_from", "2026-10-01"), ("published_to", "2026-10-08")]),
        ("published or updated", [("published_from", "2026-10-01"), ("published_to", "2026-10-04"),
                                  ("updated_from", "2026-10-20"), ("updated_to", "2026-10-22")]),
        ("status", [("workflow_status", "REVIEWING")]),
        ("sort by CVSS ascending", [("sort_by", "cvss"), ("sort_order", "asc")]),
        ("sort by updated", [("sort_by", "updated_at")]),
        ("last 366 days", [("last_days", 366)]),
    ):
        expected, found = list_ids(params), pdf_ids(params)
        check(f"{label}: {expected}", found == expected, f"PDF {found}")

    response = client.get(EXPORT, params={"min_cvss": 11})
    check("an invalid filter is refused as by the list", response.status_code == 422,
          str(response.status_code))

    print("Columns and header")
    text = pdf_text(client.get(EXPORT, params=[("vendor", "Alpha"), ("severity", "Critical"),
                                               ("published_from", "2026-10-01"),
                                               ("published_to", "2026-10-22")]).content)
    check("the column headers", all(header in text for header in (
        "Advisory", "Vendor", "CVSS", "Severity", "CVEs", "Affected products", "Published", "Updated")))
    check("Advisories export title", "Advisories export" in text)
    check("filters in words",
          "Vendor: Alpha · Severity: Critical · Published 01-10-2026 to 22-10-2026" in text, text[:300])
    check("number of results", "Results: 2" in text, text[:300])
    check("generated on dd-mm-yyyy HH:MM",
          re.search(r"Generated on \d\d-\d\d-\d{4} \d\d:\d\d by cve user", text) is not None, text[:300])
    check("page numbers", "Page 1 of 1" in text)
    check("A-1 title", "Title of A-1" in text)
    check("CVEs: three, then +2 more",
          "CVE-2026-0001, CVE-2026-0002, CVE-2026-0003 +2 more" in text, text)
    check("products: effective, by name, three then +N more",
          "Added One, Firewall, Gateway +2 more" in text, text)
    check("products of A-3", "Router, Switch" in text)
    check("published date dd-mm-yyyy (Italian day)", "02-10-2026" in text)
    check("CVSS 9.8", "9.8" in text)

    text = pdf_text(client.get(EXPORT, params={"vendor": "Beta"}).content)
    check("CVSS / severity override shown as on the screen", "4.2" in text and "Medium" in text, text)
    check("vendor CVSS not shown when overridden", "7.5" not in text)
    text = pdf_text(client.get(EXPORT, params={"vendor": "Alpha", "sort_by": "updated_at"}).content)
    check("updated 20-10-2026 23:00 UTC is 21-10-2026 in Italy", "21-10-2026" in text, text)

    text = pdf_text(client.get(EXPORT).content)
    check("no filters: said so", "Filters: None (all advisories)" in text, text[:200])
    text = pdf_text(client.get(EXPORT, params={"last_days": 7, "relevant_only": True,
                                               "detected_today": True}).content)
    check("presets in words", "Published or updated in the last 7 days" in text
          and "Monitored products only" in text and "Detected by our system today" in text, text[:400])

    print("Empty result")
    response = client.get(EXPORT, params={"search": "nothing matches this"})
    text = pdf_text(response.content)
    check("still a PDF", response.status_code == 200 and response.content.startswith(b"%PDF-"))
    check("says so", "Results: 0" in text and "No advisories match these filters." in text, text)

    print("The 5,000 limit")
    with SessionLocal() as db:
        vendor = Vendor(name="Bulk")
        db.add(vendor)
        db.flush()
        db.add_all(
            Advisory(vendor_id=vendor.id, advisory_id=f"BULK-{n:05d}", title=f"Bulk advisory {n}",
                     severity="Low", published_at=at(15), updated_at=at(15),
                     source_url=f"https://example.com/bulk/{n}", source_type="html", collected_at=at(20))
            for n in range(5000)
        )
        db.commit()

    response = client.get(EXPORT, params={"vendor": "Bulk"})
    text = pdf_text(response.content)
    check("exactly 5,000: exported", response.status_code == 200 and "Results: 5,000" in text,
          str(response.status_code))
    check("... every one of them (not one page)", len(set(re.findall(r"BULK-\d{5}", text))) == 5000)
    check("... header row on every page",
          text.count("Affected products") == int(re.search(r"Page 1 of (\d+)", text).group(1)))

    response = client.get(EXPORT, params=[("vendor", "Bulk"), ("vendor", "Alpha")])
    check("5,003: refused with 422", response.status_code == 422, str(response.status_code))
    check("... asking to narrow the filters", response.json().get("detail") ==
          "5,003 advisories match; the PDF export is limited to 5,000. Narrow the filters and try again.",
          str(response.json()))

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


def test_advisory_export_pdf() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
