"""
Text too long for its column, and one advisory that can't be saved.

VMware failed every run from 24.11.2026 with "value too long for type
character varying(500)": Broadcom's synopsis of VMSA-2026-0011 lists all
24 CVEs, a 522-character title. On a throwaway PostgreSQL instance
(started and stopped by the test, in a temporary folder; the real
database server is never touched -- PostgreSQL, because SQLite doesn't
enforce VARCHAR lengths), with fake data only:

- fit_text: cut at the limit, ending with "…"; short text unchanged
- a fake 1,000-character title is saved as 500 characters ending "…"
  (the same failure without the fix), the full title kept in
  source_data["full_values"]; a too long product name the same (200)
- saving the same record again is no "Updated" change
- a too long advisory ID isn't cut (two IDs could become one): that
  record fails alone
- save_advisory_records with on_error: a record that fails (too long ID,
  or a database error after its rows were written) is rolled back alone
  and reported; the records before and after it are saved
- without on_error: all or nothing, as before
- run_collector: a long title is saved, a bad record is an issue
  ("partial"), the run doesn't fail and the rest is saved

    .venv/bin/python tests/test_long_text_fit.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


def main() -> int:
    tmp = temp_dir("longtext-")
    url, stop = start_postgres(tmp)
    try:
        return run(url)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str) -> int:
    os.environ["DATABASE_URL"] = url
    sys.path.insert(0, str(REPO))

    from sqlalchemy import func, select

    from app.collectors.base import BaseCollector
    from app.db.base import Base
    from app.db.models import CVE, Advisory, AdvisoryEvent, CollectorRun, Product
    from app.db.session import SessionLocal, engine
    from app.models.advisory import AdvisoryRecord, CVEImpact, ProductImpact
    from app.services import advisory_persistence as persistence
    from app.services.advisory_persistence import (
        fit_text,
        save_advisory_record,
        save_advisory_records,
    )
    from app.services.collector_runner import run_collector

    if engine.url.port is None or str(engine.url.port) not in url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the throwaway server.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    now = datetime.now(timezone.utc)
    cves = [f"CVE-2026-1239{n:02d}" for n in range(3, 27)]
    long_title = (
        "Fake VMware ESX, vCenter, Workstation, Fusion, Tools, and Avi Load Balancer updates "
        f"address multiple vulnerabilities ({', '.join(cves)}) " + "x" * 600
    )[:1000]
    long_product = "Fake VMware product " + "y" * 300

    def record(advisory_id: str, title: str = "Fake advisory", **extra) -> AdvisoryRecord:
        return AdvisoryRecord(
            vendor="Fake VMware", advisory_id=advisory_id, title=title,
            cves=extra.pop("cves", ["CVE-2026-90001"]),
            cve_details=extra.pop("cve_details", []),
            products=extra.pop("products", [ProductImpact(name="Fake product")]),
            cvss=9.8, published_at=now, updated_at=now,
            source_url="https://example.invalid/fake", source_type="html",
            source_data={"fake": True}, collected_at=now, **extra,
        )

    # ------------------------------------------------------------------
    print("fit_text")
    cut = fit_text("a" * 600, 500)
    check("cut to the limit", len(cut) == 500, str(len(cut)))
    check("ends with …", cut.endswith("…"))
    check("short text unchanged", fit_text("short", 500) == "short")
    check("exactly the limit unchanged", fit_text("b" * 500, 500) == "b" * 500)
    check("None stays None", fit_text(None, 500) is None)

    # ------------------------------------------------------------------
    print("The failure itself (no cut): PostgreSQL refuses a 1,000-character title")
    refused = False
    with SessionLocal() as db:
        try:
            original_fit = persistence._fit_to_columns
            persistence._fit_to_columns = lambda value: value
            save_advisory_record(db, record("FAKE-NOCUT", long_title))
        except Exception as exc:
            refused = "value too long for type character varying(500)" in str(exc)
        finally:
            persistence._fit_to_columns = original_fit
            db.rollback()
    check("value too long for type character varying(500)", refused)

    # ------------------------------------------------------------------
    print("Long title and product name are cut, full values kept")
    long_record = record(
        "FAKE-VMSA-0011", long_title, cves=cves,
        cve_details=[CVEImpact(cve_id=cve, cvss=9.8) for cve in cves],
        products=[ProductImpact(name=long_product), ProductImpact(name="Fake product")],
    )
    with SessionLocal() as db:
        save_advisory_records(db, [long_record])
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "FAKE-VMSA-0011"))
        check("saved", advisory is not None)
        check("title 500 characters", len(advisory.title) == 500, str(len(advisory.title)))
        check("title ends with …", advisory.title.endswith("…"))
        check("title is the start of the original", long_title.startswith(advisory.title[:-1]))
        full = (advisory.source_data or {}).get("full_values") or {}
        check("full title in source_data", full.get("title") == long_title)
        check("full product name in source_data", full.get("products") == [long_product], str(full.get("products")))
        check("vendor's raw data kept", advisory.source_data.get("fake") is True)
        names = sorted(link.product.name for link in advisory.product_links)
        check("product name cut to 200", any(len(n) == 200 and n.endswith("…") for n in names), str([len(n) for n in names]))
        check("other product unchanged", "Fake product" in names)
        check("all 24 CVEs linked", len(advisory.cve_links) == 24, str(len(advisory.cve_links)))

    with SessionLocal() as db:
        save_advisory_records(db, [long_record.model_copy(update={"collected_at": datetime.now(timezone.utc)})])
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "FAKE-VMSA-0011"))
        updates = db.scalar(select(func.count()).select_from(AdvisoryEvent).where(
            AdvisoryEvent.advisory_id == advisory.id, AdvisoryEvent.event_type == "updated"))
        check("saving it again is no change", updates == 0, str(updates))

    short_record = record("FAKE-SHORT", "Fake short title")
    with SessionLocal() as db:
        save_advisory_records(db, [short_record])
        saved = db.scalar(select(Advisory).where(Advisory.advisory_id == "FAKE-SHORT"))
        check("short title: no full_values", "full_values" not in (saved.source_data or {}))

    # ------------------------------------------------------------------
    print("One bad advisory, the others saved (on_error)")
    long_id = "FAKE-" + "9" * 150
    original_save = persistence.save_advisory_record

    def save_then_fail(db, item):
        advisory = original_save(db, item)
        if item.advisory_id == "FAKE-BOOM":
            raise RuntimeError("fake database error after the rows were written")
        return advisory

    reported: list[tuple[str, str]] = []
    persistence.save_advisory_record = save_then_fail
    try:
        with SessionLocal() as db:
            saved = save_advisory_records(
                db,
                [
                    record("FAKE-GOOD-1"),
                    record(long_id),
                    record("FAKE-BOOM", cves=["CVE-2026-90099"], products=[ProductImpact(name="Fake boom product")]),
                    record("FAKE-GOOD-2", long_title),
                ],
                on_error=lambda item, exc: reported.append((item.advisory_id, persistence.save_error_message(exc))),
            )
            check("two saved", len(saved) == 2, str(len(saved)))
    finally:
        persistence.save_advisory_record = original_save
    with SessionLocal() as db:
        ids = set(db.scalars(select(Advisory.advisory_id)))
        check("records before and after the bad ones saved", {"FAKE-GOOD-1", "FAKE-GOOD-2"} <= ids)
        check("too long ID not saved (not cut)", not any(i.startswith("FAKE-999") for i in ids))
        check("failed record rolled back", "FAKE-BOOM" not in ids)
        check("failed record's new CVE rolled back",
              db.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-90099")) is None)
        check("failed record's new product rolled back",
              db.scalar(select(Product).where(Product.name == "Fake boom product")) is None)
    check("both reported", [item for item, _ in reported] == [long_id, "FAKE-BOOM"], str(reported))
    check("ID message says why", "longer than its column (100)" in reported[0][1], reported[0][1])
    check("message is short (no SQL)", all(len(m) < 300 and "[SQL" not in m for _, m in reported))

    # ------------------------------------------------------------------
    print("Without on_error: all or nothing, as before")
    raised = False
    with SessionLocal() as db:
        try:
            save_advisory_records(db, [record("FAKE-ATOMIC-1"), record(long_id)])
        except ValueError:
            raised = True
    check("raises", raised)
    with SessionLocal() as db:
        check("nothing saved", db.scalar(select(Advisory).where(Advisory.advisory_id == "FAKE-ATOMIC-1")) is None)

    # ------------------------------------------------------------------
    print("run_collector: partial, not failed")

    class FakeCollector(BaseCollector):
        vendor = "Fake VMware"

        def fetch(self):
            return [
                record("FAKE-RUN-1", long_title),
                record(long_id),
                record("FAKE-RUN-2"),
            ]

    collector = FakeCollector()
    result = run_collector(collector)
    check("status partial", result.status == "partial", result.status)
    check("3 fetched, 2 saved", (result.fetched_count, result.saved_count) == (3, 2),
          f"{result.fetched_count} {result.saved_count}")
    check("one issue for the bad record", result.issue_count == 1 and collector.issues[0].item_id == long_id,
          str(collector.issues))
    with SessionLocal() as db:
        run = db.scalars(select(CollectorRun).order_by(CollectorRun.id.desc())).first()
        check("run saved as partial with the issue", run.status == "partial" and "not saved" in (run.error_message or ""),
              f"{run.status} {run.error_message}")
        title = db.scalar(select(Advisory.title).where(Advisory.advisory_id == "FAKE-RUN-1"))
        check("long title saved cut", title is not None and len(title) == 500)

    print()
    if failures:
        print(f"{len(failures)} check(s) failed: {failures}")
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
