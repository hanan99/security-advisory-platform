"""
The monthly product sync (app/services/product_sync.py,
app/scripts/sync_products.py) and what shows it.

- names: junk refused (versions, generic words, sentences, "and N
  more"), versions trimmed, one near-duplicate rule (case, spacing,
  vendor prefix)
- a vendor's live list: a new name is added (monitoring off, marked
  "vendor_list"), a near-duplicate of an existing product isn't
- advisories since the window start: a name the collector dropped is
  added (marked with the advisory), the advisory linked
  (added_by_product_sync); older advisories aren't read
- one Recent Changes entry per product added, by "system"
- dry run: counts only, nothing saved or recorded
- a second run adds nothing, no second entry or link
- re-collecting the advisory keeps the sync's link and records no
  product change for it
- Cisco: a record whose products didn't load keeps the existing links
  (and records no product change); a normal record still drops them
- a list or advisory that can't be read: partial / failed, fixed texts
- sync_products.py: records a "product-sync" run, remembers the start
  of a full successful run, dry run records nothing
- System Health: never / ok / overdue after 32 days / partial; next run
  from a monthly timer
- Products API: who added a product and whether in the latest run;
  needs a login
- the extractors on stored raw data (Commvault, Nutanix, VMware)

Throwaway SQLite database and fake data only. The database function and
the collector role's grants are tested on PostgreSQL in
tests/test_collector_role.sh.

    .venv/bin/python tests/test_product_sync.py
"""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
TMP = temp_dir("product-sync-test-")
DB_PATH = TMP / "test.db"

os.environ["DATABASE_URL"] = f"sqlite:///{DB_PATH}"
os.environ.pop("AUTH_COOKIE_SECURE", None)
use_test_keys(TMP / "keys")
sys.path.insert(0, str(REPO))
os.chdir(REPO)

USERNAME = "Product Tester"
PASSWORD = "correct horse battery staple 42"
UTC = timezone.utc
NOW = datetime(2026, 11, 1, 0, 0, tzinfo=UTC)
FAILS = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global FAILS
    print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        FAILS += 1


def main() -> int:
    from sqlalchemy import func, select

    from app.db.base import Base
    from app.db.models import (
        Advisory, AdvisoryEvent, AdvisoryProduct, AuditLog, JobRun, MonitoredProduct, Product, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.models.advisory import AdvisoryRecord, ProductImpact
    from app.services import product_sync as ps
    from app.services.advisory_persistence import save_advisory_record
    from app.services.product_names import candidate, is_junk, match_key

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(DB_PATH):
        print(f"Refusing to run: engine points at {engine.url!r}")
        return 2
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)

    def count(model, *where) -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(model).where(*where))

    print("1. Names")
    for raw in ("5.2.x", "v1.2", "h5.3.x", "prior to 3.0", "All versions", "N/A", "and 3 more",
                "All QNAP x86-based NAS models", "The issue is fixed in 1.2.", "Software", "", "12345"):
        check(f"junk: {raw!r}", candidate(raw) is None)
    for raw, expected in (("QuMagie 2.4.x", "QuMagie"), ("FortiOS version 7.2.0 through 7.2.5", "FortiOS"),
                          ("QuTS hero h5.2.x", "QuTS hero"), ("AOS 6.5.x and later", "AOS"),
                          ("Cloud  NGFW ", "Cloud NGFW"), ("Prism Central", "Prism Central")):
        check(f"cleaned: {raw!r} -> {expected!r}", candidate(raw) == expected, repr(candidate(raw)))
    check("FortiOS = Fortios = Fortinet FortiOS = Forti OS",
          len({match_key("Fortinet", n) for n in ("FortiOS", "Fortios", "Fortinet FortiOS", "Forti OS")}) == 1)
    check("Veeam ONE = ONE; HPE Aruba ClearPass = ClearPass",
          match_key("Veeam", "Veeam ONE") == match_key("Veeam", "ONE")
          and match_key("HPE", "Aruba ClearPass") == match_key("HPE", "ClearPass"))
    check("different products differ", match_key("QNAP", "QTS") != match_key("QNAP", "QuTS hero"))
    check("\"(...)\" ignored: Cloud Native AOS (CN-AOS) = Cloud Native AOS",
          match_key("Nutanix", "Cloud Native AOS (CN-AOS)") == match_key("Nutanix", "Cloud Native AOS")
          and match_key("Nutanix", "Nutanix Cloud Clusters (NC2/GC2)") == match_key("Nutanix", "Cloud Clusters"))
    check("an abbreviation in brackets is kept in the name",
          candidate("Cloud Native AOS (CN-AOS)") == "Cloud Native AOS (CN-AOS)")
    with SessionLocal() as db:
        aliases = ps.sync_vendor(db, slug="citrix", vendor_name="CITRIX", since=NOW, job_run_id=None,
                                 dry_run=True, now=NOW, live_list=lambda: ["Cloud Software Group", "Citrix"])
    check("a vendor alias alone isn't a product (Cloud Software Group)", aliases.junk == 2 and aliases.added == 0,
          str(aliases))
    check("not junk: User-ID Agent", candidate("User-ID Agent") == "User-ID Agent")
    check("a name that is only the vendor's isn't emptied", match_key("Commvault", "Commvault") == "commvault")
    check("not junk: a normal name", not is_junk("Veeam Backup & Replication"))

    print("2. A vendor's live list")
    with SessionLocal() as db:
        fortinet = Vendor(name="Fortinet")
        db.add(fortinet)
        db.flush()
        db.add(Product(vendor_id=fortinet.id, name="FortiOS"))
        db.commit()
        fortinet_id = fortinet.id
    live = ["Fortios", "Fortinet FortiNew", "FortiNew", "5.2.x", "All products", "Fortinet"]
    with SessionLocal() as db:
        result = ps.sync_vendor(db, slug="fortinet", vendor_name="Fortinet", since=NOW - timedelta(days=32),
                                job_run_id=7, dry_run=False, now=NOW, live_list=lambda: live)
    with SessionLocal() as db:
        products = {p.name: p for p in db.scalars(select(Product).where(Product.vendor_id == fortinet_id))}
    check("ok, 6 listed, 3 junk (version, generic, vendor name only)",
          (result.status, result.listed, result.junk) == ("ok", 6, 3), str(result))
    check("one new product (first spelling kept), the near-duplicates not added",
          sorted(products) == ["FortiOS", "Fortinet FortiNew"], str(sorted(products)))
    new = next(p for n, p in products.items() if n != "FortiOS")
    check("marked: when, which run, from the vendor list",
          new.added_automatically_at is not None and new.added_by_job_run_id == 7
          and new.added_from == "vendor_list" and new.added_from_advisory_id is None)
    check("the existing product is unmarked", products["FortiOS"].added_automatically_at is None)
    check("monitoring off (no monitored_products row)", count(MonitoredProduct) == 0)
    with SessionLocal() as db:
        entry = db.scalars(select(AuditLog).where(AuditLog.entity_type == "PRODUCT")).one()
    check("Recent Changes entry by system",
          entry.username == "system" and entry.user_id is None and entry.action == "CREATE"
          and entry.entity_id == str(new.id)
          and entry.changes == {"automatic": True, "product": new.name, "vendor": "Fortinet",
                                "source": "vendor_list", "advisory_id": None, "advisory_ref": None},
          str(entry.changes))

    print("3. Names in advisories")
    with SessionLocal() as db:
        qnap = Vendor(name="QNAP")
        db.add(qnap)
        db.flush()
        db.add(Product(vendor_id=qnap.id, name="QTS"))
        recent = Advisory(vendor_id=qnap.id, advisory_id="QNAP-QSA-26-01", title="t", source_url="https://example.com/1",
                          source_type="api", collected_at=NOW - timedelta(days=5), published_at=NOW - timedelta(days=6))
        old = Advisory(vendor_id=qnap.id, advisory_id="QNAP-QSA-25-99", title="t", source_url="https://example.com/2",
                       source_type="api", collected_at=NOW - timedelta(days=90), published_at=NOW - timedelta(days=90))
        db.add_all([recent, old])
        db.commit()
        recent_id, qnap_id = recent.id, qnap.id

    names_by_advisory = {
        "QNAP-QSA-26-01": ["QTS 5.2.x", "QuMagie 2.4.x", "and 3 more"],
        "QNAP-QSA-25-99": ["OldProduct 1.0"],
    }

    def extractor(advisory, client):
        return names_by_advisory[advisory.advisory_id]

    def sync_qnap(dry_run=False, job_run_id=8, extract=extractor):
        with SessionLocal() as db:
            return ps.sync_vendor(db, slug="qnap", vendor_name="QNAP", since=NOW - timedelta(days=32),
                                  job_run_id=job_run_id, dry_run=dry_run, now=NOW, extractor=extract)

    before = (count(Product), count(AuditLog), count(AdvisoryProduct))
    dry = sync_qnap(dry_run=True)
    check("dry run: counts (1 advisory, 3 names, 1 junk, 1 would be added, 1 link)",
          (dry.advisories, dry.found, dry.junk, dry.added, dry.linked) == (1, 3, 1, 1, 1), str(dry))
    check("dry run: nothing saved", (count(Product), count(AuditLog), count(AdvisoryProduct)) == before)

    result = sync_qnap()
    with SessionLocal() as db:
        qumagie = db.scalar(select(Product).where(Product.name == "QuMagie"))
        link = db.get(AdvisoryProduct, (recent_id, qumagie.id)) if qumagie else None
        entry = db.scalars(select(AuditLog).where(AuditLog.entity_id == str(qumagie.id) if qumagie else False)).first()
    check("QuMagie added from the advisory, the old advisory not read",
          qumagie is not None and qumagie.added_from == "advisory" and qumagie.added_from_advisory_id == recent_id
          and count(Product, Product.name == "OldProduct") == 0 and result.advisories == 1, str(result))
    check("QTS 5.2.x matched the existing QTS", count(Product, Product.vendor_id == qnap_id) == 2)
    check("advisory linked to it, marked as the sync's", link is not None and link.added_by_product_sync)
    check("...and only to the product it added (not QTS)", count(AdvisoryProduct) == 1)
    check("Recent Changes entry names the advisory",
          entry is not None and entry.changes["source"] == "advisory"
          and entry.changes["advisory_ref"] == "QNAP-QSA-26-01", str(entry and entry.changes))

    again = sync_qnap(job_run_id=9)
    check("second run: nothing added, no second entry or link",
          again.added == 0 and again.linked == 0 and count(AuditLog, AuditLog.entity_type == "PRODUCT") == 2
          and count(AdvisoryProduct) == 1, str(again))

    print("4. Re-collecting keeps the sync's link")

    def record(products, complete=True, advisory_id="QNAP-QSA-26-01", vendor="QNAP"):
        return AdvisoryRecord(vendor=vendor, advisory_id=advisory_id, title="t",
                              source_url="https://example.com/1", source_type="api",
                              products=products, products_complete=complete, collected_at=NOW)

    with SessionLocal() as db:
        save_advisory_record(db, record([ProductImpact(name="QTS")]))
        db.commit()
    with SessionLocal() as db:
        links = {l.product.name: l.added_by_product_sync for l in db.get(Advisory, recent_id).product_links}
        events = db.scalars(select(AdvisoryEvent).where(AdvisoryEvent.advisory_id == recent_id)).all()
    check("QuMagie link kept, QTS linked by the collector", links == {"QuMagie": True, "QTS": False}, str(links))
    check("no product change recorded for the kept link",
          all("QuMagie" not in str(e.changes) for e in events), str([e.changes for e in events]))
    with SessionLocal() as db:
        save_advisory_record(db, record([ProductImpact(name="QTS"), ProductImpact(name="QuMagie")]))
        db.commit()
    with SessionLocal() as db:
        links = {l.product.name: l.added_by_product_sync for l in db.get(Advisory, recent_id).product_links}
    check("once the vendor's data names it, it's an ordinary link", links == {"QuMagie": False, "QTS": False},
          str(links))

    print("5. Cisco: products that didn't load")
    with SessionLocal() as db:
        save_advisory_record(db, record([ProductImpact(name="ASA"), ProductImpact(name="FTD")],
                                        advisory_id="cisco-sa-1", vendor="Cisco"))
        db.commit()
    with SessionLocal() as db:
        save_advisory_record(db, record([], complete=False, advisory_id="cisco-sa-1", vendor="Cisco"))
        db.commit()
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "cisco-sa-1"))
        names = sorted(l.product.name for l in advisory.product_links)
        events = db.scalars(select(AdvisoryEvent).where(AdvisoryEvent.advisory_id == advisory.id)).all()
    check("links kept", names == ["ASA", "FTD"], str(names))
    check("no product change recorded", all("products" not in (e.changes or {}) for e in events),
          str([e.changes for e in events]))
    with SessionLocal() as db:
        save_advisory_record(db, record([ProductImpact(name="ASA")], advisory_id="cisco-sa-1", vendor="Cisco"))
        db.commit()
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "cisco-sa-1"))
        names = sorted(l.product.name for l in advisory.product_links)
    check("a complete record still drops a product it no longer lists", names == ["ASA"], str(names))
    from app.collectors import cisco
    check("the Cisco collector marks a failed CSAF load",
          "products_complete\": False" in Path(cisco.__file__).read_text())

    print("6. Problems")

    def broken(*args):
        raise RuntimeError("secret https://user:pass@host/")

    result = sync_qnap(extract=broken)
    check("an advisory that can't be read -> failed (nothing else), fixed text",
          result.status == "failed" and result.result == "1 advisory couldn't be read", str(result))
    with SessionLocal() as db:
        result = ps.sync_vendor(db, slug="fortinet", vendor_name="Fortinet", since=NOW, job_run_id=None,
                                dry_run=False, now=NOW, live_list=broken)
    check("a list that can't be read -> failed", result.status == "failed"
          and result.result == "product list couldn't be read", str(result))
    with SessionLocal() as db:
        result = ps.sync_vendor(db, slug="qnap", vendor_name="QNAP", since=NOW - timedelta(days=32),
                                job_run_id=None, dry_run=False, now=NOW, live_list=broken, extractor=extractor)
    check("list failed but advisories read -> partial", result.status == "partial", str(result))
    status, summary = ps.outcome([
        ps.VendorResult(slug="a", vendor="A", added=2, added_from_list=1, linked=1),
        ps.VendorResult(slug="b", vendor="B", status="failed"),
    ])
    check("outcome: partial, summary with counts and the failed vendor",
          status == "partial" and summary == "2 vendors: 2 products added (1 from vendor lists, "
          "1 from advisories), 1 advisory link; failed: b", summary)

    print("7. sync_products.py")
    from app.scripts import sync_products

    state = TMP / "state"
    names = {"fortinet": "Fortinet", "qnap": "QNAP"}
    original_run = ps.run

    def fake_run(factory, **kwargs):
        return original_run(factory, live_lists={"fortinet": lambda: ["FortiBrandNew"]},
                            extractors={"qnap": extractor}, vendor_names=names, **kwargs)

    ps.run = fake_run
    original_jobs = sync_products.JOBS
    sync_products.JOBS = {slug: None for slug in names}
    try:
        runs_before, products_before = count(JobRun), count(Product)
        rc = sync_products.main(["--dry-run", "--state-dir", str(state)])
        check("dry run: exit 0, nothing recorded or saved, no state file",
              rc == 0 and count(JobRun) == runs_before and count(Product) == products_before
              and not (state / "product-sync.last").exists())
        rc = sync_products.main(["--state-dir", str(state)])
        with SessionLocal() as db:
            run = db.scalars(select(JobRun).order_by(JobRun.id.desc())).first()
            brand_new = db.scalar(select(Product).where(Product.name == "FortiBrandNew"))
        check("run recorded as product-sync, ok, with per-vendor counts",
              rc == 0 and run.job == "product-sync" and run.status == "ok" and run.finished_at
              and [v["slug"] for v in run.details["vendors"]] == ["fortinet", "qnap"], str(run and run.summary))
        check("product marked with the run's id", brand_new is not None and brand_new.added_by_job_run_id == run.id)
        check("start of the successful run remembered", (state / "product-sync.last").exists())
        start = sync_products.window_start(state, datetime.now(UTC), None)
        check("next window starts a day before it",
              timedelta(hours=23) < datetime.now(UTC) - start < timedelta(hours=25), str(start))
        check("--days overrides it", abs((datetime.now(UTC) - sync_products.window_start(
            state, datetime.now(UTC), 60)) - timedelta(days=60)) < timedelta(minutes=1))
    finally:
        ps.run = original_run
        sync_products.JOBS = original_jobs

    print("8. System Health")
    from app.services import system_health as sh

    timer = sh.parse_monthly_timer("[Timer]\nOnCalendar=*-*-01 01:00:00 Europe/Rome\n", "t")
    check("monthly timer: next run 1 Dec 01:00 Rome (00:00 UTC)",
          timer.next_after(datetime(2026, 11, 15, tzinfo=UTC)) == datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
          str(timer.next_after(datetime(2026, 11, 15, tzinfo=UTC))))
    check("monthly timer: summer time (1 Oct 01:00 Rome = 23:00 UTC)",
          timer.next_after(datetime(2026, 9, 15, tzinfo=UTC)) == datetime(2026, 9, 30, 23, 0, tzinfo=UTC))
    check("an unsupported line: no next run",
          sh.parse_monthly_timer("OnCalendar=monthly\n").next_after(NOW) is None)
    check("the repo's timer file parses",
          sh.parse_monthly_timer((REPO / "deploy/systemd/security-monitor-product-sync.timer").read_text()).usable)

    def health(now):
        with SessionLocal() as db:
            return sh.build_report(db, now=now, names={}, product_sync_schedule=timer,
                                   collect_schedule=sh.Schedule(), backup_schedule=sh.Schedule())

    with SessionLocal() as db:
        db.query(JobRun).delete()
        db.commit()
    data = health(NOW)
    check("never run: shown as never, not a problem",
          data["product_sync"]["status"] == "never" and not any("Product sync" in p for p in data["problems"]))
    with SessionLocal() as db:
        db.add(JobRun(job="product-sync", status="ok", started_at=NOW - timedelta(days=10),
                      finished_at=NOW - timedelta(days=10) + timedelta(minutes=20), summary="2 vendors",
                      details={"vendors": [{"added": 2}, {"added": 1}]}))
        db.commit()
    data = health(NOW)
    check("ok 10 days ago: ok, 3 added, no problem",
          data["product_sync"]["status"] == "ok" and data["product_sync"]["products_added"] == 3
          and not data["product_sync"]["overdue"] and not any("Product sync" in p for p in data["problems"]),
          str(data["product_sync"]))
    data = health(NOW + timedelta(days=30))
    check("33 days later: overdue, a problem",
          data["product_sync"]["overdue"] and any("Product sync: no successful run" in p for p in data["problems"]),
          str(data["problems"]))
    check("next run in the schedule", data["schedule"]["next_product_sync_at"] is not None)
    with SessionLocal() as db:
        db.add(JobRun(job="product-sync", status="partial", started_at=NOW - timedelta(days=1),
                      finished_at=NOW - timedelta(hours=23), summary="x"))
        db.commit()
    data = health(NOW)
    check("last run partial: a problem", "Product sync: last run partial" in data["problems"], str(data["problems"]))

    print("9. Products API")
    from fastapi.testclient import TestClient

    from app.main import app
    from app.services.auth import create_user

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        latest = db.scalars(select(JobRun).where(JobRun.job == "product-sync").order_by(JobRun.started_at.desc())).first()
        db.query(Product).filter(Product.name == "QuMagie").update({"added_by_job_run_id": latest.id})
        db.commit()
    check("GET /api/products/ without login -> 401", TestClient(app).get("/api/products/").status_code == 401)
    client = TestClient(app)
    client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD}, follow_redirects=False)
    rows = {r["product"]: r for r in client.get("/api/products/").json()}
    check("added by the latest run: marked, with the advisory",
          rows["QuMagie"]["added_in_last_run"] and rows["QuMagie"]["added_from"] == "advisory"
          and rows["QuMagie"]["added_from_advisory_ref"] == "QNAP-QSA-26-01", str(rows.get("QuMagie")))
    check("added by an earlier run: not new, still marked",
          not rows["FortiBrandNew"]["added_in_last_run"] and rows["FortiBrandNew"]["added_from"] == "vendor_list")
    check("collector's own product: unmarked",
          rows["QTS"]["added_automatically_at"] is None and not rows["QTS"]["added_in_last_run"])

    print("10. Extractors on stored raw data")
    from app.services import advisory_product_names as apn

    def stored(source_data):
        return Advisory(advisory_id="X", title="t", source_url="https://example.com", source_type="html",
                        source_data=source_data)

    commvault = apn.commvault(stored({"product_rows": [{"Product": "Commvault"}, {"Product": "HyperScale X"},
                                                       {"Product": "Commvault Backup Gateway"}]}), None)
    check("Commvault: table products, known ones mapped",
          "HyperScale" in commvault and "Commvault Backup Gateway" in commvault, str(commvault))
    nutanix = apn.nutanix(stored({"affected_text": "AOS 6.5.x, Nutanix Move 5.1 and Data Lens"}), None)
    check("Nutanix: known line and unknown names kept",
          "AOS" in nutanix and any("Move" in n for n in nutanix) and any("Data Lens" in n for n in nutanix),
          str(nutanix))
    vmware = apn.vmware(stored({"response_matrix": [{"VMware Product": "VMware Cloud Foundation, Brand New Thing"}]}),
                        None)
    check("VMware: unknown name in the product cell kept", "Brand New Thing" in vmware, str(vmware))

    print()
    print(f"{FAILS} failure(s)")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
