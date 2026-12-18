"""
QNAP: a product name the collector doesn't know is kept, not dropped.

QSA-26-19 ("Affected products: QNE (ADRA) 1.0.7") was saved with "No
affected QNAP product found".
- parse_affected_products keeps an unknown name, cleaned ("QNE (ADRA)",
  version "1.0.7"); known lines and junk work as before
- on save, a new name joins an existing product of the vendor that's a
  near-duplicate of it (product_names.match_key); exact names are kept;
  saving again records no change

Fake data in a temporary SQLite database.

    .venv/bin/python tests/test_qnap_unknown_products.py
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]


def main() -> int:
    db_path = temp_dir("qnap-unknown-products-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from sqlalchemy import func, select

    from app.collectors.qnap import parse_affected_products
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent, Product, Vendor
    from app.db.session import SessionLocal, engine
    from app.models.advisory import AdvisoryRecord, ProductImpact
    from app.services.advisory_persistence import save_advisory_record

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def parsed(text: str) -> list[tuple[str, list[str]]]:
        return [(p.name, p.affected_versions) for p in parse_affected_products(text)]

    print("Parser")
    got = parsed("QNE (ADRA) 1.0.7")
    check("unknown name kept, cleaned", got == [("QNE (ADRA)", ["1.0.7"])], str(got))
    got = parsed("QTS 5.2.x; QuTS hero h5.2.x, h5.3.x")
    check("known lines unchanged", got == [("QTS", ["5.2.x"]), ("QuTS Hero", ["h5.2.x", "h5.3.x"])], str(got))
    got = parsed("QNE (ADRA) 1.0.7, 1.0.8\nThe following products are affected\n5.2.x")
    check("version-only chunk joins the unknown name; lead-in skipped",
          got == [("QNE (ADRA)", ["1.0.7", "1.0.8"])], str(got))
    got = parsed("All versions; prior to 3.0")
    check("junk skipped", got == [], str(got))

    print("Save: near-duplicate names")
    now = datetime.now(timezone.utc)

    def record(advisory_id: str, *products: ProductImpact) -> AdvisoryRecord:
        return AdvisoryRecord(
            vendor="QNAP", advisory_id=advisory_id, title=f"Fake {advisory_id}", cves=["CVE-2026-99101"],
            products=list(products), published_at=now, updated_at=now,
            source_url=f"https://example.com/{advisory_id}", source_type="api", collected_at=now,
        )

    with SessionLocal() as db:
        vendor = Vendor(name="QNAP")
        db.add(vendor)
        db.flush()
        db.add(Product(vendor_id=vendor.id, name="QNE (ADRA)"))
        db.commit()

    fake = record(
        "QNAP-FAKE-1",
        ProductImpact(name="QNE", status="affected", affected_versions=["1.0.7"]),
        ProductImpact(name="qne", status="affected", affected_versions=["1.0.8"]),
        ProductImpact(name="QTS", status="affected", affected_versions=["5.2.x"]),
    )
    for _ in range(2):
        with SessionLocal() as db:
            save_advisory_record(db, fake)
            db.commit()

    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == "QNAP-FAKE-1"))
        links = {link.product.name: link.affected_versions for link in advisory.product_links}
        names = sorted(db.scalars(select(Product.name)))
        updates = db.scalar(select(func.count()).select_from(AdvisoryEvent)
                            .where(AdvisoryEvent.advisory_id == advisory.id,
                                   AdvisoryEvent.event_type == "updated"))
    check("near-duplicates linked to the existing product, versions merged",
          links.get("QNE (ADRA)") == ["1.0.7", "1.0.8"], str(links))
    check("new exact name created as-is", "QTS" in links, str(links))
    check("no duplicate product created", names == ["QNE (ADRA)", "QTS"], str(names))
    check("saving again records no change", updates == 0, str(updates))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
