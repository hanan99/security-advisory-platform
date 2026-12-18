"""
Add RUCKUS's product lines (PRODUCT_LINES in the RUCKUS collector) to the
products table.

Advisory saves only create the lines named in collected advisories; this
adds the rest, so every RUCKUS product line shows up on the RUCKUS vendor
page and the products page. Only missing products are inserted (matched
case-insensitively), nothing is removed or renamed, and monitoring stays
off until someone enables it.
"""

from sqlalchemy import func, select

from app.collectors.ruckus import PRODUCT_LINES, RuckusCollector
from app.db.models import Product, Vendor
from app.db.session import SessionLocal

VENDOR_NAME = RuckusCollector.vendor


def sync_ruckus_products() -> int:
    with SessionLocal() as db:
        vendor = db.scalar(
            select(Vendor).where(Vendor.name == VENDOR_NAME)
        )
        if vendor is None:
            vendor = Vendor(name=VENDOR_NAME)
            db.add(vendor)
            db.flush()

        existing = set(
            db.scalars(
                select(func.lower(Product.name)).where(
                    Product.vendor_id == vendor.id
                )
            )
        )

        added = 0
        for product_name, _pattern in PRODUCT_LINES:
            if product_name.lower() in existing:
                continue
            db.add(Product(vendor_id=vendor.id, name=product_name))
            existing.add(product_name.lower())
            added += 1

        db.commit()

    return added


def main():
    added = sync_ruckus_products()
    print(f"RUCKUS products added: {added}")


if __name__ == "__main__":
    main()
