"""
Add ManageEngine's product lines (PRODUCT_LINES in the ManageEngine
collector) to the products table.

Advisory saves only create the products named in this year's
advisories; this adds the rest, so every ManageEngine product shows up on
the ManageEngine vendor page and the products page. Only missing products
are inserted (matched case-insensitively), nothing is removed or renamed,
and monitoring stays off until someone enables it.
"""

from sqlalchemy import func, select

from app.collectors.manageengine import PRODUCT_LINES, ManageEngineCollector
from app.db.models import Product, Vendor
from app.db.session import SessionLocal

VENDOR_NAME = ManageEngineCollector.vendor


def sync_manageengine_products() -> int:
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
    added = sync_manageengine_products()
    print(f"ManageEngine products added: {added}")


if __name__ == "__main__":
    main()
