"""
Add Nutanix's product lines (PRODUCT_LINES in the Nutanix collector) to
the products table -- including the core products analysts track (AHV,
CVM, AOS, Prism Element, Prism Central, Nutanix Flow), whether or not an
advisory has named them yet.

Only missing products are inserted (matched case-insensitively), nothing
is removed or renamed, and monitoring stays off until someone enables it.
"""

from sqlalchemy import func, select

from app.collectors.nutanix import PRODUCT_LINES, NutanixCollector
from app.db.models import Product, Vendor
from app.db.session import SessionLocal

VENDOR_NAME = NutanixCollector.vendor


def sync_nutanix_products() -> int:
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
    added = sync_nutanix_products()
    print(f"Nutanix products added: {added}")


if __name__ == "__main__":
    main()
