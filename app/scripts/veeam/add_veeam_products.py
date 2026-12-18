"""
Add Veeam's product list to the products table: the knowledge base's
product filter (read live by fetch_product_list(), with the collector's
VEEAM_PRODUCTS snapshot as fallback).

Advisory saves only create the products named in this year's advisories;
this adds the rest, so every Veeam product shows up on the Veeam vendor
page and the products page. Only missing products are inserted (matched
case-insensitively), nothing is removed or renamed, and monitoring stays
off until someone enables it.
"""

from sqlalchemy import func, select

from app.collectors.veeam import VeeamCollector, fetch_product_list
from app.db.models import Product, Vendor
from app.db.session import SessionLocal

VENDOR_NAME = VeeamCollector.vendor


def sync_veeam_products() -> int:
    product_names = fetch_product_list()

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
        for product_name in product_names:
            if product_name.lower() in existing:
                continue
            db.add(Product(vendor_id=vendor.id, name=product_name))
            existing.add(product_name.lower())
            added += 1

        db.commit()

    return added


def main():
    added = sync_veeam_products()
    print(f"Veeam products added: {added}")


if __name__ == "__main__":
    main()
