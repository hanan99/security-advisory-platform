from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    MonitoredProduct,
    Product,
    Vendor,
)

def set_product_monitoring(
    db: Session,
    *,
    vendor_name: str,
    product_name: str,
    enabled: bool,
) -> MonitoredProduct:
    vendor_name = vendor_name.strip()
    product_name = product_name.strip()

    if not vendor_name:
        raise ValueError(
            "Vendor name cannot be empty"
        )

    if not product_name:
        raise ValueError(
            "Product name cannot be empty"
        )

    # --------------------------------------------------
    # Find or create vendor
    # --------------------------------------------------

    vendor = db.scalar(
        select(Vendor).where(
            func.lower(Vendor.name)
            == vendor_name.lower()
        )
    )

    if vendor is None:
        vendor = Vendor(
            name=vendor_name
        )

        db.add(vendor)
        db.flush()

    # --------------------------------------------------
    # Find or create product
    # --------------------------------------------------

    product = db.scalar(
        select(Product).where(
            Product.vendor_id == vendor.id,
            func.lower(Product.name)
            == product_name.lower(),
        )
    )

    if product is None:
        product = Product(
            vendor_id=vendor.id,
            name=product_name,
        )

        db.add(product)
        db.flush()

    # --------------------------------------------------
    # Find or create monitoring configuration
    # --------------------------------------------------

    monitored = db.scalar(
        select(MonitoredProduct).where(
            MonitoredProduct.product_id
            == product.id
        )
    )

    if monitored is None:
        monitored = MonitoredProduct(
            product_id=product.id,
            enabled=enabled,
        )

        db.add(monitored)

    else:
        monitored.enabled = enabled

    db.commit()
    db.refresh(monitored)

    return monitored


def list_monitored_products(
    db: Session,
    *,
    enabled_only: bool = True,
) -> list[MonitoredProduct]:
    statement = (
        select(MonitoredProduct)
        .join(MonitoredProduct.product)
        .join(Product.vendor)
        .order_by(
            Vendor.name,
            Product.name,
        )
    )

    if enabled_only:
        statement = statement.where(
            MonitoredProduct.enabled.is_(True)
        )

    return list(
        db.scalars(
            statement
        ).all()
    )


def set_product_monitoring_by_id(
    db: Session,
    *,
    product_id: int,
    enabled: bool,
) -> MonitoredProduct:
    product = db.get(
        Product,
        product_id,
    )

    if product is None:
        raise ValueError(
            f"Product {product_id} does not exist"
        )

    monitored = db.scalar(
        select(MonitoredProduct).where(
            MonitoredProduct.product_id
            == product.id
        )
    )

    if monitored is None:
        monitored = MonitoredProduct(
            product_id=product.id,
            enabled=enabled,
        )
        db.add(monitored)
    else:
        monitored.enabled = enabled

    db.commit()
    db.refresh(monitored)

    return monitored

def set_vendor_monitoring(
    db: Session,
    *,
    vendor_name: str,
    enabled: bool,
) -> int:
    vendor_name = vendor_name.strip()

    if not vendor_name:
        raise ValueError(
            "Vendor name cannot be empty."
        )

    vendor = db.scalar(
        select(Vendor).where(
            Vendor.name == vendor_name
        )
    )

    if vendor is None:
        raise ValueError(
            f"Vendor not found: {vendor_name}"
        )

    products = list(
        db.scalars(
            select(Product).where(
                Product.vendor_id
                == vendor.id
            )
        )
    )

    existing_monitoring = {
        monitored.product_id: monitored
        for monitored in db.scalars(
            select(MonitoredProduct)
            .join(
                MonitoredProduct.product
            )
            .where(
                Product.vendor_id
                == vendor.id
            )
        )
    }

    for product in products:
        monitored = (
            existing_monitoring.get(
                product.id
            )
        )

        if monitored is None:
            db.add(
                MonitoredProduct(
                    product_id=product.id,
                    enabled=enabled,
                )
            )
        else:
            monitored.enabled = enabled

    db.commit()

    return len(products)