from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import func, select
from app.db.session import get_db
from app.api.auth import get_current_user
from app.db.models import Advisory, JobRun, Product, Vendor
from app.services.job_runs import PRODUCT_SYNC

router = APIRouter(
    prefix="/api/products",
    tags=["products"],
    # Every route here returns data, so all of them need a logged-in
    # user. Declared on the router rather than per route so a route added
    # later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)


class ProductResponse(BaseModel):
    id: int
    vendor: str
    product: str
    # Set for products the monthly product sync added: when, from where
    # ("vendor_list" | "advisory", then which advisory), and whether by
    # its latest finished run (the Products page's "New products").
    added_automatically_at: datetime | None = None
    added_from: str | None = None
    added_from_advisory_id: int | None = None
    added_from_advisory_ref: str | None = None
    added_in_last_run: bool = False


def _last_product_sync_run(db: Session) -> int | None:
    return db.scalar(
        select(JobRun.id)
        .where(JobRun.job == PRODUCT_SYNC, JobRun.status != "running")
        .order_by(JobRun.started_at.desc(), JobRun.id.desc())
        .limit(1)
    )



@router.get(
    "/",
    response_model=list[ProductResponse],
)
def get_products(
    vendor: str | None = None,
    db: Session = Depends(get_db),
):
    statement = (
        select(Product)
        .join(Vendor)
        .options(
            joinedload(Product.vendor)
        )
    )

    if vendor is not None:
        vendor_name = vendor.strip()

        if vendor_name:
            statement = statement.where(
                func.lower(Vendor.name)
                == vendor_name.lower()
            )

    statement = statement.order_by(
        Vendor.name,
        Product.name,
    )

    products = db.scalars(
        statement
    ).all()

    last_run = _last_product_sync_run(db)
    advisory_ids = {p.added_from_advisory_id for p in products if p.added_from_advisory_id}
    advisory_refs = dict(
        db.execute(
            select(Advisory.id, Advisory.advisory_id).where(Advisory.id.in_(advisory_ids))
        ).all()
    ) if advisory_ids else {}

    return [
        ProductResponse(
            id=product.id,
            vendor=product.vendor.name,
            product=product.name,
            added_automatically_at=product.added_automatically_at,
            added_from=product.added_from,
            added_from_advisory_id=product.added_from_advisory_id,
            added_from_advisory_ref=advisory_refs.get(product.added_from_advisory_id),
            added_in_last_run=(
                last_run is not None and product.added_by_job_run_id == last_run
            ),
        )
        for product in products
    ]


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