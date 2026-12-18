from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.api.auth import get_current_user
from app.services.monitored_products import (
    list_monitored_products,
    set_product_monitoring_by_id,
    set_vendor_monitoring,
)


router = APIRouter(
    prefix="/api/monitored-products",
    tags=["monitored-products"],
    # Every route here returns or changes data, so all of them need a
    # logged-in user. Declared on the router rather than per route so a
    # route added later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)


class MonitoringUpdate(BaseModel):
    enabled: bool


class MonitoredProductResponse(BaseModel):
    id: int
    product_id: int
    vendor: str
    product: str
    enabled: bool


def _to_response(
    monitored,
) -> MonitoredProductResponse:
    return MonitoredProductResponse(
        id=monitored.id,
        product_id=monitored.product.id,
        vendor=monitored.product.vendor.name,
        product=monitored.product.name,
        enabled=monitored.enabled,
    )


@router.get(
    "/",
    response_model=list[MonitoredProductResponse],
)
def get_monitored_products(
    enabled_only: bool = True,
    db: Session = Depends(get_db),
):
    monitored_products = list_monitored_products(
        db,
        enabled_only=enabled_only,
    )

    return [
        _to_response(monitored)
        for monitored in monitored_products
    ]


class VendorMonitoringResponse(BaseModel):
    vendor: str
    enabled: bool
    updated_products: int


@router.put(
    "/vendor/{vendor_name}",
    response_model=VendorMonitoringResponse,
)
def update_vendor_monitoring(
    vendor_name: str,
    request: MonitoringUpdate,
    db: Session = Depends(get_db),
):
    try:
        updated_products = (
            set_vendor_monitoring(
                db,
                vendor_name=vendor_name,
                enabled=request.enabled,
            )
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    return VendorMonitoringResponse(
        vendor=vendor_name,
        enabled=request.enabled,
        updated_products=(
            updated_products
        ),
    )

@router.put(
    "/{product_id}",
    response_model=MonitoredProductResponse,
)
def update_monitored_product(
    product_id: int,
    request: MonitoringUpdate,
    db: Session = Depends(get_db),
):
    try:
        monitored = set_product_monitoring_by_id(
            db,
            product_id=product_id,
            enabled=request.enabled,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    return _to_response(monitored)