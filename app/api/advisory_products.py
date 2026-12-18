"""
Analysts' corrections of an advisory's affected products
(app/services/advisory_products.py): add a product, change its values,
hide one the vendor listed wrongly, revert to the vendor's data.

Who and when always come from the logged-in user; each change is in the
audit log. None of these is a vendor update: no advisory event is made.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.models import Advisory, User
from app.db.session import get_db
from app.services.advisory_products import (
    ProductOverrideError,
    ProductOverrideNotFound,
    hide_product,
    product_options,
    revert_product,
    save_product_override,
)


router = APIRouter(
    prefix="/api/advisories",
    tags=["advisory-products"],
    # Every route here returns or changes data, so all of them need a
    # logged-in user. Declared on the router rather than per route so a
    # route added later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)


class ProductOverrideRequest(BaseModel):
    # Each field: None keeps the current value. No user field: the
    # server sets who and when from the session.
    status: str | None = None
    affected_versions: list[str] | None = Field(default=None, max_length=500)
    not_affected_versions: list[str] | None = Field(default=None, max_length=500)
    remediation: str | None = Field(default=None, max_length=10000)


class ProductOption(BaseModel):
    product_id: int
    product: str


def _advisory(db: Session, advisory_id: int) -> Advisory:
    advisory = db.get(Advisory, advisory_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")
    return advisory


def _run(db: Session, action):
    try:
        return action()
    except ProductOverrideNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ProductOverrideError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get(
    "/{advisory_id}/product-options",
    response_model=list[ProductOption],
)
def get_product_options(
    advisory_id: int,
    search: str = "",
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """The vendor's products not yet on the advisory, for "Add product"."""
    advisory = _advisory(db, advisory_id)
    return [
        ProductOption(product_id=product.id, product=product.name)
        for product in product_options(db, advisory, search=search, limit=limit)
    ]


@router.put(
    "/{advisory_id}/products/{product_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def put_product_override(
    advisory_id: int,
    product_id: int,
    request: ProductOverrideRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Add the product, or change its values (shows a hidden one again)."""
    advisory = _advisory(db, advisory_id)
    _run(db, lambda: save_product_override(
        db,
        advisory=advisory,
        product_id=product_id,
        user=current_user,
        **request.model_dump(),
    ))


@router.post(
    "/{advisory_id}/products/{product_id}/hide",
    status_code=status.HTTP_204_NO_CONTENT,
)
def post_hide_product(
    advisory_id: int,
    product_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    advisory = _advisory(db, advisory_id)
    _run(db, lambda: hide_product(
        db, advisory=advisory, product_id=product_id, user=current_user,
    ))


@router.delete(
    "/{advisory_id}/products/{product_id}/override",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_product_override(
    advisory_id: int,
    product_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revert to the vendor's data."""
    advisory = _advisory(db, advisory_id)
    _run(db, lambda: revert_product(
        db, advisory=advisory, product_id=product_id, user=current_user,
    ))
