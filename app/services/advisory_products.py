"""
An advisory's effective affected products: the vendor's (AdvisoryProduct,
written by the collectors) corrected by analysts (AdvisoryProductOverride,
written only here).

- a vendor product without an override: the vendor's values
- with an override: each field the analyst set replaces the vendor's;
  hidden=True drops the product (the vendor listed it wrongly)
- an override without a vendor product: a product the analyst added, or
  edited before the vendor stopped listing it; it stays

effective_products() is the one SQL definition used wherever products
count (monitored_advisory_ids: the "Monitoring products" filter, Today's
CVEs, the Priority Queue, the Review Queue, the collector's detection
summary; and the Advisories page's product filter). It reads only
advisory_id, product_id, hidden and status of the overrides -- the
columns the collector role may read (deploy/db/collector_role.sql).

Analyst changes are not vendor updates: they never create an advisory
event or change the advisory's own dates. Each one is in the audit log
with the user from the session.
"""

from dataclasses import dataclass
from typing import Any

from sqlalchemy import and_, exists, func, inspect, literal, or_, select, union_all
from sqlalchemy.orm import Session, joinedload

from app.db.models import (
    Advisory,
    AdvisoryProduct,
    AdvisoryProductOverride,
    OVERRIDE_PRODUCT_STATUSES,
    Product,
    User,
)
from app.services.audit import add_audit_log

FIELDS = (
    "status",
    "affected_versions",
    "not_affected_versions",
    "remediation",
)

AUDIT_ENTITY = "ADVISORY_PRODUCT"


class ProductOverrideError(ValueError):
    """A request the API answers with 400."""


class ProductOverrideNotFound(LookupError):
    """A request the API answers with 404."""


def effective_products():
    """(advisory_id, product_id, status) of every effective product,
    hidden ones left out."""
    vendor = AdvisoryProduct
    override = AdvisoryProductOverride

    vendor_side = (
        select(
            vendor.advisory_id.label("advisory_id"),
            vendor.product_id.label("product_id"),
            func.coalesce(override.status, vendor.status).label("status"),
        )
        .select_from(vendor)
        .outerjoin(
            override,
            and_(
                override.advisory_id == vendor.advisory_id,
                override.product_id == vendor.product_id,
            ),
        )
        .where(
            or_(
                override.advisory_id.is_(None),
                override.hidden.is_(False),
            )
        )
    )

    analyst_side = (
        select(
            override.advisory_id.label("advisory_id"),
            override.product_id.label("product_id"),
            func.coalesce(override.status, literal("affected")).label("status"),
        )
        .where(
            override.hidden.is_(False),
            ~exists().where(
                vendor.advisory_id == override.advisory_id,
                vendor.product_id == override.product_id,
            ),
        )
    )

    return union_all(vendor_side, analyst_side).subquery("effective_products")


# ----------------------------------------------------------------------
# One product's values
# ----------------------------------------------------------------------

def _vendor_values(link: AdvisoryProduct | None) -> dict[str, Any] | None:
    if link is None:
        return None
    return {
        "status": link.status,
        "affected_versions": list(link.affected_versions or []),
        "not_affected_versions": list(link.not_affected_versions or []),
        "remediation": link.remediation,
    }


def _effective_values(
    link: AdvisoryProduct | None,
    override: AdvisoryProductOverride | None,
) -> dict[str, Any] | None:
    """The values shown, or None when the product isn't effective
    (hidden, or neither row exists)."""
    if override is not None and override.hidden:
        return None
    if link is None and override is None:
        return None

    values = _vendor_values(link) or {
        "status": "affected",
        "affected_versions": [],
        "not_affected_versions": [],
        "remediation": None,
    }
    if override is not None:
        for field in FIELDS:
            value = getattr(override, field)
            if value is not None:
                values[field] = value
    return values


def _audit_state(link, override) -> dict[str, Any] | None:
    values = _effective_values(link, override)
    if values is None and override is not None and override.hidden:
        return {"hidden": True}
    return values


@dataclass
class EffectiveProduct:
    product: Product
    values: dict[str, Any]
    # "vendor", "edited" (vendor product, analyst-changed) or "added".
    source: str
    edited_fields: list[str]
    vendor_values: dict[str, Any] | None
    updated_by: str | None
    updated_at: Any


@dataclass
class HiddenProduct:
    product: Product
    vendor_values: dict[str, Any] | None
    updated_by: str
    updated_at: Any


def advisory_products(
    db: Session,
    advisory: Advisory,
) -> tuple[list[EffectiveProduct], list[HiddenProduct]]:
    """The advisory page's products: the effective ones (vendor order,
    then analyst-added by name) and the hidden ones."""
    links = {link.product_id: link for link in advisory.product_links}
    overrides = {
        o.product_id: o
        for o in db.scalars(
            select(AdvisoryProductOverride)
            .where(AdvisoryProductOverride.advisory_id == advisory.id)
            .options(
                joinedload(AdvisoryProductOverride.product)
                .joinedload(Product.monitored_config)
            )
        )
    }

    effective: list[EffectiveProduct] = []
    hidden: list[HiddenProduct] = []

    for product_id, link in links.items():
        override = overrides.get(product_id)
        vendor = _vendor_values(link)
        if override is not None and override.hidden:
            hidden.append(HiddenProduct(link.product, vendor, override.updated_by, override.updated_at))
            continue
        edited = [
            field for field in FIELDS
            if override is not None and getattr(override, field) is not None
        ]
        effective.append(EffectiveProduct(
            product=link.product,
            values=_effective_values(link, override),
            source="edited" if edited else "vendor",
            edited_fields=edited,
            vendor_values=vendor,
            updated_by=override.updated_by if edited else None,
            updated_at=override.updated_at if edited else None,
        ))

    added = sorted(
        (o for pid, o in overrides.items() if pid not in links and not o.hidden),
        key=lambda o: o.product.name.lower(),
    )
    for override in added:
        effective.append(EffectiveProduct(
            product=override.product,
            values=_effective_values(None, override),
            source="added",
            edited_fields=list(FIELDS),
            vendor_values=None,
            updated_by=override.updated_by,
            updated_at=override.updated_at,
        ))

    return effective, hidden


def product_options(
    db: Session,
    advisory: Advisory,
    *,
    search: str = "",
    limit: int = 50,
) -> list[Product]:
    """The vendor's products not yet effective on the advisory (hidden
    ones included: adding one shows it again)."""
    eff = effective_products()
    on_advisory = select(eff.c.product_id).where(eff.c.advisory_id == advisory.id)

    statement = (
        select(Product)
        .where(
            Product.vendor_id == advisory.vendor_id,
            Product.id.not_in(on_advisory),
        )
        .order_by(func.lower(Product.name))
        .limit(limit)
    )
    search = search.strip()
    if search:
        statement = statement.where(func.lower(Product.name).contains(search.lower()))
    return list(db.scalars(statement))


# ----------------------------------------------------------------------
# Changes
# ----------------------------------------------------------------------

def _clean_versions(values: list[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        value = value.strip()
        if value and value not in seen:
            seen.append(value)
    return seen


def _rows(db: Session, advisory: Advisory, product_id: int):
    link = db.get(AdvisoryProduct, (advisory.id, product_id))
    override = db.scalar(
        select(AdvisoryProductOverride).where(
            AdvisoryProductOverride.advisory_id == advisory.id,
            AdvisoryProductOverride.product_id == product_id,
        )
    )
    return link, override


def _vendor_product(db: Session, advisory: Advisory, product_id: int) -> Product:
    product = db.get(Product, product_id)
    if product is None or product.vendor_id != advisory.vendor_id:
        raise ProductOverrideNotFound(
            f"Product {product_id} is not a product of this advisory's vendor"
        )
    return product


def _audit(db, user, action, advisory, product, old, new) -> None:
    add_audit_log(
        db,
        user=user,
        action=action,
        entity_type=AUDIT_ENTITY,
        entity_id=f"{advisory.id}:{product.id}",
        changes={
            "advisory": advisory.advisory_id,
            "product": product.name,
            "old": old,
            "new": new,
        },
    )


def save_product_override(
    db: Session,
    *,
    advisory: Advisory,
    product_id: int,
    user: User,
    status: str | None = None,
    affected_versions: list[str] | None = None,
    not_affected_versions: list[str] | None = None,
    remediation: str | None = None,
) -> AdvisoryProductOverride | None:
    """Add a product, or change a product's values (a hidden one is shown
    again). A field left None keeps its current value; a value equal to
    the vendor's isn't stored as an edit. Returns the override, or None
    when nothing differs from the vendor any more (the row is removed)."""
    product = _vendor_product(db, advisory, product_id)
    link, override = _rows(db, advisory, product_id)
    old = _audit_state(link, override)

    if status is not None and status not in OVERRIDE_PRODUCT_STATUSES:
        raise ProductOverrideError(f"Status must be one of {', '.join(OVERRIDE_PRODUCT_STATUSES)}")

    requested = {
        "status": status,
        "affected_versions": None if affected_versions is None else _clean_versions(affected_versions),
        "not_affected_versions": None if not_affected_versions is None else _clean_versions(not_affected_versions),
        "remediation": None if remediation is None else remediation.strip(),
    }

    if override is None:
        override = AdvisoryProductOverride(
            advisory_id=advisory.id, product_id=product.id, hidden=False, updated_by=user.username,
        )
        if link is None:
            # Added: always says its status.
            override.status = "affected"
        db.add(override)

    vendor = _vendor_values(link)
    for field, value in requested.items():
        if value is None:
            continue
        if vendor is not None and (value or None) == (vendor[field] or None):
            value = None  # the vendor's value: not an edit
        setattr(override, field, value)
    override.hidden = False

    if old is None:
        action = "PRODUCT_ADD"
    elif old == {"hidden": True}:
        action = "PRODUCT_UNHIDE_EDIT"
    else:
        action = "PRODUCT_EDIT"

    if link is not None and all(getattr(override, f) is None for f in FIELDS):
        # Nothing left that differs from the vendor.
        if inspect(override).pending:
            db.expunge(override)
        else:
            db.delete(override)
        db.flush()
        new = _audit_state(link, None)
        if new != old:
            _audit(db, user, action, advisory, product, old, new)
        db.commit()
        return None

    override.updated_by_id = user.id
    override.updated_by = user.username
    db.flush()
    new = _audit_state(link, override)
    _audit(db, user, action, advisory, product, old, new)
    db.commit()
    db.refresh(override)
    return override


def hide_product(
    db: Session,
    *,
    advisory: Advisory,
    product_id: int,
    user: User,
) -> None:
    """Hide a product the vendor listed wrongly. An analyst-added product
    is simply removed (revert)."""
    product = _vendor_product(db, advisory, product_id)
    link, override = _rows(db, advisory, product_id)
    if link is None:
        if override is None:
            raise ProductOverrideNotFound(f"Product {product_id} is not on this advisory")
        revert_product(db, advisory=advisory, product_id=product_id, user=user)
        return
    old = _audit_state(link, override)
    if old == {"hidden": True}:
        return
    if override is None:
        override = AdvisoryProductOverride(advisory_id=advisory.id, product_id=product.id)
        db.add(override)
    override.hidden = True
    override.updated_by_id = user.id
    override.updated_by = user.username
    db.flush()
    _audit(db, user, "PRODUCT_HIDE", advisory, product, old, {"hidden": True})
    db.commit()


def revert_product(
    db: Session,
    *,
    advisory: Advisory,
    product_id: int,
    user: User,
) -> None:
    """Back to the vendor's data: drop the analyst's override (shows a
    hidden product again, undoes edits, removes an added product)."""
    product = _vendor_product(db, advisory, product_id)
    link, override = _rows(db, advisory, product_id)
    if override is None:
        raise ProductOverrideNotFound(f"Product {product_id} has no analyst changes on this advisory")
    old = _audit_state(link, override)
    db.delete(override)
    db.flush()
    _audit(db, user, "PRODUCT_REVERT", advisory, product, old, _audit_state(link, None))
    db.commit()
