from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Client,
    ClientVendor,
    Vendor,
)
from app.db.session import get_db
from app.api.auth import get_current_user

router = APIRouter(
    prefix="/api/vendors",
    tags=["vendors"],
    # Every route here returns data (including which clients use a
    # vendor), so all of them need a logged-in user. Declared on the
    # router rather than per route so a route added later can't be left
    # open by mistake.
    dependencies=[Depends(get_current_user)],
)


class VendorListItem(BaseModel):
    id: int
    name: str

class VendorClientItem(BaseModel):
    client_id: int
    client_name: str

    analysis_enabled: bool
    remediation_enabled: bool

    sla_remediation: str | None
    remediation_notes: str | None


@router.get(
    "/",
    response_model=list[VendorListItem],
)
def get_vendors(
    db: Session = Depends(get_db),
):
    vendors = db.scalars(
        select(Vendor)
        .order_by(Vendor.name)
    ).all()

    return [
        VendorListItem(
            id=vendor.id,
            name=vendor.name,
        )
        for vendor in vendors
    ]

@router.get(
    "/{vendor_id}/clients",
    response_model=list[VendorClientItem],
)
def get_vendor_clients(
    vendor_id: int,
    db: Session = Depends(get_db),
):
    vendor = db.get(
        Vendor,
        vendor_id,
    )

    if vendor is None:
        raise HTTPException(
            status_code=404,
            detail="Vendor not found",
        )

    statement = (
        select(
            ClientVendor,
            Client,
        )
        .join(
            Client,
            Client.id
            == ClientVendor.client_id,
        )
        .where(
            ClientVendor.vendor_id
            == vendor_id
        )
    )

    # Client names are encrypted: sorted here after decrypting.
    rows = sorted(
        db.execute(
            statement
        ).all(),
        key=lambda row: (
            (row[1].name or "").casefold(),
            row[1].id,
        ),
    )

    return [
        VendorClientItem(
            client_id=client.id,
            client_name=client.name,
            analysis_enabled=(
                link.analysis_enabled
            ),
            remediation_enabled=(
                link.remediation_enabled
            ),
            sla_remediation=(
                link.sla_remediation
            ),
            remediation_notes=(
                link.remediation_notes
            ),
        )
        for link, client in rows
    ]