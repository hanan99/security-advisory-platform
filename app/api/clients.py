import re
import unicodedata
from datetime import date, datetime
from decimal import Decimal
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload, selectinload
from app.db.models import (
    Advisory,
    AdvisoryCVE,
    Client,
    ClientContact,
    ClientVendor,
    CVE,
    User,
    Vendor,
)
from app.db.session import get_db
from app.services.assignments import AssignmentError, AssignmentNotFound
from app.services.client_cve_tracking import (
    CveChange,
    get_tracking,
    not_affected_names,
    update_client_cve_tracking as update_client_cve_tracking_service,
)
from app.services.item_status import change_item_status
from app.services.client_cves import (
    DEFAULT_ORDER as DEFAULT_CVE_ORDER,
    DEFAULT_SORT as DEFAULT_CVE_SORT,
    ClientCVEFilters,
    list_client_cves,
)
from app.services.advisory_completion import (
    advisory_ids_for_client_cves,
    sync_advisory_completion,
)
from app.api.auth import get_current_user
from app.api.patch_schedule import (
    PlannedDateIn,
    parse_planned_or_400,
    planned_date_required,
)
from app.api.done_on import DoneOnIn, parse_done_on_or_400
from app.services import item_done_on, item_time, patch_schedule, version_notes
from app.services.client_crypto import blind_index
from app.services.audit import (
    add_audit_log,
    build_audit_changes,
)

# Only for clients marked affected; a not-affected client has none.
ClientCVEStatus = Literal[
    "REVIEWING",
    "SCHEDULED",
    "UPDATED",
]

def _contract_number_index(contract_number: str) -> str:
    """Blind index of a contract number: the only way to look one up, as
    the number itself is stored encrypted."""
    return blind_index(
        contract_number,
        table="clients",
        column="contract_number",
    )


def _name_key(name: str | None) -> str:
    """A name as it sorts: ignoring upper/lower case and accents."""
    decomposed = unicodedata.normalize("NFKD", name or "")
    return "".join(c for c in decomposed if not unicodedata.combining(c)).casefold()


def _by_name(client: Client) -> tuple[str, int]:
    """Sort key for clients: names are encrypted, so sorting happens here
    after decrypting, not in SQL."""
    return _name_key(client.name), client.id


# The Clients page's sort choices (?sort=): name A→Z (default), Z→A,
# priority High→Low, Low→High; within a priority by name A→Z.
ClientSort = Literal["name", "name-desc", "priority", "priority-low"]
PRIORITY_RANK = {"high": 0, "medium": 1, "low": 2}


def sort_clients(clients: list[Client], sort: ClientSort = "name") -> list[Client]:
    """All clients in the chosen order, before the page splits them into
    pages. Clients without a (known) priority come last both ways."""
    if sort == "name-desc":
        return sorted(clients, key=_by_name, reverse=True)
    if sort in ("priority", "priority-low"):
        sign = 1 if sort == "priority" else -1

        def key(client: Client):
            rank = PRIORITY_RANK.get((client.priority or "").strip().casefold())
            return (rank is None, sign * (rank or 0), *_by_name(client))

        return sorted(clients, key=key)
    return sorted(clients, key=_by_name)


router = APIRouter(
    prefix="/api/clients",
    tags=["clients"],
    # Client data is the most sensitive data here: every route needs a
    # logged-in user, reads included. Declared on the router rather than
    # per route so a route added later can't be left open by mistake;
    # routes that also take current_user (for the audit log) share the
    # same cached check.
    dependencies=[Depends(get_current_user)],
)

# Deliberately loose: something@domain.tld, no spaces.
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _clean_contacts(
    contacts: list[ClientContactCreate] | list[ClientContactUpdate],
) -> list:
    """The submitted contacts with their fields stripped (empty -> None),
    fully empty rows left out. A contact needs one of name, email or
    phone; an email, when given, must look like one."""
    cleaned = []

    for contact in contacts:
        name, email, phone = (
            (value or "").strip() or None
            for value in (
                contact.name,
                contact.email,
                contact.phone,
            )
        )

        if not (name or email or phone):
            continue

        if email and not EMAIL_PATTERN.match(email):
            raise HTTPException(
                status_code=400,
                detail="Invalid contact email address",
            )

        cleaned.append(
            contact.model_copy(
                update={
                    "name": name,
                    "email": email,
                    "phone": phone,
                }
            )
        )

    return cleaned


def _primary_contact_index(
    contacts: list[ClientContactCreate] | list[ClientContactUpdate],
) -> int | None:
    """Which submitted contact is primary: the one marked, if any (primary
    is optional, never assumed). More than one marked is refused."""
    marked = [
        index
        for index, contact in enumerate(contacts)
        if contact.is_primary
    ]

    if len(marked) > 1:
        raise HTTPException(
            status_code=400,
            detail="Only one contact can be primary",
        )

    return marked[0] if marked else None


def _contact_items(
    client: Client,
) -> list[ClientContactItem]:
    return [
        ClientContactItem(
            id=contact.id,
            name=contact.name,
            email=contact.email,
            phone=contact.phone,
            is_primary=contact.is_primary,
        )
        for contact in sorted(
            client.contacts,
            key=lambda item: (
                not item.is_primary,
                item.id,
            ),
        )
    ]


def _list_item(
    client: Client,
    technologies: list[str],
) -> "ClientListItem":
    return ClientListItem(
        id=client.id,
        name=client.name,

        contract_number=client.contract_number,
        annual_contract_fee=client.annual_contract_fee,
        contract_start=client.contract_start,
        contract_end=client.contract_end,
        contract_type=client.contract_type,
        priority=client.priority,

        contacts=_contact_items(client),

        notes=client.notes,

        technologies=sorted(
            technologies,
            key=str.lower,
        ),
    )


def _client_audit_snapshot(
    db: Session,
    client: Client,
) -> dict:
    contacts = db.scalars(
        select(ClientContact)
        .where(
            ClientContact.client_id
            == client.id
        )
        .order_by(
            ClientContact.id
        )
    ).all()

    vendor_links = db.scalars(
        select(ClientVendor)
        .where(
            ClientVendor.client_id
            == client.id
        )
        .order_by(
            ClientVendor.vendor_id
        )
    ).all()

    return {
        "name": client.name,
        "contract_number": (
            client.contract_number
        ),
        "annual_contract_fee": (
            client.annual_contract_fee
        ),
        "contract_start": (
            client.contract_start
        ),
        "contract_end": (
            client.contract_end
        ),
        "contract_type": (
            client.contract_type
        ),
        "priority": client.priority,
        "notes": client.notes,

        "contacts": [
            {
                "id": contact.id,
                "name": contact.name,
                "email": contact.email,
                "phone": contact.phone,
                "is_primary": contact.is_primary,
            }
            for contact in contacts
        ],

        "vendors": [
            {
                "vendor_id": (
                    link.vendor_id
                ),
                "analysis_enabled": (
                    link.analysis_enabled
                ),
                "remediation_enabled": (
                    link.remediation_enabled
                ),
                "remediation_notes": (
                    link.remediation_notes
                ),
                "sla_remediation": (
                    link.sla_remediation
                ),
            }
            for link in vendor_links
        ],
    }


class ClientContactItem(BaseModel):
    id: int
    name: str | None
    email: str | None
    phone: str | None
    is_primary: bool


class ClientListItem(BaseModel):
    id: int
    name: str

    contract_number: str | None
    annual_contract_fee: Decimal | None
    contract_start: date | None
    contract_end: date | None
    contract_type: str | None
    priority: str | None

    # Every contact, the primary one (if any) first.
    contacts: list[ClientContactItem] = Field(
        default_factory=list
    )

    notes: str | None = None

    technologies: list[str] = Field(
        default_factory=list
    )

class ClientVendorCreate(BaseModel):
    vendor_id: int
    analysis_enabled: bool = False
    remediation_enabled: bool = False
    remediation_notes: str | None = None
    sla_remediation: str | None = None


# A contact needs one of name, email or phone; fully empty ones are
# ignored. At most one contact of a client is primary, and none is fine.
class ClientContactCreate(BaseModel):
    name: str | None = None
    email: str | None = None
    phone: str | None = None
    is_primary: bool = False

class ClientContactUpdate(BaseModel):
    id: int | None = None
    name: str | None = None
    email: str | None = None
    phone: str | None = None
    is_primary: bool = False


class ClientCreate(BaseModel):
    name: str
    contract_number: str | None = None
    annual_contract_fee: Decimal | None = None
    contract_start: date | None = None
    contract_end: date | None = None
    notes: str | None = None
    contract_type: str | None = None
    priority: str | None = None

    vendors: list[ClientVendorCreate] = Field(
        default_factory=list
    )
    contacts: list[ClientContactCreate] = Field(
        default_factory=list
    )

class ClientUpdate(BaseModel):
    name: str

    contract_number: str | None = None
    annual_contract_fee: Decimal | None = None
    contract_start: date | None = None
    contract_end: date | None = None

    contract_type: str | None = None
    priority: str | None = None
    notes: str | None = None

    contacts: list[ClientContactUpdate] | None = None

    vendors: list[ClientVendorCreate] | None = None

class ClientVendorItem(BaseModel):
    vendor_id: int
    vendor_name: str
    analysis_enabled: bool
    remediation_enabled: bool
    remediation_notes: str | None
    sla_remediation: str | None

class ClientVendorUpdate(BaseModel):
    analysis_enabled: bool = False
    remediation_enabled: bool = False
    remediation_notes: str | None = None
    sla_remediation: str | None = None

class ClientDetail(BaseModel):
    id: int
    name: str
    contract_number: str | None
    annual_contract_fee: Decimal | None
    contract_start: date | None
    contract_end: date | None

    contract_type: str | None
    priority: str | None
    # Primary contact (if any) first, then by id.
    contacts: list[ClientContactItem]

    notes: str | None

    vendors: list[ClientVendorItem]

class ClientCVETrackingUpdate(BaseModel):
    # The advisory whose status this is: a CVE in two advisories has a
    # status in each, and only this one changes.
    advisory_id: int
    status: ClientCVEStatus | None = None
    # True: Affected; False: Not checked.
    is_affected: bool | None = None
    # True: Not affected (checked; who and when recorded); False: Not
    # checked.
    not_affected: bool | None = None
    # Patch scheduling (trial, only read while it's switched on): the
    # planned date for the item if this change makes it Scheduled.
    planned: PlannedDateIn | None = None
    # No longer used (an older page may still send it): a status now
    # always reaches every CVE of the advisory for the client but the
    # Not affected ones.
    all_affected: bool = False
    # The item's remediation time (minutes) if this makes it Updated --
    # required then (409 "time_spent_required"), never for an Analysis
    # only client. 0: none (Delivery on the Scheduled stage). An older
    # page's {CVE id: minutes} is added up.
    time_spent: int | dict[str, int | None] | None = None
    # Optional "Done on" for the item (with the time, no planned date).
    done_on: DoneOnIn | None = None
    # The "Mark as Updated?" confirmation answered (Analysis only clients:
    # 409 "updated_confirm_required" without).
    confirmed: bool = False

class ClientCVETrackingResponse(BaseModel):
    client_id: int
    advisory_id: int
    cve_id: str

    is_affected: bool
    status: ClientCVEStatus | None
    reviewed_at: datetime | None

    # Marked Not affected: when and by whom (None: unknown).
    not_affected: bool = False
    not_affected_at: datetime | None = None
    not_affected_by: str | None = None

    created_at: datetime
    updated_at: datetime

    # The advisory's other CVEs this status change also set for the
    # client ("CVE-..."; Not affected ones are never among them).
    other_cves_changed: list[str] = []
    # CVEs this change made Affected (the version-note popups, as on
    # Workflow / My Workspace).
    newly_affected: list[str] = []

    # Advisories whose workflow status changed automatically because of
    # this change: [{"advisory_id", "old", "new"}].
    advisory_status_changes: list[dict] = []



class ClientCVEItem(BaseModel):
    cve_id: str

    advisory_db_id: int
    advisory_reference: str
    advisory_title: str

    vendor_name: str

    cvss: float | None
    severity: str | None

    published_at: datetime | None

    source_url: str

    analysis_enabled: bool
    remediation_enabled: bool
    
    is_affected: bool
    client_status: ClientCVEStatus | None
    reviewed_at: datetime | None
    # Marked Not affected: when and by whom (None: unknown).
    not_affected: bool = False
    not_affected_at: datetime | None = None
    not_affected_by: str | None = None

    updated_at: datetime | None
    # Latest of the status change and the two assignments.
    last_change: datetime | None
    # The advisory's work for this client, per stage (None: unassigned).
    review_assignee_id: int | None
    review_assignee: str | None
    update_assignee_id: int | None
    update_assignee: str | None
    # The note's hover text; "" without a note or while not
    # marked Affected.
    version_note: str = ""


class ClientCVEList(BaseModel):
    # Matching the filters / all the client's related CVEs.
    total: int
    total_all: int
    limit: int
    offset: int
    items: list[ClientCVEItem]
    # Present among all the client's related CVEs, for the filter menus.
    vendors: list[str]
    severities: list[str]


@router.get(
    "/",
    response_model=list[ClientListItem],
)
def get_clients(
    sort: ClientSort = "name",
    db: Session = Depends(get_db),
):
    statement = (
        select(Client)
        .options(
            joinedload(Client.vendor_links)
            .joinedload(ClientVendor.vendor),
            selectinload(Client.contacts),
        )
    )

    clients = sort_clients(
        db.scalars(statement)
        .unique()
        .all(),
        sort,
    )

    return [
        _list_item(
            client,
            [
                link.vendor.name
                for link
                in client.vendor_links
            ],
        )
        for client in clients
    ]




@router.post(
    "/",
    response_model=ClientListItem,
    status_code=201,
)
def create_client(
    payload: ClientCreate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    name = payload.name.strip()

    if not name:
        raise HTTPException(
            status_code=400,
            detail="Client name is required",
        )

    contract_number = (
        payload.contract_number.strip()
        if payload.contract_number
        else None
    )

    if contract_number:
        existing = db.scalar(
            select(Client).where(
                Client.contract_number_bidx
                == _contract_number_index(
                    contract_number
                )
            )
        )

        if existing is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "A client with this contract "
                    "number already exists"
                ),
            )

    client = Client(
        name=name,
        contract_number=contract_number,
        annual_contract_fee=payload.annual_contract_fee,
        contract_start=payload.contract_start,
        contract_end=payload.contract_end,
        contract_type=(
            payload.contract_type.strip()
            if payload.contract_type
            else None
        ),
        priority=(
            payload.priority.strip()
            if payload.priority
            else None
        ),
        notes=payload.notes,
    )

    contacts = _clean_contacts(payload.contacts)

    primary_index = _primary_contact_index(
        contacts
    )

    db.add(client)
    vendor_ids = [
        item.vendor_id
        for item in payload.vendors
    ]

    if len(vendor_ids) != len(set(vendor_ids)):
        raise HTTPException(
            status_code=400,
            detail="Duplicate vendors are not allowed",
        )

    vendors: list[Vendor] = []
    if vendor_ids:
        vendors = db.scalars(
            select(Vendor).where(
                Vendor.id.in_(vendor_ids)
            )
        ).all()

        found_vendor_ids = {
            vendor.id
            for vendor in vendors
        }

        missing_vendor_ids = (
            set(vendor_ids)
            - found_vendor_ids
        )

        if missing_vendor_ids:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Unknown vendor IDs: "
                    + ", ".join(
                        str(vendor_id)
                        for vendor_id
                        in sorted(
                            missing_vendor_ids
                        )
                    )
                ),
            )

    db.flush()

    for index, contact in enumerate(
        contacts
    ):
        db.add(
            ClientContact(
                client_id=client.id,
                name=contact.name,
                email=contact.email,
                phone=contact.phone,
                is_primary=(
                    index == primary_index
                ),
            )
        )

    # Existing vendor creation stays after contacts.
    for item in payload.vendors:
        db.add(
            ClientVendor(
                client_id=client.id,
                vendor_id=item.vendor_id,
                analysis_enabled=(
                    item.analysis_enabled
                ),
                remediation_enabled=(
                    item.remediation_enabled
                ),
                remediation_notes=(
                    item.remediation_notes
                ),
                sla_remediation=(
                    item.sla_remediation
                ),
            )
        )
    db.flush()

    created_snapshot = (
        _client_audit_snapshot(
            db,
            client,
        )
    )

    add_audit_log(
        db,
        user=current_user,
        action="CREATE",
        entity_type="CLIENT",
        entity_id=client.id,
        changes={
            "created": (
                created_snapshot
            ),
        },
    )

    db.commit()
    db.refresh(client)

    return _list_item(
        client,
        [
            vendor.name
            for vendor in vendors
        ],
    )

@router.get(
    "/{client_id}",
    response_model=ClientDetail,
)
def get_client(
    client_id: int,
    db: Session = Depends(get_db),
):
    statement = (
        select(Client)
        .options(
            joinedload(Client.vendor_links)
            .joinedload(ClientVendor.vendor),
            joinedload(Client.contacts),
        )
        .where(
            Client.id == client_id
        )
    )

    client = db.scalars(
        statement
    ).unique().one_or_none()

    if client is None:
        raise HTTPException(
            status_code=404,
            detail="Client not found",
        )

    vendors = sorted(
        client.vendor_links,
        key=lambda link: link.vendor.name.lower(),
    )

    return ClientDetail(
        id=client.id,
        name=client.name,
        contract_number=client.contract_number,
        contract_type=client.contract_type,
        priority=client.priority,
        annual_contract_fee=client.annual_contract_fee,
        contract_start=client.contract_start,
        contract_end=client.contract_end,
        notes=client.notes,
        contacts=_contact_items(client),
        vendors=[
            ClientVendorItem(
                vendor_id=link.vendor.id,
                vendor_name=link.vendor.name,
                analysis_enabled=link.analysis_enabled,
                remediation_enabled=link.remediation_enabled,
                remediation_notes=link.remediation_notes,
                sla_remediation=link.sla_remediation,
            )
            for link in vendors
        ],

    )


@router.get(
    "/{client_id}/cves",
    response_model=ClientCVEList,
)
def get_client_cves(
    client_id: int,
    # Filters, sort and paging apply to all the client's related CVEs
    # (app/services/client_cves.py).
    status: list[str] = Query(default=[]),
    affected: bool | None = None,
    vendor: list[str] = Query(default=[]),
    severity: list[str] = Query(default=[]),
    min_cvss: float | None = Query(default=None, ge=0, le=10),
    published_from: date | None = None,
    published_to: date | None = None,
    updated_from: date | None = None,
    updated_to: date | None = None,
    changed_from: date | None = None,
    changed_to: date | None = None,
    review_assignee: str | None = None,
    update_assignee: str | None = None,
    sort: str = DEFAULT_CVE_SORT,
    order: Literal["asc", "desc"] = DEFAULT_CVE_ORDER,
    limit: int = Query(
        default=20,
        ge=1,
        le=200,
    ),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    client = db.get(
        Client,
        client_id,
    )

    if client is None:
        raise HTTPException(
            status_code=404,
            detail="Client not found",
        )

    filters = ClientCVEFilters(
        statuses=status,
        affected=affected,
        vendors=vendor,
        severities=severity,
        min_cvss=min_cvss,
        published_from=published_from,
        published_to=published_to,
        updated_from=updated_from,
        updated_to=updated_to,
        changed_from=changed_from,
        changed_to=changed_to,
        review_assignee=review_assignee,
        update_assignee=update_assignee,
    )

    try:
        page = list_client_cves(
            db,
            client_id,
            filters,
            sort=sort,
            order=order,
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    notes = version_notes.summaries(
        db,
        ((client_id, row["advisory_id"], row["cve_id"]) for row in page.rows if row["is_affected"]),
    )

    return ClientCVEList(
        total=page.total,
        total_all=page.total_all,
        limit=limit,
        offset=offset,
        vendors=page.vendors,
        severities=page.severities,
        items=[
            ClientCVEItem(
                cve_id=row["cve_id"],
                advisory_db_id=row["advisory_id"],
                advisory_reference=row["advisory_reference"],
                advisory_title=row["advisory_title"],
                vendor_name=row["vendor_name"],
                cvss=row["cvss"],
                severity=row["severity"],
                published_at=row["published_at"],
                updated_at=row["updated_at"],
                source_url=row["source_url"],
                analysis_enabled=row["analysis_enabled"],
                remediation_enabled=row["remediation_enabled"],
                is_affected=bool(row["is_affected"]),
                client_status=row["client_status"],
                reviewed_at=row["reviewed_at"],
                not_affected=row["not_affected_at"] is not None,
                not_affected_at=row["not_affected_at"],
                not_affected_by=row["not_affected_by"],
                last_change=row["last_change"],
                review_assignee_id=row["review_assignee_id"],
                review_assignee=row["review_assignee"],
                update_assignee_id=row["update_assignee_id"],
                update_assignee=row["update_assignee"],
                version_note=(
                    notes.get((client_id, row["advisory_id"], row["cve_id"]), "")
                    if row["is_affected"]
                    else ""
                ),
            )
            for row in page.rows
        ],
    )


def _decide_one_cve(db: Session, *, client_id: int, advisory_id: int, cve: CVE | None, normalized_cve: str,
                    payload: "ClientCVETrackingUpdate", user: User, planned, old: tuple):
    """A decision on ONE CVE (no status): Affected, Not affected, or back
    to Not checked -- never reaching the advisory's other CVEs. One
    CLIENT_CVE_TRACKING entry when it changed; the planned date and Done
    on are tidied (an unticked Scheduled / Updated CVE can leave the item
    without one); the automatic completion. Returns (tracking, advisory
    status changes). Not committed."""
    old_affected, old_status, old_not_affected = old
    schedule_before = patch_schedule.snapshot(db, client_id, [advisory_id]) if patch_schedule.enabled() else {}
    time_before = item_time.snapshot(db, advisory_id, client_id, list(db.scalars(
        select(AdvisoryCVE.cve_id).where(AdvisoryCVE.advisory_id == advisory_id)))) if cve is not None else {}
    tracking = update_client_cve_tracking_service(
        db, client_id=client_id, advisory_id=advisory_id, cve_identifier=normalized_cve,
        is_affected=payload.is_affected, not_affected=payload.not_affected, user_id=user.id,
    )
    changes = {}
    if old_affected != bool(tracking.is_affected):
        changes["is_affected"] = {"old": old_affected, "new": bool(tracking.is_affected)}
    if old_status != tracking.status:
        changes["status"] = {"old": old_status, "new": tracking.status}
    if old_not_affected != (tracking.not_affected_at is not None):
        changes["not_affected"] = {"old": old_not_affected, "new": tracking.not_affected_at is not None}
    if changes:
        add_audit_log(db, user=user, action="UPDATE", entity_type="CLIENT_CVE_TRACKING",
                      entity_id=f"{client_id}:{advisory_id}:{normalized_cve}", changes=changes)
    patch_schedule.apply_status_change(db, client_id=client_id, before=schedule_before, planned=planned, user=user)
    item_time.apply_status_change(db, advisory_id=advisory_id, client_id=client_id, before=time_before,
                                  times=None, user=user, done_on=None)
    advisory_changes = []
    if changes:
        advisory_changes = sync_advisory_completion(
            db, [advisory_id], reopen=bool(tracking.is_affected) and not old_affected)
    return tracking, advisory_changes


@router.put(
    (
        "/{client_id}/cves/"
        "{cve_identifier}/tracking"
    ),
    response_model=(
        ClientCVETrackingResponse
    ),
)
def update_client_cve_tracking(
    client_id: int,
    cve_identifier: str,
    payload: ClientCVETrackingUpdate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    if (
        payload.status is None
        and payload.is_affected is None
        and payload.not_affected is None
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                "Provide status, is_affected "
                "and/or not_affected"
            ),
        )

    if payload.is_affected and payload.not_affected:
        raise HTTPException(
            status_code=400,
            detail=(
                "A client can't be both affected "
                "and not affected"
            ),
        )

    normalized_cve = (
        cve_identifier
        .strip()
        .upper()
    )

    # ---------------------------------
    # Capture the state BEFORE changing
    # anything.
    # ---------------------------------
    cve_before = db.scalar(
        select(CVE).where(
            CVE.cve_id
            == normalized_cve
        )
    )

    existing_tracking = None

    if cve_before is not None:
        existing_tracking = get_tracking(
            db,
            client_id=client_id,
            advisory_id=payload.advisory_id,
            cve_id=cve_before.id,
        )

    old_is_affected = (
        bool(
            existing_tracking.is_affected
        )
        if existing_tracking is not None
        else False
    )

    old_status = (
        existing_tracking.status
        if existing_tracking is not None
        else None
    )

    old_not_affected = (
        existing_tracking is not None
        and existing_tracking.not_affected_at
        is not None
    )

    # The popups' answers: the planned date (trial), the remediation time,
    # the Done on.
    planned = parse_planned_or_400(payload.planned) if patch_schedule.enabled() else None
    try:
        times = item_time.parse_times(payload.time_spent)
    except item_time.TimeSpentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    done_on = parse_done_on_or_400(payload.done_on)
    if payload.status is not None and (payload.is_affected is False or payload.not_affected):
        raise HTTPException(status_code=400, detail="A status needs the CVE marked Affected")

    others: list[str] = []
    newly_affected: list[str] = []
    advisory_changes = []
    try:
        if payload.status is not None:
            # A status: the ONE shared path (app/services/item_status.py),
            # exactly as Workflow / My Workspace / Calendar -- every CVE of
            # the advisory for the client but the Not affected ones, one
            # planned date, one remediation time, one Recent Changes line.
            # An "Affected" tick sent with it is applied first, as part of it.
            earlier = []
            if payload.is_affected and not old_is_affected:
                update_client_cve_tracking_service(
                    db, client_id=client_id, advisory_id=payload.advisory_id, cve_identifier=normalized_cve,
                    is_affected=True, user_id=current_user.id,
                )
                earlier.append(CveChange(cve_before.id, normalized_cve, False, None))
            clicked = (get_tracking(db, client_id=client_id, advisory_id=payload.advisory_id, cve_id=cve_before.id)
                       if cve_before is not None else None)
            if clicked is None or not clicked.is_affected:
                raise ValueError("Mark the CVE as affected before setting a status")
            result = change_item_status(
                db, advisory_id=payload.advisory_id, client_id=client_id, status=payload.status,
                user=current_user, planned=planned, times=times, done_on=done_on, earlier=earlier,
                confirmed=payload.confirmed,
            )
            tracking = clicked
            others = [c.cve for c in result.changes if c.cve_id != clicked.cve_id]
            newly_affected = result.newly_affected
            advisory_changes = result.advisory_changes
        else:
            # A decision on this CVE only (Affected / Not affected / back to
            # Not checked): the advisory and client pages' ticks, and the
            # bulk marking (app/services/client_bulk_marking.py) row by row.
            tracking, advisory_changes = _decide_one_cve(
                db, client_id=client_id, advisory_id=payload.advisory_id, cve=cve_before,
                normalized_cve=normalized_cve, payload=payload, user=current_user, planned=planned,
                old=(old_is_affected, old_status, old_not_affected),
            )
            if tracking.is_affected and not old_is_affected:
                newly_affected = [normalized_cve]
    except patch_schedule.PlannedDateRequired as exc:
        db.rollback()
        raise planned_date_required(exc) from exc
    except (item_time.TimeSpentRequired, item_time.UpdatedConfirmRequired) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=exc.detail()) from exc
    except (item_done_on.DoneOnError, item_time.TimeSpentError, AssignmentError) as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (ValueError, AssignmentNotFound) as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    cve = db.get(CVE, tracking.cve_id)
    new_not_affected = tracking.not_affected_at is not None

    # CVE tracking, automatic advisory changes and their audit records
    # are finalized in the same transaction.
    db.commit()
    db.refresh(tracking)

    return ClientCVETrackingResponse(
        client_id=tracking.client_id,
        advisory_id=tracking.advisory_id,
        cve_id=cve.cve_id,
        is_affected=(
            tracking.is_affected
        ),
        status=tracking.status,
        reviewed_at=(
            tracking.reviewed_at
        ),
        not_affected=new_not_affected,
        not_affected_at=tracking.not_affected_at,
        not_affected_by=not_affected_names(
            db, [tracking.not_affected_by_id]
        ).get(tracking.not_affected_by_id),
        created_at=tracking.created_at,
        updated_at=tracking.updated_at,
        other_cves_changed=others,
        newly_affected=newly_affected,
        advisory_status_changes=[
            {
                "advisory_id": advisory_id,
                "old": old,
                "new": new,
            }
            for advisory_id, old, new
            in advisory_changes
        ],
    )


class CveTimeIn(BaseModel):
    # The advisory the time is for (one remediation time per client +
    # advisory; the path's CVE is the row the pencil was clicked on).
    advisory_id: int
    # None: only the Done on (always for an Analysis only client).
    minutes: int | None = None
    # The item's "Done on" (not sent: unchanged; date "": removed).
    done_on: DoneOnIn | None = None


class CveTimeResponse(BaseModel):
    client_id: int
    advisory_id: int
    cve_id: str
    # The item's remediation time (None: none, e.g. Analysis only).
    minutes: int | None


@router.put(
    "/{client_id}/cves/{cve_identifier}/time-spent",
    response_model=CveTimeResponse,
)
def put_client_cve_time(
    client_id: int,
    cve_identifier: str,
    payload: CveTimeIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """The pencil next to a client's time (advisory page): correct the
    item's remediation time (client + advisory), or add one to an item
    with an Updated CVE and none. Audited; CVE users only (the write
    guard). done_on changes or removes the item's Done on too; minutes
    left out: only that (Analysis only clients have no time)."""
    done_on = parse_done_on_or_400(payload.done_on)
    try:
        row = item_time.set_time(db, advisory_id=payload.advisory_id, client_id=client_id,
                                 minutes=payload.minutes, user=current_user, done_on=done_on)
    except (item_time.TimeSpentError, item_done_on.DoneOnError) as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except item_time.ItemTimeNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return CveTimeResponse(client_id=client_id, advisory_id=payload.advisory_id,
                           cve_id=cve_identifier.strip().upper(), minutes=row.minutes if row is not None else None)


class VersionNoteOut(BaseModel):
    client_id: int
    client_name: str
    advisory_id: int
    advisory_reference: str
    cve_id: str
    # The client's CVE in this advisory is marked Affected (the pages
    # show the note only then).
    is_affected: bool
    # False: no note yet (the fields below are empty).
    exists: bool
    note: str = ""
    summary: str = ""
    updated_by: str | None = None
    updated_at: datetime | None = None


class VersionNoteIn(BaseModel):
    # The advisory the note is for (per client + advisory + CVE).
    advisory_id: int
    # Empty clears the note.
    note: str | None = None


def _version_note_out(db: Session, client_id: int, advisory_id: int, cve_identifier: str) -> VersionNoteOut:
    try:
        advisory, cve = version_notes.resolve(
            db, client_id=client_id, advisory_id=advisory_id, cve_identifier=cve_identifier,
        )
    except version_notes.VersionNoteNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    client = db.get(Client, client_id)
    tracking = get_tracking(db, client_id=client_id, advisory_id=advisory_id, cve_id=cve.id)
    row = version_notes.get_note(db, client_id=client_id, advisory_id=advisory_id, cve_id=cve.id)
    out = VersionNoteOut(
        client_id=client_id,
        client_name=client.name or "",
        advisory_id=advisory_id,
        advisory_reference=advisory.advisory_id,
        cve_id=cve.cve_id,
        is_affected=bool(tracking is not None and tracking.is_affected),
        exists=row is not None,
    )
    if row is not None:
        out.note = row.note or ""
        out.summary = version_notes.note_summary(row)
        out.updated_by = not_affected_names(db, [row.updated_by_id]).get(row.updated_by_id)
        out.updated_at = row.updated_at
    return out


@router.get(
    "/{client_id}/cves/{cve_identifier}/version-note",
    response_model=VersionNoteOut,
)
def get_client_cve_version_note(
    client_id: int,
    cve_identifier: str,
    advisory_id: int,
    db: Session = Depends(get_db),
):
    """The note of the client's CVE in that advisory (empty when there's
    none). Every role may read."""
    return _version_note_out(db, client_id, advisory_id, cve_identifier)


@router.put(
    "/{client_id}/cves/{cve_identifier}/version-note",
    response_model=VersionNoteOut,
)
def put_client_cve_version_note(
    client_id: int,
    cve_identifier: str,
    payload: VersionNoteIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create or change the note (empty clears it). Only for a client
    marked Affected; audited (that it changed, never the text); CVE users
    only (the write guard)."""
    try:
        version_notes.save_note(
            db,
            client_id=client_id,
            advisory_id=payload.advisory_id,
            cve_identifier=cve_identifier,
            note=payload.note,
            user=current_user,
        )
    except version_notes.VersionNoteNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except version_notes.VersionNoteError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return _version_note_out(db, client_id, payload.advisory_id, cve_identifier)


@router.delete(
    "/{client_id}/cves/{cve_identifier}/version-note",
    status_code=204,
)
def delete_client_cve_version_note(
    client_id: int,
    cve_identifier: str,
    advisory_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Clear the note (204 also when there was none). Audited; CVE users
    only (the write guard)."""
    try:
        version_notes.clear_note(
            db, client_id=client_id, advisory_id=advisory_id, cve_identifier=cve_identifier, user=current_user,
        )
    except version_notes.VersionNoteNotFound as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()


@router.put(
    "/{client_id}/vendors/{vendor_id}",
    response_model=ClientVendorItem,
)
def update_client_vendor(
    client_id: int,
    vendor_id: int,
    payload: ClientVendorUpdate,
        current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    client = db.get(
        Client,
        client_id,
    )

    if client is None:
        raise HTTPException(
            status_code=404,
            detail="Client not found",
        )

    vendor = db.get(
        Vendor,
        vendor_id,
    )

    if vendor is None:
        raise HTTPException(
            status_code=404,
            detail="Vendor not found",
        )

    link = db.get(
        ClientVendor,
        (client_id, vendor_id),
    )
    
    link_was_new = (
        link is None
    )

    old_values = (
        None
        if link is None
        else {
            "analysis_enabled": (
                link.analysis_enabled
            ),
            "remediation_enabled": (
                link.remediation_enabled
            ),
            "remediation_notes": (
                link.remediation_notes
            ),
            "sla_remediation": (
                link.sla_remediation
            ),
        }
    )

    if link is None:
        link = ClientVendor(
            client_id=client_id,
            vendor_id=vendor_id,
        )
        db.add(link)

    link.analysis_enabled = (
        payload.analysis_enabled
    )
    link.remediation_enabled = (
        payload.remediation_enabled
    )
    link.remediation_notes = (
        payload.remediation_notes
    )
    link.sla_remediation = (
        payload.sla_remediation
    )


    db.flush()

    new_values = {
        "analysis_enabled": (
            link.analysis_enabled
        ),
        "remediation_enabled": (
            link.remediation_enabled
        ),
        "remediation_notes": (
            link.remediation_notes
        ),
        "sla_remediation": (
            link.sla_remediation
        ),
    }

    if link_was_new:
        add_audit_log(
            db,
            user=current_user,
            action="CREATE",
            entity_type="CLIENT_VENDOR",
            entity_id=(
                f"{client_id}:{vendor_id}"
            ),
            changes={
                "created": new_values,
            },
        )

    else:
        changes = build_audit_changes(
            old_values,
            new_values,
        )

        if changes:
            add_audit_log(
                db,
                user=current_user,
                action="UPDATE",
                entity_type=(
                    "CLIENT_VENDOR"
                ),
                entity_id=(
                    f"{client_id}:"
                    f"{vendor_id}"
                ),
                changes=changes,
            )

    if link_was_new:
        # The client's affected CVEs of this vendor count again: may
        # reopen a COMPLETED advisory.
        sync_advisory_completion(
            db,
            advisory_ids_for_client_cves(
                db,
                client_id=client_id,
                vendor_id=vendor_id,
            ),
            reopen=True,
        )

    db.commit()
    db.refresh(link)

    return ClientVendorItem(
        vendor_id=vendor.id,
        vendor_name=vendor.name,
        analysis_enabled=link.analysis_enabled,
        remediation_enabled=link.remediation_enabled,
        remediation_notes=link.remediation_notes,
        sla_remediation=link.sla_remediation,
    )

@router.put(
    "/{client_id}",
    response_model=ClientDetail,
)
def update_client(
    client_id: int,
    payload: ClientUpdate,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    client = db.get(
        Client,
        client_id,
    )

    if client is None:
        raise HTTPException(
            status_code=404,
            detail="Client not found",
        )

    name = payload.name.strip()

    if not name:
        raise HTTPException(
            status_code=400,
            detail="Client name is required",
        )

    contract_number = (
        payload.contract_number.strip()
        if payload.contract_number
        else None
    )

    if contract_number:
        existing = db.scalar(
            select(Client).where(
                Client.contract_number_bidx
                == _contract_number_index(
                    contract_number
                ),
                Client.id != client_id,
            )
        )

        if existing is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "A client with this contract "
                    "number already exists"
                ),
            )

    # ---------------------------------
    # Validate contacts before changing
    # anything in the database.
    # ---------------------------------
    if payload.contacts is not None:
        contacts = _clean_contacts(payload.contacts)

        contact_ids = [
            item.id
            for item in contacts
            if item.id is not None
        ]

        if len(contact_ids) != len(
            set(contact_ids)
        ):
            raise HTTPException(
                status_code=400,
                detail="Duplicate contact IDs are not allowed",
            )

        primary_index = _primary_contact_index(
            contacts
        )

        if contact_ids:
            existing_contact_ids = set(
                db.scalars(
                    select(ClientContact.id).where(
                        ClientContact.client_id
                        == client_id,
                        ClientContact.id.in_(
                            contact_ids
                        ),
                    )
                ).all()
            )

            missing_contact_ids = (
                set(contact_ids)
                - existing_contact_ids
            )

            if missing_contact_ids:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "Unknown contact IDs for "
                        "this client: "
                        + ", ".join(
                            str(contact_id)
                            for contact_id
                            in sorted(
                                missing_contact_ids
                            )
                        )
                    ),
                )

    # ---------------------------------
    # Validate vendors before changing
    # anything in the database.
    # ---------------------------------
    if payload.vendors is not None:
        vendor_ids = [
            item.vendor_id
            for item in payload.vendors
        ]

        if len(vendor_ids) != len(
            set(vendor_ids)
        ):
            raise HTTPException(
                status_code=400,
                detail="Duplicate vendors are not allowed",
            )

        if vendor_ids:
            found_vendor_ids = set(
                db.scalars(
                    select(Vendor.id).where(
                        Vendor.id.in_(
                            vendor_ids
                        )
                    )
                ).all()
            )

            missing_vendor_ids = (
                set(vendor_ids)
                - found_vendor_ids
            )

            if missing_vendor_ids:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "Unknown vendor IDs: "
                        + ", ".join(
                            str(vendor_id)
                            for vendor_id
                            in sorted(
                                missing_vendor_ids
                            )
                        )
                    ),
                )

    # ---------------------------------
    # Update client/company information.
    # ---------------------------------
    old_snapshot = (
        _client_audit_snapshot(
            db,
            client,
        )
    )
    client.name = name
    client.contract_number = contract_number

    client.annual_contract_fee = (
        payload.annual_contract_fee
    )

    client.contract_start = (
        payload.contract_start
    )

    client.contract_end = (
        payload.contract_end
    )

    client.contract_type = (
        payload.contract_type.strip()
        if payload.contract_type
        else None
    )

    client.priority = (
        payload.priority.strip()
        if payload.priority
        else None
    )

    client.notes = (
        payload.notes.strip()
        if payload.notes
        else None
    )

    # ---------------------------------
    # Synchronize contacts.
    # ---------------------------------
    if payload.contacts is not None:
        existing_contacts = {
            contact.id: contact
            for contact in db.scalars(
                select(ClientContact).where(
                    ClientContact.client_id
                    == client_id
                )
            ).all()
        }

        kept_contact_ids: set[int] = set()
        submitted_contacts: list[ClientContact] = []

        # Clear the old primary first: at most one primary per client
        # (unique index), also in between the UPDATEs of one flush.
        for contact in existing_contacts.values():
            contact.is_primary = False

        db.flush()

        for item in contacts:
            contact_name = item.name
            contact_email = item.email
            contact_phone = item.phone

            if item.id is None:
                contact = ClientContact(
                    client_id=client_id,
                    name=contact_name,
                    email=contact_email,
                    phone=contact_phone,
                )
                db.add(contact)

            else:
                contact = existing_contacts[
                    item.id
                ]

                contact.name = contact_name
                contact.email = contact_email
                contact.phone = contact_phone

                kept_contact_ids.add(
                    item.id
                )

            submitted_contacts.append(contact)

        # Any existing contact omitted from the
        # submitted list is intentionally removed.
        for contact_id, contact in (
            existing_contacts.items()
        ):
            if (
                contact_id
                not in kept_contact_ids
            ):
                db.delete(contact)

        db.flush()

        if primary_index is not None:
            submitted_contacts[
                primary_index
            ].is_primary = True

    # ---------------------------------
    # Synchronize managed vendors.
    # ---------------------------------
    if payload.vendors is not None:
        existing_links = {
            link.vendor_id: link
            for link in db.scalars(
                select(ClientVendor).where(
                    ClientVendor.client_id
                    == client_id
                )
            ).all()
        }

        submitted_vendor_ids = {
            item.vendor_id
            for item in payload.vendors
        }

        # Remove technologies no longer selected.
        for vendor_id, link in (
            existing_links.items()
        ):
            if (
                vendor_id
                not in submitted_vendor_ids
            ):
                db.delete(link)

        # Advisories whose affected clients change with the vendors:
        # removed vendors can only complete one, added vendors can
        # reopen one.
        removed_vendor_ids = (
            set(existing_links)
            - submitted_vendor_ids
        )
        added_vendor_ids = (
            submitted_vendor_ids
            - set(existing_links)
        )

        # Update existing technologies or add new.
        for item in payload.vendors:
            link = existing_links.get(
                item.vendor_id
            )

            if link is None:
                link = ClientVendor(
                    client_id=client_id,
                    vendor_id=item.vendor_id,
                )

                db.add(link)

            link.analysis_enabled = (
                item.analysis_enabled
            )

            link.remediation_enabled = (
                item.remediation_enabled
            )

            link.remediation_notes = (
                item.remediation_notes.strip()
                if item.remediation_notes
                else None
            )

            link.sla_remediation = (
                item.sla_remediation.strip()
                if item.sla_remediation
                else None
            )

    # Flush first so contacts/vendors that
    # were added/removed are reflected in
    # the new audit snapshot.
    db.flush()

    if payload.vendors is not None:
        for vendor_ids, reopen in (
            (removed_vendor_ids, False),
            (added_vendor_ids, True),
        ):
            sync_advisory_completion(
                db,
                {
                    advisory_id
                    for vendor_id in vendor_ids
                    for advisory_id
                    in advisory_ids_for_client_cves(
                        db,
                        client_id=client_id,
                        vendor_id=vendor_id,
                    )
                },
                reopen=reopen,
            )

    new_snapshot = (
        _client_audit_snapshot(
            db,
            client,
        )
    )

    changes = build_audit_changes(
        old_snapshot,
        new_snapshot,
    )

    if changes:
        add_audit_log(
            db,
            user=current_user,
            action="UPDATE",
            entity_type="CLIENT",
            entity_id=client.id,
            changes=changes,
        )

    # Client changes + audit record are
    # committed together.
    db.commit()

    # ---------------------------------
    # Reload complete client.
    # ---------------------------------
    statement = (
        select(Client)
        .options(
            joinedload(Client.vendor_links)
            .joinedload(ClientVendor.vendor),
            joinedload(Client.contacts),
        )
        .where(
            Client.id == client_id
        )
    )

    client = (
        db.scalars(statement)
        .unique()
        .one()
    )

    vendors = sorted(
        client.vendor_links,
        key=lambda link: (
            link.vendor.name.lower()
        ),
    )

    return ClientDetail(
        id=client.id,
        name=client.name,
        contract_number=client.contract_number,
        annual_contract_fee=client.annual_contract_fee,
        contract_start=client.contract_start,
        contract_end=client.contract_end,
        contract_type=client.contract_type,
        priority=client.priority,

        notes=client.notes,

        contacts=_contact_items(client),

        vendors=[
            ClientVendorItem(
                vendor_id=link.vendor.id,
                vendor_name=link.vendor.name,
                analysis_enabled=(
                    link.analysis_enabled
                ),
                remediation_enabled=(
                    link.remediation_enabled
                ),
                remediation_notes=(
                    link.remediation_notes
                ),
                sla_remediation=(
                    link.sla_remediation
                ),
            )
            for link in vendors
        ],
    )


@router.delete(
    "/{client_id}/vendors/{vendor_id}",
    status_code=204,
)
def remove_client_vendor(
    client_id: int,
    vendor_id: int,
    # The audit entry below records who removed the link, like every
    # other client change. Without this dependency current_user was
    # undefined, so the audit call raised NameError and every removal
    # failed with HTTP 500 before anything was deleted.
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    client = db.get(
        Client,
        client_id,
    )

    if client is None:
        raise HTTPException(
            status_code=404,
            detail="Client not found",
        )

    vendor = db.get(
        Vendor,
        vendor_id,
    )

    if vendor is None:
        raise HTTPException(
            status_code=404,
            detail="Vendor not found",
        )

    link = db.get(
        ClientVendor,
        (client_id, vendor_id),
    )

    if link is None:
        raise HTTPException(
            status_code=404,
            detail="Vendor is not assigned to this client",
        )

    deleted_values = {
        "vendor_id": vendor_id,
        "vendor_name": vendor.name,
        "analysis_enabled": (
            link.analysis_enabled
        ),
        "remediation_enabled": (
            link.remediation_enabled
        ),
        "remediation_notes": (
            link.remediation_notes
        ),
        "sla_remediation": (
            link.sla_remediation
        ),
    }

    add_audit_log(
        db,
        user=current_user,
        action="DELETE",
        entity_type="CLIENT_VENDOR",
        entity_id=(
            f"{client_id}:{vendor_id}"
        ),
        changes={
            "deleted": deleted_values,
        },
    )

    db.delete(link)

    # Without this client, the vendor's advisories may now have all
    # their affected clients UPDATED.
    sync_advisory_completion(
        db,
        advisory_ids_for_client_cves(
            db,
            client_id=client_id,
            vendor_id=vendor_id,
        ),
        reopen=False,
    )

    db.commit()

@router.delete(
    "/{client_id}",
    status_code=204,
)
def delete_client(
    client_id: int,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    client = db.get(
        Client,
        client_id,
    )

    if client is None:
        raise HTTPException(
            status_code=404,
            detail="Client not found",
        )

    deleted_snapshot = (
        _client_audit_snapshot(
            db,
            client,
        )
    )

    add_audit_log(
        db,
        user=current_user,
        action="DELETE",
        entity_type="CLIENT",
        entity_id=client.id,
        changes={
            "deleted": (
                deleted_snapshot
            ),
        },
    )

    # Advisories this client counted in; read before the delete
    # removes its tracking rows.
    advisory_ids = advisory_ids_for_client_cves(
        db,
        client_id=client.id,
    )

    db.delete(client)

    # Without this client, those advisories may now have all their
    # affected clients UPDATED.
    sync_advisory_completion(
        db,
        advisory_ids,
        reopen=False,
    )

    db.commit()