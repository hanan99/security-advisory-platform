from dataclasses import dataclass
from datetime import datetime, date
from typing import Literal
from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Response,
)
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.db.session import get_db
from app.api.auth import get_current_user

from app.services.advisory_export import (
    EXPORT_LIMIT,
    describe_filters,
    export_filename,
    render_advisories_pdf,
    too_many_message,
)
from app.services.advisory_events import (
    LOCAL_TZ,
    advisory_history,
    last_detected_at,
    last_detected_between,
    local_day_bounds,
    local_days_bounds,
    local_last_days,
)
from app.services.advisory_products import advisory_products
from app.services.assignments import assignments_for
from app.services.client_cve_tracking import not_affected_names
from app.services.not_applicable_clients import not_affected_by_label
from app.api.assignment_fields import StageAssignmentResponse, stage_response
from app.services.advisory_tracking import (
    DEFAULT_STATUS,
    cvss_is_manual,
    effective_cvss,
    effective_severity,
    is_cvss_na,
)
from app.collectors.fortinet import details_pending_note
from app.collectors.vmware_cert import cert_alert_note
from app.services.advisory_relevance import (
    count_advisories,
    get_advisory_by_id,
    list_advisories,
    potential_client_counts,
)
from app.db.models import (
    Client,
    ClientCVETracking,
    ClientVendor,
    User,
)
from app.services import item_done_on, item_time, version_notes
from app.services.contracts import analysis_only_clients

router = APIRouter(
    prefix="/api/advisories",
    tags=["advisories"],
    # Every route here returns data, so all of them need a logged-in
    # user. Declared on the router rather than per route so a route added
    # later can't be left open by mistake.
    dependencies=[Depends(get_current_user)],
)

WorkflowStatus = Literal[
    "NEW",
    "REVIEWING",
    "APPLICABLE",
    "NOT_APPLICABLE",
    "COMPLETED",
]

# Per-client workflow; only affected clients have one.
ClientWorkflowStatus = Literal[
    "REVIEWING",
    "SCHEDULED",
    "UPDATED",
]

# Kept for the callers (and tests) that import them from here.
_effective_cvss = effective_cvss


def _cvss_base(advisory) -> float | None:
    """source_data.cvss_base when it differs from the collected score."""
    data = advisory.source_data if isinstance(advisory.source_data, dict) else {}
    base = data.get("cvss_base")
    if base is None:
        return None
    try:
        base = float(base)
    except (TypeError, ValueError):
        return None
    return None if advisory.cvss is not None and base == float(advisory.cvss) else base
_effective_severity = effective_severity


# Vendor names as shown next to their rating ("Citrix: High").
VENDOR_LABELS = {"CITRIX": "Citrix"}


def _vendor_severity(advisory) -> str | None:
    """The vendor's own rating, shown next to ours (the band of the score,
    cvss.apply_severity_rule): "Microsoft: Important" (MSRC),
    "Cisco: High" (source_data vendor_severity). None without one."""
    data = advisory.source_data or {}
    if advisory.vendor.name == "Microsoft":
        rating = str(data.get("msrc_severity") or "").strip()
    else:
        rating = str(data.get("vendor_severity") or "").strip()
    if not rating:
        return None
    return f"{VENDOR_LABELS.get(advisory.vendor.name, advisory.vendor.name)}: {rating}"


class AdvisorySummaryResponse(BaseModel):
    id: int
    vendor: str
    advisory_id: str
    title: str
    cves: list[str]
    cvss: float | None
    severity: str | None
    cvss_is_manual: bool
    # "CVSS N/A" set by hand: cvss is None, shown "N/A".
    cvss_na: bool = False
    severity_is_manual: bool = False
    published_at: datetime | None
    updated_at: datetime | None
    source_url: str
    workflow_status: str
    reviewed_at: datetime | None
    # With detected_today / detected_days: when our system detected the
    # latest change in that period, as on the dashboard. Sorted by
    # detected date or with potential_clients: its latest real change
    # (else its creation). None otherwise.
    detected_at: datetime | None = None
    # With potential_clients: how many clients have the advisory's vendor
    # (a count only, never who). None otherwise.
    potential_clients: int | None = None

def advisory_summary(advisory) -> AdvisorySummaryResponse:
    """One advisory as the lists show it (Advisories page, Review
    Queue)."""
    return AdvisorySummaryResponse(
        id=advisory.id,
        vendor=advisory.vendor.name,
        advisory_id=advisory.advisory_id,
        title=advisory.title,
        cves=[
            link.cve.cve_id
            for link in advisory.cve_links
        ],
        cvss=effective_cvss(advisory),
        severity=effective_severity(advisory),
        cvss_is_manual=cvss_is_manual(advisory),
        cvss_na=is_cvss_na(advisory),
        severity_is_manual=(
            advisory.tracking is not None
            and advisory.tracking.manual_severity is not None
        ),
        published_at=advisory.published_at,
        updated_at=advisory.updated_at,
        source_url=advisory.source_url,
        workflow_status=(
            advisory.tracking.status
            if advisory.tracking is not None
            else DEFAULT_STATUS
        ),
        reviewed_at=(
            advisory.tracking.reviewed_at
            if advisory.tracking is not None
            else None
        ),
    )


class AdvisoryListResponse(BaseModel):
    items: list[AdvisorySummaryResponse]
    total: int
    limit: int
    offset: int
    # The dates last_days resolved to (both ranges), so the dashboard
    # can show them in its date fields; None without last_days.
    date_from: date | None = None
    date_to: date | None = None


class VendorProductValues(BaseModel):
    affected_versions: list[str]
    not_affected_versions: list[str]
    remediation: str | None
    status: str


class AdvisoryProductResponse(BaseModel):
    """An effective product: the vendor's values, corrected by analysts
    (app/services/advisory_products.py)."""
    product_id: int
    product: str
    monitored: bool
    affected_versions: list[str]
    not_affected_versions: list[str]
    remediation: str | None
    status: str
    # "vendor", "edited" (analyst-changed vendor product) or "added".
    source: str = "vendor"
    # The fields an analyst set (every field for an added product).
    edited_fields: list[str] = []
    # The vendor's own values; None for an added product.
    vendor: VendorProductValues | None = None
    updated_by: str | None = None
    updated_at: datetime | None = None


class HiddenProductResponse(BaseModel):
    product_id: int
    product: str
    vendor: VendorProductValues | None
    hidden_by: str
    hidden_at: datetime


class AdvisoryHistoryItem(BaseModel):
    detected_at: datetime
    event_type: str  # "created" or "updated"
    fields: list[str]
    # False when only the vendor's raw data changed: not in Today's CVEs.
    counted: bool
    # "BROADCOM-38288 → VMSA-2026-0007" when the update renamed it.
    renamed: str | None = None


class AdvisoryDetailResponse(BaseModel):
    id: int
    vendor: str
    advisory_id: str
    title: str
    description: str | None
    cves: list[str]
    products: list[AdvisoryProductResponse]
    # Vendor products an analyst hid (listed wrongly).
    hidden_products: list[HiddenProductResponse] = []
    cvss: float | None
    severity: str | None
    cvss_is_manual: bool
    cvss_override_set_by: str | None
    cvss_override_set_at: datetime | None
    cvss_na: bool = False
    # The vendor's CVSS base score when the collected score is another one
    # (Palo Alto: its page shows the v4.0 threat score, CVSS-BT); shown
    # beside the score as "Base 8.2". None when they're the same.
    cvss_base: float | None = None
    # Severity set by hand: wins over the vendor's and the CVSS one.
    manual_severity: str | None = None
    manual_severity_set_by: str | None = None
    manual_severity_set_at: datetime | None = None
    published_at: datetime | None
    updated_at: datetime | None
    source_url: str
    source_type: str
    workflow_status: str
    reviewed_at: datetime | None
    # Not applicable set automatically because no client has the vendor
    # (auto-close-no-client); any later status change clears it.
    auto_closed: bool = False
    # Built from national CERT alerts (VMware while Broadcom blocks
    # automated access), e.g. "From CERT alert (...); details pending".
    source_note: str | None = None
    # The vendor's own rating, shown next to ours (the band of the
    # score), e.g. "Microsoft: Important", "Cisco: High".
    vendor_severity: str | None = None
    # When our system last detected a change that counts (created, or
    # an update of more than raw data): why it's in Today's CVEs.
    last_detected_at: datetime | None = None
    change_history: list[AdvisoryHistoryItem] = []


class AdvisoryClientImpactItem(BaseModel):
    cve_id: str

    client_id: int
    client_name: str

    analysis_enabled: bool
    remediation_enabled: bool

    is_affected: bool

    status: ClientWorkflowStatus | None
    reviewed_at: datetime | None

    # Marked Not affected: when and by whom (None: unknown). Such rows
    # come after all the others.
    not_affected: bool = False
    not_affected_at: datetime | None = None
    not_affected_by: str | None = None

    # The note's hover text (its first ~60 characters); "" without
    # a note, and while the client isn't marked Affected (the note is
    # kept, not shown).
    version_note: str = ""

    # Who works on this client for the advisory (all its CVEs), per
    # stage; empty when nobody is assigned.
    review: StageAssignmentResponse = StageAssignmentResponse()
    update: StageAssignmentResponse = StageAssignmentResponse()


@dataclass
class AdvisoryQuery:
    """The Advisories page's search: what list_advisories /
    count_advisories take, and how to sort. The list and its PDF export
    both read it through advisory_query, so they always match."""
    filters: dict
    sort_by: str
    sort_order: str
    # The dates last_days resolved to; None without last_days.
    date_from: date | None
    date_to: date | None
    last_days: int | None
    detected_days: int | None


def advisory_query(
    relevant_only: bool = False,
    min_cvss: float | None = Query(
        default=None,
        ge=0,
        le=10,
    ),
    workflow_status: WorkflowStatus | None = None,
    reviewed: bool | None = None,
    # Repeat for several vendors (any of them): ?vendor=A&vendor=B.
    vendor: list[str] | None = Query(default=None),
    product: str | None = None,
    severity: str | None = None,
    published_from: date | None = None,
    published_to: date | None = None,
    updated_from: date | None = None,
    updated_to: date | None = None,
    search: str | None = None,
    # Created or updated by our system today (Europe/Rome), the same
    # advisories as Today's CVEs on the dashboard.
    detected_today: bool = False,
    # Created or updated by our system in the last N days (Europe/Rome,
    # today included): the dashboard's "Last 7 days" card. Wins over
    # detected_today.
    detected_days: int | None = Query(default=None, ge=1, le=31),
    # Monitored products with CVSS >= 7.0, the same advisories as the
    # dashboard's Priority Queue.
    priority: bool = False,
    # At least one potentially affected client (a client has the
    # advisory's vendor), monitoring not needed: the dashboard's "To
    # check" card (with workflow_status=NEW).
    potential_clients: bool = False,
    # Published OR updated in the last N days (today, Europe/Rome, and
    # the N-1 days before): sets both date ranges, replacing any given.
    # The dashboard's "Advisories (last 30 days)" card and the
    # Advisories page's presets both use it, so their totals match.
    last_days: int | None = Query(
        default=None,
        ge=1,
        le=366,
    ),
    sort_by: Literal[
        "published_at",
        "updated_at",
        "cvss",
        "detected_at",
    ] = "published_at",
    sort_order: Literal[
        "asc",
        "desc",
    ] = "desc",
) -> AdvisoryQuery:
    date_from = date_to = None

    if last_days is not None:
        # Computed once, so the list and the total use the same days.
        date_from, date_to = local_last_days(last_days)
        published_from = updated_from = date_from
        published_to = updated_to = date_to

    # Computed once, so the list, the total and the detection times use
    # the same day.
    detected_between = (
        local_days_bounds(detected_days)
        if detected_days
        else local_day_bounds() if detected_today else None
    )

    filters = {
        "relevant_only": relevant_only,
        "min_cvss": min_cvss,
        "workflow_status": workflow_status,
        "reviewed": reviewed,
        "vendor": vendor,
        "product": product,
        "severity": severity,
        "published_from": published_from,
        "published_to": published_to,
        "updated_from": updated_from,
        "updated_to": updated_to,
        "search": search,
        "detected_between": detected_between,
        "priority": priority,
        "potential_clients": potential_clients,
    }

    return AdvisoryQuery(
        filters=filters,
        sort_by=sort_by,
        sort_order=sort_order,
        date_from=date_from,
        date_to=date_to,
        last_days=last_days,
        detected_days=detected_days,
    )


@router.get(
    "/",
    response_model=AdvisoryListResponse,
)
def get_advisories(
    query: AdvisoryQuery = Depends(advisory_query),
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
    offset: int = Query(
        default=0,
        ge=0,
    ),
    db: Session = Depends(get_db),
):
    advisories = list_advisories(
        db,
        **query.filters,
        sort_by=query.sort_by,
        sort_order=query.sort_order,
        limit=limit,
        offset=offset,
    )

    total = count_advisories(
        db,
        **query.filters,
    )

    items = [
        advisory_summary(advisory)
        for advisory in advisories
    ]

    detected_between = query.filters["detected_between"]
    if detected_between is not None:
        detected = last_detected_between(
            db,
            [item.id for item in items],
            *detected_between,
        )
        for item in items:
            item.detected_at = detected.get(item.id)

    elif query.sort_by == "detected_at" or query.filters["potential_clients"]:
        detected = last_detected_at(db, [item.id for item in items])
        for item in items:
            item.detected_at = detected.get(item.id)

    if query.filters["potential_clients"]:
        vendor_of = {advisory.id: advisory.vendor_id for advisory in advisories}
        counts = potential_client_counts(db, vendor_of.values())
        for item in items:
            item.potential_clients = counts.get(vendor_of[item.id], 0)

    return AdvisoryListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        date_from=query.date_from,
        date_to=query.date_to,
    )


@router.get(
    "/export.pdf",
    response_class=Response,
    responses={200: {"content": {"application/pdf": {}}}},
)
def export_advisories_pdf(
    query: AdvisoryQuery = Depends(advisory_query),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Every advisory of the current search (not just one page), in the
    list's order, as an A4 PDF. Advisories only, no client data."""
    # One more than allowed: tells "too many" without loading them all.
    advisories = list_advisories(
        db,
        **query.filters,
        sort_by=query.sort_by,
        sort_order=query.sort_order,
        limit=EXPORT_LIMIT + 1,
    )

    if len(advisories) > EXPORT_LIMIT:
        total = count_advisories(db, **query.filters)
        raise HTTPException(
            status_code=422,
            detail=too_many_message(total),
        )

    generated_at = datetime.now(LOCAL_TZ)
    content = render_advisories_pdf(
        db,
        # As the list shows them (CVSS / severity overrides included).
        [advisory_summary(advisory) for advisory in advisories],
        filters_text=describe_filters(
            query.filters,
            last_days=query.last_days,
            detected_days=query.detected_days,
        ),
        generated_at=generated_at,
        generated_by=current_user.username,
    )

    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                'attachment; filename="'
                f'{export_filename(generated_at)}"'
            ),
        },
    )


@router.get(
    "/{advisory_db_id}/clients",
    response_model=list[
        AdvisoryClientImpactItem
    ],
)
def get_advisory_clients(
    advisory_db_id: int,
    db: Session = Depends(get_db),
):
    advisory = get_advisory_by_id(
        db,
        advisory_db_id=advisory_db_id,
    )

    if advisory is None:
        raise HTTPException(
            status_code=404,
            detail="Advisory not found",
        )

    # Client names are encrypted: sorted here after decrypting.
    client_rows = sorted(
        db.execute(
            select(
                Client,
                ClientVendor,
            )
            .join(
                ClientVendor,
                ClientVendor.client_id
                == Client.id,
            )
            .where(
                ClientVendor.vendor_id
                == advisory.vendor_id
            )
        ).all(),
        key=lambda row: (
            (row[0].name or "").casefold(),
            row[0].id,
        ),
    )

    cve_links = sorted(
        advisory.cve_links,
        key=lambda link: (
            link.cve.cve_id
        ),
    )

    client_ids = {
        client.id
        for client, client_vendor
        in client_rows
    }

    cve_ids = {
        link.cve.id
        for link in cve_links
    }

    tracking_by_key: dict[
        tuple[int, int],
        ClientCVETracking,
    ] = {}

    if client_ids and cve_ids:
        tracking_rows = db.scalars(
            select(
                ClientCVETracking
            )
            .where(
                # This advisory's statuses only.
                ClientCVETracking
                .advisory_id
                == advisory.id,

                ClientCVETracking
                .client_id
                .in_(client_ids),

                ClientCVETracking
                .cve_id
                .in_(cve_ids),
            )
        ).all()

        tracking_by_key = {
            (
                tracking.client_id,
                tracking.cve_id,
            ): tracking
            for tracking
            in tracking_rows
        }

    assignments = {
        client_id: stages
        for (_, client_id), stages in assignments_for(
            db,
            {(advisory.id, client_id) for client_id in client_ids},
        ).items()
    }

    names = not_affected_names(
        db,
        (
            tracking.not_affected_by_id
            for tracking
            in tracking_by_key.values()
        ),
    )

    notes = version_notes.summaries(
        db,
        (
            (client.id, advisory.id, link.cve.cve_id)
            for link in cve_links
            for client, _client_vendor in client_rows
        ),
    )

    results: list[
        AdvisoryClientImpactItem
    ] = []

    for link in cve_links:
        for (
            client,
            client_vendor,
        ) in client_rows:
            tracking = (
                tracking_by_key.get(
                    (
                        client.id,
                        link.cve.id,
                    )
                )
            )

            results.append(
                AdvisoryClientImpactItem(
                    cve_id=(
                        link.cve.cve_id
                    ),

                    client_id=client.id,
                    client_name=client.name,

                    analysis_enabled=(
                        client_vendor
                        .analysis_enabled
                    ),

                    remediation_enabled=(
                        client_vendor
                        .remediation_enabled
                    ),

                    is_affected=(
                        tracking.is_affected
                        if tracking
                        is not None
                        else False
                    ),

                    status=(
                        tracking.status
                        if tracking
                        is not None
                        else None
                    ),

                    reviewed_at=(
                        tracking.reviewed_at
                        if tracking
                        is not None
                        else None
                    ),

                    not_affected=(
                        tracking is not None
                        and tracking.not_affected_at
                        is not None
                    ),
                    not_affected_at=(
                        tracking.not_affected_at
                        if tracking
                        is not None
                        else None
                    ),
                    # The go-live cleanup for the backfill's rows of
                    # an advisory it closed (no user).
                    not_affected_by=(
                        not_affected_by_label(
                            tracking, advisory, names
                        )
                        if tracking
                        is not None
                        else None
                    ),

                    version_note=(
                        notes.get((client.id, advisory.id, link.cve.cve_id), "")
                        if tracking is not None and tracking.is_affected
                        else ""
                    ),

                    review=stage_response(
                        assignments.get(client.id, {}).get("review")
                    ),
                    update=stage_response(
                        assignments.get(client.id, {}).get("update")
                    ),
                )
            )

    # Not affected last; otherwise the order stays (stable sort).
    return sorted(
        results,
        key=lambda item: item.not_affected,
    )


class DoneOnOut(BaseModel):
    date: str
    slots: list[str]
    label: str


class ClientTimeOut(BaseModel):
    client_id: int
    client_name: str
    # The item's one remediation time (client + advisory).
    minutes: int
    label: str
    recorded_by: str
    recorded_at: datetime
    # The item has no Updated CVE now: the time was "recorded earlier".
    recorded_earlier: bool = False
    # The item's "Done on" (None: none) and whether it can have one (no
    # planned date), for the pencil.
    done_on: DoneOnOut | None = None
    done_on_allowed: bool = True


class ItemDoneOnOut(BaseModel):
    """An Analysis only client's item (no remediation time): its Done on
    for the pencil."""
    client_id: int
    done_on: DoneOnOut | None = None
    done_on_allowed: bool = True


class AdvisoryWorkOut(BaseModel):
    """Time on the advisory itself, not tied to one client."""
    minutes: int
    label: str
    recorded_by: str
    recorded_at: datetime


class AdvisoryTimeSpent(BaseModel):
    # The clients' CVE times plus the advisory work.
    total_minutes: int
    # "5h 40m"; "" when nothing is recorded.
    total_label: str
    # "Time spent (total)" once the advisory is Completed, else "so far".
    completed: bool
    clients: list[ClientTimeOut]
    advisory_work: AdvisoryWorkOut | None = None
    # The advisory's "Analysis only" clients (no remediation time: the
    # pencil only offers the Done on), with their items' Done on.
    analysis_only: list[ItemDoneOnOut] = []


class ItemTimeIn(BaseModel):
    minutes: int


def _time_spent(db: Session, advisory) -> AdvisoryTimeSpent:
    """Per client its one remediation time (this advisory's), plus the
    advisory work. Analysis only clients: listed apart, never with a
    time (an old one stays stored but isn't shown or counted)."""
    vendor_clients = list(db.scalars(select(ClientVendor.client_id).where(ClientVendor.vendor_id == advisory.vendor_id)))
    analysis_only = analysis_only_clients(db, vendor_clients)
    entries = [e for e in item_time.times_for_advisory(db, advisory) if e.client_id not in analysis_only]
    done = item_done_on.for_pairs(db, [(advisory.id, client_id) for client_id in
                                       {e.client_id for e in entries} | analysis_only])

    def done_on(client_id: int) -> DoneOnOut | None:
        info = item_done_on.as_dict(done.get((advisory.id, client_id)))
        return DoneOnOut(**info) if info else None

    clients = [ClientTimeOut(
        client_id=entry.client_id,
        client_name=(db.get(Client, entry.client_id).name or f"Client {entry.client_id}"),
        minutes=entry.row.minutes,
        label=item_time.format_minutes(entry.row.minutes),
        recorded_by=entry.row.recorded_by_name,
        recorded_at=entry.row.recorded_at,
        recorded_earlier=not entry.updated,
        done_on=done_on(entry.client_id),
        done_on_allowed=not item_done_on.has_planned_date(db, advisory.id, entry.client_id),
    ) for entry in entries]
    clients.sort(key=lambda client: (client.client_name.casefold(), client.client_id))
    work = item_time.advisory_work(db, advisory.id)
    total = sum(client.minutes for client in clients) + (work.minutes if work is not None else 0)
    return AdvisoryTimeSpent(
        total_minutes=total,
        total_label=item_time.format_minutes(total),
        completed=(advisory.tracking is not None and advisory.tracking.status == "COMPLETED"),
        clients=clients,
        advisory_work=(
            AdvisoryWorkOut(
                minutes=work.minutes,
                label=item_time.format_minutes(work.minutes) or "0m",
                recorded_by=work.recorded_by_name,
                recorded_at=work.recorded_at,
            )
            if work is not None
            else None
        ),
        analysis_only=[ItemDoneOnOut(client_id=client_id, done_on=done_on(client_id),
                                     done_on_allowed=not item_done_on.has_planned_date(db, advisory.id, client_id))
                       for client_id in sorted(analysis_only)],
    )


@router.get(
    "/{advisory_db_id}/clients/time-spent",
    response_model=AdvisoryTimeSpent,
)
def get_advisory_time_spent(
    advisory_db_id: int,
    db: Session = Depends(get_db),
):
    """The time recorded per client and CVE, and the total."""
    advisory = get_advisory_by_id(db, advisory_db_id=advisory_db_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")
    return _time_spent(db, advisory)


@router.put(
    "/{advisory_db_id}/clients/time-spent/advisory-work",
    response_model=AdvisoryTimeSpent,
)
def put_advisory_work_time(
    advisory_db_id: int,
    payload: ItemTimeIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """The pencil next to "Time spent": time on the advisory itself (0
    to 99h 59m), audited. CVE users only (the write guard)."""
    advisory = get_advisory_by_id(db, advisory_db_id=advisory_db_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")
    try:
        item_time.set_advisory_work(db, advisory_id=advisory.id, minutes=payload.minutes, user=current_user)
    except item_time.TimeSpentError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.refresh(advisory)
    return _time_spent(db, advisory)


def _is_monitored(product) -> bool:
    return (
        product.monitored_config is not None
        and product.monitored_config.enabled
    )


@router.get(
    "/{advisory_db_id}",
    response_model=AdvisoryDetailResponse,
)
def get_advisory(
    advisory_db_id: int,
    db: Session = Depends(get_db),
):
    advisory = get_advisory_by_id(
        db,
        advisory_db_id=advisory_db_id,
    )

    if advisory is None:
        raise HTTPException(
            status_code=404,
            detail="Advisory not found",
        )

    effective, hidden = advisory_products(db, advisory)
    history = advisory_history(db, advisory.id)

    return AdvisoryDetailResponse(
        id=advisory.id,
        vendor=advisory.vendor.name,
        advisory_id=advisory.advisory_id,
        title=advisory.title,
        description=advisory.description,
        cves=[
            link.cve.cve_id
            for link in advisory.cve_links
        ],
        products=[
            AdvisoryProductResponse(
                product_id=item.product.id,
                product=item.product.name,
                monitored=_is_monitored(item.product),
                **item.values,
                source=item.source,
                edited_fields=item.edited_fields,
                vendor=item.vendor_values,
                updated_by=item.updated_by,
                updated_at=item.updated_at,
            )
            for item in effective
        ],
        hidden_products=[
            HiddenProductResponse(
                product_id=item.product.id,
                product=item.product.name,
                vendor=item.vendor_values,
                hidden_by=item.updated_by,
                hidden_at=item.updated_at,
            )
            for item in hidden
        ],
        cvss=effective_cvss(advisory),
        severity=effective_severity(advisory),
        cvss_is_manual=cvss_is_manual(advisory),
        cvss_na=is_cvss_na(advisory),
        cvss_base=_cvss_base(advisory),
        manual_severity=(
            advisory.tracking.manual_severity
            if advisory.tracking is not None
            else None
        ),
        manual_severity_set_by=(
            advisory.tracking.manual_severity_set_by
            if advisory.tracking is not None
            else None
        ),
        manual_severity_set_at=(
            advisory.tracking.manual_severity_set_at
            if advisory.tracking is not None
            else None
        ),
        cvss_override_set_by=(
            advisory.tracking.cvss_override_set_by
            if advisory.tracking is not None
            else None
        ),
        cvss_override_set_at=(
            advisory.tracking.cvss_override_set_at
            if advisory.tracking is not None
            else None
        ),
        published_at=advisory.published_at,
        updated_at=advisory.updated_at,
        source_url=advisory.source_url,
        source_type=advisory.source_type,
        source_note=(
            cert_alert_note(advisory.source_data)
            or details_pending_note(advisory.source_data)
        ),
        vendor_severity=_vendor_severity(advisory),

        workflow_status=(
            advisory.tracking.status
            if advisory.tracking is not None
            else DEFAULT_STATUS
        ),
        reviewed_at=(
            advisory.tracking.reviewed_at
            if advisory.tracking is not None
            else None
        ),
        auto_closed=(
            advisory.tracking is not None
            and advisory.tracking.auto_closed_at is not None
        ),
        last_detected_at=next(
            (entry.detected_at for entry in history if entry.counted),
            None,
        ),
        change_history=[
            AdvisoryHistoryItem(
                detected_at=entry.detected_at,
                event_type=entry.event_type,
                fields=entry.fields,
                counted=entry.counted,
                renamed=entry.renamed,
            )
            for entry in history
        ],
    )