"""
The Workflow page: client work items and who is on them.

An item is one advisory + one client (covering the advisory's CVEs) that
is in play -- never for an advisory marked Not applicable (no client work
there) -- and any of:
- someone is assigned to it (either stage)
- one of its CVEs is marked Affected or Not affected for the client
- its advisory is Reviewing or Applicable (then every potentially
  affected client: the clients with the advisory's vendor)

Its status, as in the Review Queue: the least advanced status of the CVEs
marked affected in this advisory (the client status is per client +
advisory + CVE) (Reviewing < Scheduled < Updated); "Not affected" when
none is marked affected and at least one is marked Not affected; "Not
checked" when none is decided. Open = Not checked, Reviewing, Scheduled.
Not affected items come last in every list.

Its current stage: "review" while Not checked / Reviewing, "update" while
Scheduled, none when done. "Mine, current stage" and "Unassigned" are
about that stage; an employee and "Mine" match either stage.

Filtering, counting and paging are one SQL query, so the list, its counts
and the dashboard cards ("In review", "Scheduled", "Work in progress", the
sidebar badge) agree. Client names are decrypted only for the requested
page's rows.
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import and_, case, distinct, func, literal, or_, select, union
from sqlalchemy.orm import Session, aliased, joinedload, selectinload

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    AdvisoryTracking,
    Client,
    ClientAssignment,
    ClientCVETracking,
    ClientVendor,
    User,
    Vendor,
)
from app.services.advisory_tracking import DEFAULT_STATUS

NOT_CHECKED = "NOT_CHECKED"
REVIEWING = "REVIEWING"
SCHEDULED = "SCHEDULED"
UPDATED = "UPDATED"
NOT_AFFECTED = "NOT_AFFECTED"
ITEM_STATUSES = (NOT_CHECKED, REVIEWING, SCHEDULED, UPDATED, NOT_AFFECTED)
OPEN_STATUSES = (NOT_CHECKED, REVIEWING, SCHEDULED)

# Advisories whose every potentially affected client is an item.
ACTIVE_ADVISORY_STATUSES = ("REVIEWING", "APPLICABLE")

# Employee filter: "all", "assigned" (someone on the current stage: the
# dashboard's "Work in progress"), "mine" (either stage), "mine_now"
# (current stage), "unassigned" (nobody on the current stage),
# "workspace" (My Workspace: my current stage; with "show done" also the
# items where my stage is finished, see _filtered) or a user id.
EMPLOYEE_CHOICES = ("all", "assigned", "mine", "mine_now", "unassigned", "workspace")
DONE_STATUSES = (UPDATED, NOT_AFFECTED)
# My Workspace "show done": my Review is finished once the client status
# is past Reviewing; my Scheduled stage once it's Updated.
REVIEW_DONE_STATUSES = (SCHEDULED, UPDATED, NOT_AFFECTED)

_AFFECTED_RANK = case(
    (ClientCVETracking.status == REVIEWING, 0),
    (ClientCVETracking.status == SCHEDULED, 1),
    (ClientCVETracking.status == UPDATED, 2),
    else_=None,
)


def _items():
    """Every item with its status, stage and assignments (a subquery)."""
    assigned = select(
        ClientAssignment.advisory_id.label("advisory_id"),
        ClientAssignment.client_id.label("client_id"),
    )
    tracked = (
        select(
            AdvisoryCVE.advisory_id.label("advisory_id"),
            ClientCVETracking.client_id.label("client_id"),
        )
        .join(
            ClientCVETracking,
            and_(
                ClientCVETracking.cve_id == AdvisoryCVE.cve_id,
                ClientCVETracking.advisory_id == AdvisoryCVE.advisory_id,
            ),
        )
        .join(Advisory, Advisory.id == AdvisoryCVE.advisory_id)
        .join(
            ClientVendor,
            and_(
                ClientVendor.client_id == ClientCVETracking.client_id,
                ClientVendor.vendor_id == Advisory.vendor_id,
            ),
        )
        # Decisions only: a row back to Not checked is like no row.
        .where(or_(ClientCVETracking.is_affected.is_(True), ClientCVETracking.not_affected_at.is_not(None)))
    )
    active = (
        select(
            Advisory.id.label("advisory_id"),
            ClientVendor.client_id.label("client_id"),
        )
        .join(AdvisoryTracking, AdvisoryTracking.advisory_id == Advisory.id)
        .join(ClientVendor, ClientVendor.vendor_id == Advisory.vendor_id)
        .where(AdvisoryTracking.status.in_(ACTIVE_ADVISORY_STATUSES))
    )
    pairs = union(assigned, tracked, active).subquery("pairs")

    track = (
        select(
            AdvisoryCVE.advisory_id.label("advisory_id"),
            ClientCVETracking.client_id.label("client_id"),
            func.min(case((ClientCVETracking.is_affected.is_(True), _AFFECTED_RANK), else_=None)).label("rank"),
            # Decisions only: a row back to Not checked doesn't count.
            func.count(ClientCVETracking.not_affected_at).label("tracked"),
            func.max(ClientCVETracking.updated_at).label("changed_at"),
        )
        .join(
            ClientCVETracking,
            and_(
                ClientCVETracking.cve_id == AdvisoryCVE.cve_id,
                ClientCVETracking.advisory_id == AdvisoryCVE.advisory_id,
            ),
        )
        .group_by(AdvisoryCVE.advisory_id, ClientCVETracking.client_id)
        .subquery("track")
    )

    review = aliased(ClientAssignment, name="review")
    update = aliased(ClientAssignment, name="upd")

    status = case(
        (track.c.rank == 0, REVIEWING),
        (track.c.rank == 1, SCHEDULED),
        (track.c.rank == 2, UPDATED),
        (track.c.tracked > 0, NOT_AFFECTED),
        else_=NOT_CHECKED,
    )
    stage = case(
        (status.in_((NOT_CHECKED, REVIEWING)), "review"),
        (status == SCHEDULED, "update"),
        else_=None,
    )
    current_assignee = case(
        (stage == "review", review.assignee_id),
        (stage == "update", update.assignee_id),
        else_=None,
    )
    current_assigned_at = case(
        (stage == "review", review.assigned_at),
        (stage == "update", update.assigned_at),
        else_=None,
    )
    # Grouping by employee: the current stage's person; for a finished
    # item, whoever did the update (else the review).
    group_user = case(
        (stage.is_not(None), current_assignee),
        else_=func.coalesce(update.assignee_id, review.assignee_id),
    )
    epoch = literal(datetime(1970, 1, 1).astimezone())

    def latest(*values):
        # The latest of the dates (CASE, not GREATEST: SQLite has none).
        result = func.coalesce(values[0], epoch)
        for value in values[1:]:
            value = func.coalesce(value, epoch)
            result = case((value > result, value), else_=result)
        return result

    return (
        select(
            pairs.c.advisory_id,
            pairs.c.client_id,
            Advisory.vendor_id.label("vendor_id"),
            Advisory.published_at.label("published_at"),
            func.coalesce(AdvisoryTracking.status, DEFAULT_STATUS).label("advisory_status"),
            status.label("status"),
            stage.label("stage"),
            review.assignee_id.label("review_assignee_id"),
            review.assigned_by_id.label("review_assigned_by_id"),
            review.assigned_at.label("review_assigned_at"),
            update.assignee_id.label("update_assignee_id"),
            update.assigned_by_id.label("update_assigned_by_id"),
            update.assigned_at.label("update_assigned_at"),
            current_assignee.label("current_assignee_id"),
            current_assigned_at.label("current_assigned_at"),
            group_user.label("group_user_id"),
            latest(track.c.changed_at, review.assigned_at, update.assigned_at).label("last_change"),
            # The latest client status change: when a finished stage
            # moved on (My Workspace "show done").
            track.c.changed_at.label("status_changed_at"),
        )
        .select_from(pairs)
        .join(Advisory, Advisory.id == pairs.c.advisory_id)
        .outerjoin(AdvisoryTracking, AdvisoryTracking.advisory_id == Advisory.id)
        .outerjoin(
            track,
            and_(track.c.advisory_id == pairs.c.advisory_id, track.c.client_id == pairs.c.client_id),
        )
        # No client work for an advisory marked Not applicable.
        .where(func.coalesce(AdvisoryTracking.status, DEFAULT_STATUS) != "NOT_APPLICABLE")
        .outerjoin(
            review,
            and_(
                review.advisory_id == pairs.c.advisory_id,
                review.client_id == pairs.c.client_id,
                review.stage == "review",
            ),
        )
        .outerjoin(
            update,
            and_(
                update.advisory_id == pairs.c.advisory_id,
                update.client_id == pairs.c.client_id,
                update.stage == "update",
            ),
        )
        .subquery("items")
    )


@dataclass
class WorkflowFilters:
    employee: str | int = "all"
    client_id: int | None = None
    # None or empty: every status; ["OPEN"] means OPEN_STATUSES.
    statuses: list[str] | None = None
    vendors: list[str] | None = None
    advisory_statuses: list[str] | None = None
    # "review" / "update": the item's current stage.
    stage: str | None = None
    # My Workspace: finished items are left out unless asked for.
    hide_done: bool = False
    # Leave out "Not affected" items.
    hide_not_affected: bool = False


def _filtered(filters: WorkflowFilters, user: User):
    items = _items()
    employee = filters.employee

    # My Workspace. Open rows: I'm on the item's current stage (the
    # sidebar badge's rule). With "show done" (hide_done off) also the
    # items where my stage is finished, as done_stage "review" / "update"
    # (Scheduled first when both are mine); an item whose current stage
    # is mine stays an open row. The stage filter is then my stage.
    done_stage = None
    my_stage = items.c.stage
    if employee == "workspace":
        mine_now = and_(
            items.c.stage.is_not(None),
            func.coalesce(items.c.current_assignee_id, 0) == user.id,
        )
        done_stage = case(
            (mine_now, None),
            (and_(items.c.update_assignee_id == user.id, items.c.status == UPDATED), "update"),
            (and_(items.c.review_assignee_id == user.id, items.c.status.in_(REVIEW_DONE_STATUSES)), "review"),
            else_=None,
        )
        my_stage = case((mine_now, items.c.stage), else_=done_stage)

    statement = select(items, *([done_stage.label("done_stage")] if done_stage is not None else []))

    if employee == "mine":
        employee = user.id
    if employee == "mine_now":
        statement = statement.where(items.c.current_assignee_id == user.id)
    elif employee == "workspace":
        if filters.hide_done:
            statement = statement.where(mine_now)
        else:
            statement = statement.where(or_(mine_now, done_stage.is_not(None)))
    elif employee == "assigned":
        statement = statement.where(items.c.current_assignee_id.is_not(None))
    elif employee == "unassigned":
        statement = statement.where(items.c.stage.is_not(None), items.c.current_assignee_id.is_(None))
    elif employee not in ("all", None, ""):
        try:
            user_id = int(employee)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid employee filter: {employee}")
        statement = statement.where(
            or_(items.c.review_assignee_id == user_id, items.c.update_assignee_id == user_id)
        )

    if filters.client_id is not None:
        statement = statement.where(items.c.client_id == filters.client_id)

    statuses: list[str] = []
    for value in filters.statuses or []:
        if value == "OPEN":
            statuses.extend(OPEN_STATUSES)
        elif value in ITEM_STATUSES:
            statuses.append(value)
        else:
            raise ValueError(f"Invalid client status: {value}")
    if statuses:
        statement = statement.where(items.c.status.in_(statuses))

    vendors = [v.strip().lower() for v in filters.vendors or [] if v and v.strip()]
    if vendors:
        statement = statement.where(
            items.c.vendor_id.in_(select(Vendor.id).where(func.lower(Vendor.name).in_(vendors)))
        )

    if filters.advisory_statuses:
        statement = statement.where(items.c.advisory_status.in_(filters.advisory_statuses))

    if filters.stage is not None:
        if filters.stage not in ("review", "update"):
            raise ValueError(f"Invalid stage: {filters.stage}")
        statement = statement.where(my_stage == filters.stage)

    if filters.hide_done:
        statement = statement.where(items.c.status.not_in(DONE_STATUSES))

    if filters.hide_not_affected:
        statement = statement.where(items.c.status != NOT_AFFECTED)

    return statement.subquery("filtered")


def count_items(db: Session, filters: WorkflowFilters, user: User) -> tuple[int, int]:
    """(items, distinct advisories)."""
    filtered = _filtered(filters, user)
    row = db.execute(
        select(func.count(), func.count(distinct(filtered.c.advisory_id))).select_from(filtered)
    ).one()
    return row[0] or 0, row[1] or 0


@dataclass
class StageView:
    assignee_id: int | None
    assignee: str | None
    assigned_by: str | None
    assigned_at: datetime | None


@dataclass
class WorkflowItem:
    advisory: Advisory
    client: Client
    status: str
    stage: str | None
    review: StageView
    update: StageView
    last_change: datetime | None
    # My Workspace "show done": my finished stage ("review" / "update")
    # and when the item moved on from it; None on open rows.
    done_stage: str | None = None
    moved_on_at: datetime | None = None


def list_items(
    db: Session,
    filters: WorkflowFilters,
    user: User,
    *,
    limit: int,
    offset: int = 0,
    group_by_employee: bool = False,
    sort: str = "last_change",
) -> list[WorkflowItem]:
    if limit <= 0 or offset < 0:
        raise ValueError("Invalid paging")
    filtered = _filtered(filters, user)
    group_user = aliased(User, name="group_user")

    order = []
    statement = select(filtered)
    if group_by_employee:
        statement = statement.outerjoin(group_user, group_user.id == filtered.c.group_user_id)
        # People by name, then unassigned items.
        order += [func.lower(group_user.username).asc().nullslast()]
    # Not affected items last (within a person's group).
    order += [(filtered.c.status == NOT_AFFECTED).asc()]
    if sort == "workspace":
        # Open rows (newest assignment first), then the finished ones,
        # newest move first.
        order += [
            filtered.c.done_stage.is_not(None).asc(),
            case(
                (filtered.c.done_stage.is_not(None), filtered.c.status_changed_at),
                else_=filtered.c.current_assigned_at,
            ).desc().nullslast(),
            filtered.c.last_change.desc().nullslast(),
        ]
    elif sort == "assigned":
        order += [
            filtered.c.current_assigned_at.desc().nullslast(),
            filtered.c.last_change.desc().nullslast(),
        ]
    else:
        order += [filtered.c.last_change.desc().nullslast()]
    order += [filtered.c.advisory_id.desc(), filtered.c.client_id.asc()]

    page = db.execute(statement.order_by(*order).limit(limit).offset(offset)).mappings().all()
    if not page:
        return []

    advisories = {
        a.id: a
        for a in db.scalars(
            select(Advisory)
            .where(Advisory.id.in_({r["advisory_id"] for r in page}))
            .options(
                joinedload(Advisory.vendor),
                selectinload(Advisory.cve_links).joinedload(AdvisoryCVE.cve),
            )
        ).unique()
    }
    clients = {
        c.id: c
        for c in db.scalars(select(Client).where(Client.id.in_({r["client_id"] for r in page})))
    }
    user_ids = {
        r[key]
        for r in page
        for key in ("review_assignee_id", "review_assigned_by_id", "update_assignee_id", "update_assigned_by_id")
    } - {None}
    names = dict(db.execute(select(User.id, User.username).where(User.id.in_(user_ids))).all()) if user_ids else {}

    def stage_view(r, prefix: str) -> StageView:
        assignee_id = r[f"{prefix}_assignee_id"]
        assigned_at = r[f"{prefix}_assigned_at"]
        return StageView(
            assignee_id=assignee_id,
            assignee=names.get(assignee_id),
            assigned_by=(names.get(r[f"{prefix}_assigned_by_id"], "former user") if assigned_at else None),
            assigned_at=assigned_at,
        )

    epoch_year = 1970
    return [
        WorkflowItem(
            advisory=advisories[r["advisory_id"]],
            client=clients[r["client_id"]],
            status=r["status"],
            stage=r["stage"],
            review=stage_view(r, "review"),
            update=stage_view(r, "update"),
            last_change=(r["last_change"] if r["last_change"] and r["last_change"].year > epoch_year else None),
            done_stage=r.get("done_stage"),
            moved_on_at=r["status_changed_at"] if r.get("done_stage") else None,
        )
        for r in page
    ]


def summary(db: Session, user: User) -> dict:
    """The dashboard's cards and the sidebar badge -- the same query as
    the Workflow page, with the filters the cards open it with."""
    in_review, _ = count_items(db, WorkflowFilters(statuses=[REVIEWING]), user)
    scheduled, _ = count_items(db, WorkflowFilters(statuses=[SCHEDULED]), user)
    # The sidebar badge: my open items (current stage).
    my_open, _ = count_items(db, WorkflowFilters(employee="mine_now", statuses=["OPEN"]), user)
    # Work in progress: everyone's open items someone is on, the newest
    # assignments first.
    work = WorkflowFilters(employee="assigned", statuses=["OPEN"], hide_not_affected=True)
    work_total, _ = count_items(db, work, user)
    latest = list_items(db, work, user, limit=5, sort="assigned")
    return {
        "in_review": in_review,
        "scheduled": scheduled,
        "my_open": my_open,
        "work_total": work_total,
        "latest_work": latest,
    }


def item_state(db: Session, advisory_id: int, client_id: int, user: User) -> WorkflowItem | None:
    """One item as the Workflow page shows it (None if it isn't one)."""
    items = _items()
    row = db.execute(
        select(items.c.advisory_id).where(
            items.c.advisory_id == advisory_id, items.c.client_id == client_id
        )
    ).first()
    if row is None:
        return None
    for item in list_items(db, WorkflowFilters(client_id=client_id), user, limit=200):
        if item.advisory.id == advisory_id:
            return item
    return None


def client_options(db: Session) -> list[tuple[int, str]]:
    """(id, name) of the clients that have items, for the filters; names
    decrypted by the app, sorted here."""
    items = _items()
    ids = {row[0] for row in db.execute(select(distinct(items.c.client_id))).all()}
    if not ids:
        return []
    clients = db.scalars(select(Client).where(Client.id.in_(ids))).all()
    return sorted(((c.id, c.name or "") for c in clients), key=lambda pair: (pair[1].casefold(), pair[0]))
