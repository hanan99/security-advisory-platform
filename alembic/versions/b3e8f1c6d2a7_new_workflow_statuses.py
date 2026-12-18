"""new workflow statuses (advisories and per-client CVE tracking)

Revision ID: b3e8f1c6d2a7
Revises: a7c2e4f9d1b8
Create Date: 2026-10-09 10:00:00.000000

Advisory workflow (advisory_tracking.status) becomes NEW, REVIEWING,
APPLICABLE, NOT_APPLICABLE, COMPLETED; the old values are mapped one to
one (PENDING_REVIEW -> NEW, REVIEWING -> REVIEWING, ACTION_REQUIRED ->
APPLICABLE, RESOLVED -> COMPLETED, NOT_APPLICABLE -> NOT_APPLICABLE).
Saved searches filtering on a workflow status get the same mapping.

Per-client CVE workflow (client_cve_tracking.status) becomes REVIEWING,
SCHEDULED, UPDATED, for affected clients only: status is now nullable,
and a not-affected client has none. The existing client statuses were
test data and are reset, without reading them: affected -> REVIEWING,
not affected -> no status (reviewed_at cleared too).

The advisory side (advisories, CVEs, vendors, products, events) is not
touched. audit_logs isn't either: older entries keep the old status
names, which the Activity page still labels.

Prints counts only.

Downgrade maps advisory and saved-search statuses back exactly. Client
statuses go back as REVIEWING -> REVIEWING, SCHEDULED -> ACTION_REQUIRED,
UPDATED -> RESOLVED, no status -> PENDING_REVIEW, and the column is NOT
NULL again. What the upgrade reset isn't restored (it was test data).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b3e8f1c6d2a7'
down_revision: Union[str, Sequence[str], None] = 'a7c2e4f9d1b8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did, whatever the app
# code becomes.
ADVISORY_UPGRADE = {
    'PENDING_REVIEW': 'NEW',
    'REVIEWING': 'REVIEWING',
    'ACTION_REQUIRED': 'APPLICABLE',
    'RESOLVED': 'COMPLETED',
    'NOT_APPLICABLE': 'NOT_APPLICABLE',
}
ADVISORY_DOWNGRADE = {new: old for old, new in ADVISORY_UPGRADE.items()}

CLIENT_DOWNGRADE = {
    'REVIEWING': 'REVIEWING',
    'SCHEDULED': 'ACTION_REQUIRED',
    'UPDATED': 'RESOLVED',
}

OLD_ADVISORY_CHECK = (
    "status IN ('PENDING_REVIEW', 'REVIEWING', 'ACTION_REQUIRED', "
    "'RESOLVED', 'NOT_APPLICABLE')"
)
NEW_ADVISORY_CHECK = (
    "status IN ('NEW', 'REVIEWING', 'APPLICABLE', 'NOT_APPLICABLE', "
    "'COMPLETED')"
)
OLD_CLIENT_CHECK = OLD_ADVISORY_CHECK
# IS NOT NULL: a CHECK that comes out NULL passes, so without it an
# affected row without status would be accepted.
NEW_CLIENT_CHECK = (
    "(is_affected AND status IS NOT NULL "
    "AND status IN ('REVIEWING', 'SCHEDULED', 'UPDATED')) "
    "OR (NOT is_affected AND status IS NULL)"
)

saved_searches = sa.table(
    'saved_searches',
    sa.column('id', sa.Integer),
    sa.column('filters', sa.JSON),
)


def _case(column: str, mapping: dict[str, str]) -> str:
    """CASE expression mapping column's values (an unknown value is
    left as it is, so the CHECK constraint stops the migration)."""
    whens = " ".join(
        f"WHEN '{old}' THEN '{new}'" for old, new in mapping.items()
    )
    return f"CASE {column} {whens} ELSE {column} END"


def _advisory_status_counts(bind) -> str:
    rows = bind.execute(sa.text(
        "SELECT status, count(*) FROM advisory_tracking "
        "GROUP BY status ORDER BY status"
    )).all()
    return ", ".join(f"{status}={count}" for status, count in rows) or "none"


def _map_saved_searches(bind, mapping: dict[str, str]) -> int:
    """Saved searches filtering on a workflow status: mapped; returns how
    many changed."""
    changed = 0
    rows = bind.execute(
        sa.select(saved_searches.c.id, saved_searches.c.filters)
    ).all()
    for row_id, filters in rows:
        status = (filters or {}).get('workflow_status')
        if status in mapping and mapping[status] != status:
            bind.execute(
                saved_searches.update()
                .where(saved_searches.c.id == row_id)
                .values(filters={**filters, 'workflow_status': mapping[status]})
            )
            changed += 1
    return changed


def upgrade() -> None:
    """New statuses; old advisory values mapped, client statuses reset."""
    bind = op.get_bind()

    # Advisory workflow.
    op.drop_constraint('ck_advisory_tracking_status', 'advisory_tracking', type_='check')
    bind.execute(sa.text(
        "UPDATE advisory_tracking SET status = "
        + _case('status', ADVISORY_UPGRADE)
    ))
    op.create_check_constraint(
        'ck_advisory_tracking_status', 'advisory_tracking', NEW_ADVISORY_CHECK,
    )

    # Per-client workflow: reset, never read.
    op.drop_constraint('ck_client_cve_tracking_status', 'client_cve_tracking', type_='check')
    op.alter_column(
        'client_cve_tracking', 'status',
        existing_type=sa.String(length=30), nullable=True,
    )
    affected = bind.execute(sa.text(
        "UPDATE client_cve_tracking SET status = 'REVIEWING' WHERE is_affected"
    )).rowcount
    not_affected = bind.execute(sa.text(
        "UPDATE client_cve_tracking SET status = NULL, reviewed_at = NULL "
        "WHERE NOT is_affected"
    )).rowcount
    op.create_check_constraint(
        'ck_client_cve_tracking_status', 'client_cve_tracking', NEW_CLIENT_CHECK,
    )

    searches = _map_saved_searches(bind, ADVISORY_UPGRADE)

    # Counts only.
    print(f"advisory_tracking statuses now: {_advisory_status_counts(bind)}")
    print(
        f"client_cve_tracking: {affected} affected rows set to REVIEWING, "
        f"{not_affected} not-affected rows set to no status"
    )
    print(f"saved_searches: {searches} workflow filters mapped")


def downgrade() -> None:
    """Old statuses back (client statuses mapped approximately)."""
    bind = op.get_bind()

    op.drop_constraint('ck_advisory_tracking_status', 'advisory_tracking', type_='check')
    bind.execute(sa.text(
        "UPDATE advisory_tracking SET status = "
        + _case('status', ADVISORY_DOWNGRADE)
    ))
    op.create_check_constraint(
        'ck_advisory_tracking_status', 'advisory_tracking', OLD_ADVISORY_CHECK,
    )

    op.drop_constraint('ck_client_cve_tracking_status', 'client_cve_tracking', type_='check')
    bind.execute(sa.text(
        "UPDATE client_cve_tracking SET status = "
        "COALESCE(" + _case('status', CLIENT_DOWNGRADE) + ", 'PENDING_REVIEW')"
    ))
    op.alter_column(
        'client_cve_tracking', 'status',
        existing_type=sa.String(length=30), nullable=False,
    )
    op.create_check_constraint(
        'ck_client_cve_tracking_status', 'client_cve_tracking', OLD_CLIENT_CHECK,
    )

    searches = _map_saved_searches(bind, ADVISORY_DOWNGRADE)

    # Counts only.
    print(f"advisory_tracking statuses now: {_advisory_status_counts(bind)}")
    print(f"saved_searches: {searches} workflow filters mapped back")
