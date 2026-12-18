"""advisory_tracking.bulk_closed_at; reopen on a vendor update after the bulk cleanup

Revision ID: b8d2f4a6c1e9
Revises: a6f3c8e2d9b5
Create Date: 2026-10-22 14:00:00.000000

For the one-off cleanup before go-live (app/scripts/bulk_close_new.py):

- advisory_tracking.bulk_closed_at (NULL): set when the cleanup set the
  advisory to NOT_APPLICABLE; tells those apart from advisories an
  analyst set to Not applicable. Any later status change through the app
  (set_advisory_status) clears it. NULL for every existing row.
- reopen_after_bulk_cleanup(): trigger function on advisory_events. A
  visible update (event_type 'updated' and visible_change, what Today's
  CVEs counts) to an advisory still NOT_APPLICABLE with bulk_closed_at
  set puts it back to NEW (reviewed_at and the mark cleared) and writes
  one audit entry as "system". Runs in the collector's transaction as
  the function's owner (SECURITY DEFINER, fixed search_path), so the
  collector role gets no new privilege: it still can't write
  advisory_tracking or audit_logs itself. EXECUTE revoked from PUBLIC.
  PostgreSQL only.

Prints counts only. Downgrade drops the trigger, the function and the
column (advisories still closed by the cleanup stay Not applicable).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b8d2f4a6c1e9'
down_revision: Union[str, Sequence[str], None] = 'a6f3c8e2d9b5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.
FUNCTION = 'public.reopen_after_bulk_cleanup()'
TRIGGER = 'trg_advisory_events_reopen_after_bulk_cleanup'

CREATE_FUNCTION = r"""
CREATE FUNCTION public.reopen_after_bulk_cleanup()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    UPDATE public.advisory_tracking
       SET status = 'NEW',
           reviewed_at = NULL,
           bulk_closed_at = NULL,
           updated_at = now()
     WHERE advisory_id = NEW.advisory_id
       AND status = 'NOT_APPLICABLE'
       AND bulk_closed_at IS NOT NULL;

    IF FOUND THEN
        INSERT INTO public.audit_logs
            (user_id, username, action, entity_type, entity_id, changes, created_at)
        VALUES (
            NULL, 'system', 'AUTO_STATUS_CHANGE', 'ADVISORY_WORKFLOW', NEW.advisory_id::text,
            json_build_object(
                'status', json_build_object('old', 'NOT_APPLICABLE', 'new', 'NEW'),
                'reason', 'reopened: vendor update after bulk cleanup'
            ),
            now()
        );
    END IF;
    RETURN NULL;
END
$fn$
"""

CREATE_TRIGGER = f"""
CREATE TRIGGER {TRIGGER}
AFTER INSERT ON advisory_events
FOR EACH ROW
WHEN (NEW.event_type = 'updated' AND NEW.visible_change)
EXECUTE FUNCTION {FUNCTION}
"""


def upgrade() -> None:
    op.add_column(
        'advisory_tracking',
        sa.Column('bulk_closed_at', sa.DateTime(timezone=True), nullable=True),
    )

    bind = op.get_bind()
    postgres = bind.dialect.name == 'postgresql'
    if postgres:
        op.execute(CREATE_FUNCTION)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')
        op.execute(CREATE_TRIGGER)

    # Counts only.
    rows = bind.execute(sa.text('SELECT count(*) FROM advisory_tracking')).scalar()
    print(
        f'advisory_tracking: bulk_closed_at added, {rows} existing rows unmarked'
        + ('; reopen_after_bulk_cleanup trigger created' if postgres else '')
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(f'DROP TRIGGER IF EXISTS {TRIGGER} ON advisory_events')
        op.execute(f'DROP FUNCTION IF EXISTS {FUNCTION}')
    marked = bind.execute(sa.text(
        'SELECT count(*) FROM advisory_tracking WHERE bulk_closed_at IS NOT NULL'
    )).scalar()
    op.drop_column('advisory_tracking', 'bulk_closed_at')
    print(f'advisory_tracking: bulk_closed_at dropped ({marked} marked rows stay Not applicable)')
