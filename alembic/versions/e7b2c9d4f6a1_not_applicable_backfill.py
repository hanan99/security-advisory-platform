"""backfill of the Not applicable -> Not affected rule; reopen reverts marks

Revision ID: e7b2c9d4f6a1
Revises: d4f1a7c3e9b2
Create Date: 2026-11-12 16:00:00.000000

- client_cve_tracking.not_affected_backfill (NOT NULL, default false):
  the mark (auto_not_affected) was set by the one-time backfill
  (app/scripts/not_applicable_backfill.py), so its --undo touches only
  those rows. CHECK: only on a marked row. Cleared with the mark.
- reopen_after_bulk_cleanup() (trigger on advisory_events, migration
  b8d2f4a6c1e9): when a visible vendor update reopens an advisory closed
  by the go-live cleanup, its marked rows go back to Not checked too
  (recorded as "system" by the history trigger). PostgreSQL only.

Nothing is backfilled here. Prints counts only. The downgrade stops
(nothing changed) while backfilled rows exist, unless
NA_BACKFILL_DROP=yes (they then stay marked, like the rule's own).
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e7b2c9d4f6a1'
down_revision: Union[str, Sequence[str], None] = 'd4f1a7c3e9b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CHECK = 'NOT not_affected_backfill OR auto_not_affected'
FUNCTION = 'public.reopen_after_bulk_cleanup()'

# Frozen here: a migration must keep doing what it did.
# b8d2f4a6c1e9's function, plus the revert of the advisory's marks.
WITH_REVERT = r"""
CREATE OR REPLACE FUNCTION public.reopen_after_bulk_cleanup()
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

        -- Its clients marked Not affected by the Not applicable rule
        -- (the backfill) are Not checked again.
        UPDATE public.client_cve_tracking
           SET not_affected_at = NULL,
               not_affected_by_id = NULL,
               auto_not_affected = false,
               not_affected_backfill = false,
               updated_at = now()
         WHERE advisory_id = NEW.advisory_id
           AND auto_not_affected;
    END IF;
    RETURN NULL;
END
$fn$
"""

# b8d2f4a6c1e9's, restored by the downgrade.
WITHOUT_REVERT = r"""
CREATE OR REPLACE FUNCTION public.reopen_after_bulk_cleanup()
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


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.add_column(sa.Column('not_affected_backfill', sa.Boolean(), server_default=sa.text('false'),
                                   nullable=False))
        batch.create_check_constraint('ck_client_cve_tracking_not_affected_backfill', CHECK)

    if postgres:
        op.execute(WITH_REVERT)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')

    print(
        'client_cve_tracking.not_affected_backfill added '
        f"({_count('SELECT count(*) FROM client_cve_tracking')} rows, none marked)"
        + ('; cleanup reopen reverts marks' if postgres else '; no trigger (not PostgreSQL)')
    )


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    rows = _count('SELECT count(*) FROM client_cve_tracking WHERE not_affected_backfill')
    if rows and os.environ.get('NA_BACKFILL_DROP') != 'yes':
        raise RuntimeError(
            f'{rows} backfilled row(s): nothing changed. Run the backfill --undo first, or set '
            'NA_BACKFILL_DROP=yes (they then stay marked, like the rule\'s own).'
        )

    if postgres:
        op.execute(WITHOUT_REVERT)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')

    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.drop_constraint('ck_client_cve_tracking_not_affected_backfill', type_='check')
        batch.drop_column('not_affected_backfill')

    print(f'client_cve_tracking.not_affected_backfill dropped ({rows} backfilled rows)')
