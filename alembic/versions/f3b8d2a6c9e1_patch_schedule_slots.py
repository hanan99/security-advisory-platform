"""patch scheduling (trial): fixed 2-hour slots per planned date

Revision ID: f3b8d2a6c9e1
Revises: a6d3f8b2c5e7
Create Date: 2026-10-28 12:00:00.000000

A planned date becomes a day plus one or more of four fixed slots
(Europe/Rome): 08:30-10:30, 10:30-12:30, 14:00-16:00, 16:00-18:00; all
four = whole day. patch_schedules.slots stores them exactly (one bit
each: 1, 2, 4, 8; non-adjacent ones too), checked 1..15. starts_at /
ends_at stay (first slot's start, last slot's end), so day filters,
order and overdue work as before. Existing rows keep slots NULL: shown
with their own start / end time, as before.

workflow_history gets old_slots / new_slots, and the planned-date
history trigger records them and also fires on a change of slots alone
(08:30-10:30 + 16:00-18:00 -> whole day keeps start and end).

Prints counts only. Downgrade: the slot choices are dropped (the dates
keep their start / end: shown as one range), the history's slot
columns too; the trigger goes back to start / end only.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f3b8d2a6c9e1'
down_revision: Union[str, Sequence[str], None] = 'a6d3f8b2c5e7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did. The note
# (encrypted client data) is never read.
NEW_HISTORY = r"""
CREATE OR REPLACE FUNCTION public.workflow_history_planned_date()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old_start timestamptz;
    v_old_end timestamptz;
    v_old_slots smallint;
    v_new_start timestamptz;
    v_new_end timestamptz;
    v_new_slots smallint;
    v_advisory integer;
    v_client integer;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old_start := OLD.starts_at; v_old_end := OLD.ends_at; v_old_slots := OLD.slots;
        v_advisory := OLD.advisory_id; v_client := OLD.client_id;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new_start := NEW.starts_at; v_new_end := NEW.ends_at; v_new_slots := NEW.slots;
        v_advisory := NEW.advisory_id; v_client := NEW.client_id;
    END IF;
    IF TG_OP = 'UPDATE' AND v_old_start IS NOT DISTINCT FROM v_new_start
       AND v_old_end IS NOT DISTINCT FROM v_new_end
       AND v_old_slots IS NOT DISTINCT FROM v_new_slots THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, client_id,
         old_starts_at, new_starts_at, old_ends_at, new_ends_at, old_slots, new_slots)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'planned_date',
            v_advisory, v_client, v_old_start, v_new_start, v_old_end, v_new_end,
            v_old_slots, v_new_slots);
    RETURN NULL;
END
$fn$
"""

# b9f3d7a2c6e4's version, for the downgrade.
OLD_HISTORY = r"""
CREATE OR REPLACE FUNCTION public.workflow_history_planned_date()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old_start timestamptz;
    v_old_end timestamptz;
    v_new_start timestamptz;
    v_new_end timestamptz;
    v_advisory integer;
    v_client integer;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old_start := OLD.starts_at; v_old_end := OLD.ends_at;
        v_advisory := OLD.advisory_id; v_client := OLD.client_id;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new_start := NEW.starts_at; v_new_end := NEW.ends_at;
        v_advisory := NEW.advisory_id; v_client := NEW.client_id;
    END IF;
    IF TG_OP = 'UPDATE' AND v_old_start IS NOT DISTINCT FROM v_new_start
       AND v_old_end IS NOT DISTINCT FROM v_new_end THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, client_id,
         old_starts_at, new_starts_at, old_ends_at, new_ends_at)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'planned_date',
            v_advisory, v_client, v_old_start, v_new_start, v_old_end, v_new_end);
    RETURN NULL;
END
$fn$
"""

TRIGGER = 'trg_patch_schedules_workflow_history'
FUNCTION = 'public.workflow_history_planned_date()'
NEW_EVENTS = 'AFTER INSERT OR UPDATE OF starts_at, ends_at, slots OR DELETE'
OLD_EVENTS = 'AFTER INSERT OR UPDATE OF starts_at, ends_at OR DELETE'


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def _trigger(events: str) -> None:
    op.execute(f'DROP TRIGGER IF EXISTS {TRIGGER} ON patch_schedules')
    op.execute(f'CREATE TRIGGER {TRIGGER} {events} ON patch_schedules FOR EACH ROW EXECUTE FUNCTION {FUNCTION}')


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    with op.batch_alter_table('patch_schedules') as batch:
        batch.add_column(sa.Column('slots', sa.SmallInteger(), nullable=True))
        batch.create_check_constraint('ck_patch_schedules_slots', 'slots IS NULL OR (slots >= 1 AND slots <= 15)')
    with op.batch_alter_table('workflow_history') as batch:
        batch.add_column(sa.Column('old_slots', sa.SmallInteger(), nullable=True))
        batch.add_column(sa.Column('new_slots', sa.SmallInteger(), nullable=True))

    if postgres:
        op.execute(NEW_HISTORY)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')
        _trigger(NEW_EVENTS)

    # Counts only.
    print(f"patch_schedules: slots added; {_count('SELECT count(*) FROM patch_schedules')} existing planned "
          'dates keep their start / end time (no slots)')
    print('workflow_history: old_slots / new_slots added'
          + ('; planned-date trigger records slots' if postgres else '; no trigger (not PostgreSQL)'))


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    with_slots = _count('SELECT count(*) FROM patch_schedules WHERE slots IS NOT NULL')
    history = _count('SELECT count(*) FROM workflow_history WHERE old_slots IS NOT NULL OR new_slots IS NOT NULL')

    # The old function first: it no longer reads the dropped columns.
    if postgres:
        op.execute(OLD_HISTORY)
        _trigger(OLD_EVENTS)

    with op.batch_alter_table('workflow_history') as batch:
        batch.drop_column('new_slots')
        batch.drop_column('old_slots')
    with op.batch_alter_table('patch_schedules') as batch:
        batch.drop_constraint('ck_patch_schedules_slots', type_='check')
        batch.drop_column('slots')

    print(f'patch_schedules: slots dropped ({with_slots} planned dates lose their slot choice, keep start / end); '
          f'workflow_history: old_slots / new_slots dropped ({history} rows had them)')
