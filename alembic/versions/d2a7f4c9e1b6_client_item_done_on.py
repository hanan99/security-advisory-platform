"""Updated: optional "Done on" date per client item (advisory + client)

Revision ID: d2a7f4c9e1b6
Revises: 9c4f1e7a2b8d
Create Date: 2026-11-19 12:00:00.000000

New table client_item_done_on: one row per client item (advisory +
client), entered in the Time spent popup when the item becomes Updated
without a planned date (app/services/item_done_on.py). Like a planned
date: starts_at / ends_at (UTC) and slots (the Calendar's slot bits,
1..31, 15 = whole day); a day without a slot has slots and ends_at NULL.
Ids and dates only, no free text: client work data, so the collector
role gets no grant (collector_role.sql revokes everything not listed).

workflow_history: a new kind, done_on, written by a trigger on the new
table (as the planned-date one): changed_at = when it was recorded,
old/new_starts_at, old/new_ends_at, old/new_slots = the Done on before /
after.

No existing row changes. Prints counts only. Downgrade: the table, its
trigger and function, and the done_on history rows are dropped (the
items keep counting from when they were set Updated, as before).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd2a7f4c9e1b6'
down_revision: Union[str, Sequence[str], None] = '9c4f1e7a2b8d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = 'client_item_done_on'
OLD_KINDS = (
    "kind IN ('advisory_status', 'client_cve_status', 'time', 'assignment', 'planned_date', 'version_note', "
    "'advisory_cvss', 'advisory_severity')"
)
NEW_KINDS = (
    "kind IN ('advisory_status', 'client_cve_status', 'time', 'assignment', 'planned_date', 'version_note', "
    "'advisory_cvss', 'advisory_severity', 'done_on')"
)

# Frozen here: a migration must keep doing what it did. As
# workflow_history_planned_date (f3b8d2a6c9e1), kind done_on.
HISTORY = r"""
CREATE OR REPLACE FUNCTION public.workflow_history_done_on()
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
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'done_on',
            v_advisory, v_client, v_old_start, v_new_start, v_old_end, v_new_end,
            v_old_slots, v_new_slots);
    RETURN NULL;
END
$fn$
"""

TRIGGER = 'trg_client_item_done_on_workflow_history'
FUNCTION = 'public.workflow_history_done_on()'


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    op.create_table(
        TABLE,
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('advisory_id', sa.Integer(), sa.ForeignKey('advisories.id', ondelete='CASCADE'), nullable=False),
        sa.Column('client_id', sa.Integer(), sa.ForeignKey('clients.id', ondelete='CASCADE'), nullable=False),
        sa.Column('starts_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('ends_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('slots', sa.SmallInteger(), nullable=True),
        sa.Column('set_by_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('set_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('advisory_id', 'client_id', name='uq_client_item_done_on_advisory_client'),
        sa.CheckConstraint('slots IS NULL OR (slots >= 1 AND slots <= 31)', name='ck_client_item_done_on_slots'),
        sa.CheckConstraint(
            '(slots IS NULL AND ends_at IS NULL) OR (slots IS NOT NULL AND ends_at > starts_at)',
            name='ck_client_item_done_on_range',
        ),
    )
    op.create_index('ix_client_item_done_on_advisory_id', TABLE, ['advisory_id'])
    op.create_index('ix_client_item_done_on_client_id', TABLE, ['client_id'])
    op.create_index('ix_client_item_done_on_starts_at', TABLE, ['starts_at'])

    with op.batch_alter_table('workflow_history') as batch:
        batch.drop_constraint('ck_workflow_history_kind', type_='check')
        batch.create_check_constraint('ck_workflow_history_kind', NEW_KINDS)

    if postgres:
        # Only the owner (the app's role) can use the table; nothing for
        # PUBLIC (the collector role's file revokes all it doesn't list).
        op.execute(f'REVOKE ALL ON TABLE {TABLE} FROM PUBLIC')
        op.execute(HISTORY)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')
        op.execute(f'CREATE TRIGGER {TRIGGER} AFTER INSERT OR UPDATE OF starts_at, ends_at, slots OR DELETE '
                   f'ON {TABLE} FOR EACH ROW EXECUTE FUNCTION {FUNCTION}')

    print(f'{TABLE}: created (empty); workflow_history: kind done_on added'
          + ('; history trigger on it' if postgres else '; no trigger (not PostgreSQL)'))


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    rows = _count(f'SELECT count(*) FROM {TABLE}')
    history = _count("SELECT count(*) FROM workflow_history WHERE kind = 'done_on'")

    if postgres:
        op.execute(f'DROP TRIGGER IF EXISTS {TRIGGER} ON {TABLE}')
        op.execute(f'DROP FUNCTION IF EXISTS {FUNCTION}')
    op.drop_table(TABLE)
    op.execute("DELETE FROM workflow_history WHERE kind = 'done_on'")
    with op.batch_alter_table('workflow_history') as batch:
        batch.drop_constraint('ck_workflow_history_kind', type_='check')
        batch.create_check_constraint('ck_workflow_history_kind', OLD_KINDS)

    print(f'{TABLE}: dropped ({rows} Done on dates); workflow_history: {history} done_on rows removed, '
          'kind done_on dropped')
