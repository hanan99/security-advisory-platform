"""client notes per client + advisory + CVE: free text only

Revision ID: a6d3f8b2c5e7
Revises: e4b7c2a9d5f1
Create Date: 2026-10-27 20:00:00.000000

The version note becomes a plain note ("Note" in the app): the product,
current version and target version are dropped from
client_cve_version_notes (product_id with its foreign key,
current_version_enc, target_version_enc); note_enc stays.

The history trigger (workflow_history kind 'version_note') no longer
compares the dropped columns: an UPDATE writes a row only when
the note changed.

Prints counts only (how many rows had a value in the dropped columns).
A note left with no text keeps its row (empty note; the next save or
Clear decides). Downgrade: the columns come back empty.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a6d3f8b2c5e7'
down_revision: Union[str, Sequence[str], None] = 'e4b7c2a9d5f1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.
_FUNCTION = r"""
CREATE OR REPLACE FUNCTION public.workflow_history_version_note()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old text;
    v_new text;
    v_row public.client_cve_version_notes;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old := 'SET';
        v_row := OLD;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new := 'SET';
        v_row := NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND {unchanged} THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, client_id, cve_id, old_status, new_status)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'version_note',
            v_row.advisory_id, v_row.client_id, v_row.cve_id, v_old, v_new);
    RETURN NULL;
END
$fn$
"""

NEW_HISTORY = _FUNCTION.replace('{unchanged}', 'OLD.note_enc IS NOT DISTINCT FROM NEW.note_enc')

# e4b7c2a9d5f1's version, for the downgrade.
OLD_HISTORY = _FUNCTION.replace(
    '{unchanged}',
    'OLD.product_id IS NOT DISTINCT FROM NEW.product_id\n'
    '       AND OLD.current_version_enc IS NOT DISTINCT FROM NEW.current_version_enc\n'
    '       AND OLD.target_version_enc IS NOT DISTINCT FROM NEW.target_version_enc\n'
    '       AND OLD.note_enc IS NOT DISTINCT FROM NEW.note_enc',
)

TABLE = 'client_cve_version_notes'


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    rows = _count(f'SELECT count(*) FROM {TABLE}')
    dropped = _count(
        f'SELECT count(*) FROM {TABLE} WHERE product_id IS NOT NULL '
        'OR current_version_enc IS NOT NULL OR target_version_enc IS NOT NULL'
    )
    no_text = _count(f'SELECT count(*) FROM {TABLE} WHERE note_enc IS NULL')

    # The new function first: it no longer reads the dropped columns.
    if postgres:
        op.execute(NEW_HISTORY)

    with op.batch_alter_table(TABLE) as batch:
        batch.drop_column('product_id')
        batch.drop_column('current_version_enc')
        batch.drop_column('target_version_enc')

    # Counts only.
    print(f'{TABLE}: {rows} rows; product / current / target version dropped from {dropped} of them; '
          f'{no_text} with no note text')


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    with op.batch_alter_table(TABLE) as batch:
        batch.add_column(sa.Column('product_id', sa.Integer(), nullable=True))
        batch.add_column(sa.Column('current_version_enc', sa.Text(), nullable=True))
        batch.add_column(sa.Column('target_version_enc', sa.Text(), nullable=True))
        batch.create_foreign_key(
            'client_cve_version_notes_product_id_fkey', 'products', ['product_id'], ['id'], ondelete='SET NULL',
        )

    if postgres:
        op.execute(OLD_HISTORY)

    print(f"{TABLE}: product / current / target version columns added back, empty "
          f"({_count(f'SELECT count(*) FROM {TABLE}')} rows)")
