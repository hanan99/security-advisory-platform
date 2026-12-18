"""version note per client + advisory + CVE

Revision ID: e4b7c2a9d5f1
Revises: 5f2d8b3e6a1c
Create Date: 2026-10-27 18:00:00.000000

- client_cve_version_notes (app/db/models.ClientCVEVersionNote): one row
  per client + advisory + CVE (the unit of the client status): the
  product (FK products, SET NULL), the client's current version, the
  target version and a free-text note. The three texts are encrypted
  like the client fields (*_enc columns only). No grant to the collector
  role (deploy/db/collector_role.sql revokes it; the dev loader
  excludes it).
- workflow_history: new kind 'version_note' (ids only: who, when,
  client, advisory, CVE; old/new_status 'SET' or NULL), written by an
  AFTER trigger (PostgreSQL only) like the other kinds. An UPDATE that
  changes nothing stored writes no row.

Nothing is backfilled. Prints counts only. The downgrade stops (nothing
changed) while there are notes or 'version_note' history rows, unless
VERSION_NOTES_DROP=yes: they can't be rebuilt. Then it drops the table
and those history rows (counts printed).
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e4b7c2a9d5f1'
down_revision: Union[str, Sequence[str], None] = '5f2d8b3e6a1c'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


OLD_KINDS = "kind IN ('advisory_status', 'client_cve_status', 'time', 'assignment', 'planned_date')"
NEW_KINDS = (
    "kind IN ('advisory_status', 'client_cve_status', 'time', 'assignment', 'planned_date', 'version_note')"
)

FUNCTION = 'public.workflow_history_version_note()'
TRIGGER = 'trg_client_cve_version_notes_workflow_history'

# Frozen here: a migration must keep doing what it did.
CREATE_HISTORY = r"""
CREATE FUNCTION public.workflow_history_version_note()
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
    IF TG_OP = 'UPDATE'
       AND OLD.product_id IS NOT DISTINCT FROM NEW.product_id
       AND OLD.current_version_enc IS NOT DISTINCT FROM NEW.current_version_enc
       AND OLD.target_version_enc IS NOT DISTINCT FROM NEW.target_version_enc
       AND OLD.note_enc IS NOT DISTINCT FROM NEW.note_enc THEN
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


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    op.create_table(
        'client_cve_version_notes',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('client_id', sa.Integer(), sa.ForeignKey('clients.id', ondelete='CASCADE'), nullable=False),
        sa.Column('advisory_id', sa.Integer(), sa.ForeignKey('advisories.id', ondelete='CASCADE'), nullable=False),
        sa.Column('cve_id', sa.Integer(), sa.ForeignKey('cves.id', ondelete='CASCADE'), nullable=False),
        sa.Column('product_id', sa.Integer(), sa.ForeignKey('products.id', ondelete='SET NULL'), nullable=True),
        sa.Column('current_version_enc', sa.Text(), nullable=True),
        sa.Column('target_version_enc', sa.Text(), nullable=True),
        sa.Column('note_enc', sa.Text(), nullable=True),
        sa.Column('updated_by_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            'client_id', 'advisory_id', 'cve_id', name='uq_client_cve_version_notes_client_advisory_cve',
        ),
    )
    op.create_index(
        'ix_client_cve_version_notes_advisory_client', 'client_cve_version_notes', ['advisory_id', 'client_id'],
    )

    with op.batch_alter_table('workflow_history') as batch:
        batch.drop_constraint('ck_workflow_history_kind', type_='check')
        batch.create_check_constraint('ck_workflow_history_kind', NEW_KINDS)

    if postgres:
        # Belt and braces: a default privilege must not give the collector
        # role the new table.
        op.execute(
            "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'security_monitor_collector') THEN "
            'REVOKE ALL ON client_cve_version_notes FROM security_monitor_collector; END IF; END $$'
        )
        op.execute(CREATE_HISTORY)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')
        op.execute(
            f'CREATE TRIGGER {TRIGGER} AFTER INSERT OR UPDATE OR DELETE ON client_cve_version_notes '
            f'FOR EACH ROW EXECUTE FUNCTION {FUNCTION}'
        )

    # Counts only.
    print(
        f"client_cve_version_notes created ({_count('SELECT count(*) FROM client_cve_version_notes')} rows)"
        + ('; history trigger added' if postgres else '; no trigger (not PostgreSQL)')
    )


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    notes = _count('SELECT count(*) FROM client_cve_version_notes')
    history = _count("SELECT count(*) FROM workflow_history WHERE kind = 'version_note'")
    if (notes or history) and os.environ.get('VERSION_NOTES_DROP') != 'yes':
        raise RuntimeError(
            f'{notes} version note(s) and {history} version_note history row(s) cannot be rebuilt: '
            'nothing changed. Set VERSION_NOTES_DROP=yes to drop them.'
        )

    if postgres:
        op.execute(f'DROP TRIGGER IF EXISTS {TRIGGER} ON client_cve_version_notes')
        op.execute(f'DROP FUNCTION IF EXISTS {FUNCTION}')

    op.execute("DELETE FROM workflow_history WHERE kind = 'version_note'")
    with op.batch_alter_table('workflow_history') as batch:
        batch.drop_constraint('ck_workflow_history_kind', type_='check')
        batch.create_check_constraint('ck_workflow_history_kind', OLD_KINDS)

    op.drop_index('ix_client_cve_version_notes_advisory_client', table_name='client_cve_version_notes')
    op.drop_table('client_cve_version_notes')

    print(f'client_cve_version_notes dropped ({notes} notes removed); {history} version_note history rows removed')
