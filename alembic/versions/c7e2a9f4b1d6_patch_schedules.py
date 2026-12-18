"""patch scheduling (TRIAL): planned dates and their notes

Revision ID: c7e2a9f4b1d6
Revises: d6a2f8c4e1b9
Create Date: 2026-10-14 10:00:00.000000

Two new tables for the trial Patch Calendar (docs/patch-calendar-trial.md):
patch_schedules (one planned date per advisory + client) and
patch_schedule_notes. Notes are encrypted like the client fields. Nothing
existing changes; the collector role gets no access to them
(deploy/db/collector_role.sql) and the dev loader leaves them empty.

Prints counts only. Downgrade drops exactly these two tables (and every
planned date and note in them; the audit log keeps the history of the
dates).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c7e2a9f4b1d6'
down_revision: Union[str, Sequence[str], None] = 'd6a2f8c4e1b9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'patch_schedules',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('advisory_id', sa.Integer(), nullable=False),
        sa.Column('client_id', sa.Integer(), nullable=False),
        sa.Column('starts_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('ends_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('note_enc', sa.Text(), nullable=True),
        sa.Column('set_by_id', sa.Integer(), nullable=True),
        sa.Column('set_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['advisory_id'], ['advisories.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['set_by_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('advisory_id', 'client_id', name='uq_patch_schedules_advisory_client'),
    )
    op.create_index(op.f('ix_patch_schedules_advisory_id'), 'patch_schedules', ['advisory_id'])
    op.create_index(op.f('ix_patch_schedules_client_id'), 'patch_schedules', ['client_id'])
    op.create_index(op.f('ix_patch_schedules_starts_at'), 'patch_schedules', ['starts_at'])

    op.create_table(
        'patch_schedule_notes',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('advisory_id', sa.Integer(), nullable=False),
        sa.Column('client_id', sa.Integer(), nullable=False),
        sa.Column('text_enc', sa.Text(), nullable=True),
        sa.Column('author_id', sa.Integer(), nullable=True),
        sa.Column('author_name', sa.String(length=200), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['advisory_id'], ['advisories.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['author_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_patch_schedule_notes_item', 'patch_schedule_notes', ['advisory_id', 'client_id'])
    print('patch_schedules: created, 0 rows')
    print('patch_schedule_notes: created, 0 rows')


def downgrade() -> None:
    bind = op.get_bind()
    schedules = bind.execute(sa.text('SELECT count(*) FROM patch_schedules')).scalar()
    notes = bind.execute(sa.text('SELECT count(*) FROM patch_schedule_notes')).scalar()
    op.drop_index('ix_patch_schedule_notes_item', table_name='patch_schedule_notes')
    op.drop_table('patch_schedule_notes')
    op.drop_index(op.f('ix_patch_schedules_starts_at'), table_name='patch_schedules')
    op.drop_index(op.f('ix_patch_schedules_client_id'), table_name='patch_schedules')
    op.drop_index(op.f('ix_patch_schedules_advisory_id'), table_name='patch_schedules')
    op.drop_table('patch_schedules')
    print(f'patch_schedules: dropped ({schedules} rows)')
    print(f'patch_schedule_notes: dropped ({notes} rows)')
