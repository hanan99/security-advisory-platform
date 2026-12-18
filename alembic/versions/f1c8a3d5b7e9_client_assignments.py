"""client work assignments per advisory + client + stage

Revision ID: f1c8a3d5b7e9
Revises: e7b3c9d1f4a2
Create Date: 2026-10-12 15:00:00.000000

A new table, client_assignments: who works on one client for one
advisory, per stage ("review" / "update"), who assigned it and when
(app/services/assignments.py). Ids only, no client values. Nothing
existing changes; the collector role gets no access to it
(deploy/db/collector_role.sql) and the dev loader leaves it empty.

Prints counts only. Downgrade drops the table and every assignment in it
(their history stays in the audit log); a code-only rollback can keep
the table instead.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f1c8a3d5b7e9'
down_revision: Union[str, Sequence[str], None] = 'e7b3c9d1f4a2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'client_assignments',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('advisory_id', sa.Integer(), nullable=False),
        sa.Column('client_id', sa.Integer(), nullable=False),
        sa.Column('stage', sa.String(length=10), nullable=False),
        sa.Column('assignee_id', sa.Integer(), nullable=True),
        sa.Column('assigned_by_id', sa.Integer(), nullable=True),
        sa.Column('assigned_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("stage IN ('review', 'update')", name='ck_client_assignments_stage'),
        sa.ForeignKeyConstraint(['advisory_id'], ['advisories.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['assignee_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['assigned_by_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'advisory_id', 'client_id', 'stage',
            name='uq_client_assignments_advisory_client_stage',
        ),
    )
    op.create_index(op.f('ix_client_assignments_advisory_id'), 'client_assignments', ['advisory_id'])
    op.create_index(op.f('ix_client_assignments_client_id'), 'client_assignments', ['client_id'])
    op.create_index(op.f('ix_client_assignments_assignee_id'), 'client_assignments', ['assignee_id'])
    print('client_assignments: created, 0 rows')


def downgrade() -> None:
    count = op.get_bind().execute(sa.text('SELECT count(*) FROM client_assignments')).scalar()
    op.drop_index(op.f('ix_client_assignments_assignee_id'), table_name='client_assignments')
    op.drop_index(op.f('ix_client_assignments_client_id'), table_name='client_assignments')
    op.drop_index(op.f('ix_client_assignments_advisory_id'), table_name='client_assignments')
    op.drop_table('client_assignments')
    print(f'client_assignments: dropped ({count} assignments)')
