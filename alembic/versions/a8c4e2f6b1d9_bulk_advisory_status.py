"""bulk workflow status change on the Advisories page

Revision ID: a8c4e2f6b1d9
Revises: 1c4e7a9b3d2f
Create Date: 2026-11-12 10:00:00.000000

- advisory_bulk_actions: one row per bulk change (who, when, target
  status, how many changed / skipped), and per undo (undo_of_id);
  undone_at once undone. Ids and statuses only.
- advisory_bulk_action_items: each changed advisory's previous and new
  status (what Undo sets back) and whether it had client work then (Undo
  skips only advisories that got client work since).

The workflow history needs nothing new: each changed advisory gets its
usual advisory_status row from the existing trigger. Neither new table
is granted to the collector role (deploy/db/collector_role.sql grants an
allowlist). Prints counts only. The downgrade stops (nothing changed)
while bulk actions exist, unless BULK_STATUS_DROP=yes.
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a8c4e2f6b1d9'
down_revision: Union[str, Sequence[str], None] = '1c4e7a9b3d2f'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    op.create_table(
        'advisory_bulk_actions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('username', sa.String(length=200), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('target_status', sa.String(length=30), nullable=False),
        sa.Column('changed_count', sa.Integer(), nullable=False),
        sa.Column('skipped_count', sa.Integer(), nullable=False),
        sa.Column('undo_of_id', sa.Integer(),
                  sa.ForeignKey('advisory_bulk_actions.id', ondelete='SET NULL'), nullable=True),
        sa.Column('undone_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "target_status IN ('NEW', 'REVIEWING', 'APPLICABLE', 'NOT_APPLICABLE', 'UNDO')",
            name='ck_advisory_bulk_actions_status',
        ),
    )
    op.create_index('ix_advisory_bulk_actions_created_at', 'advisory_bulk_actions', ['created_at'])

    op.create_table(
        'advisory_bulk_action_items',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('action_id', sa.Integer(),
                  sa.ForeignKey('advisory_bulk_actions.id', ondelete='CASCADE'), nullable=False),
        sa.Column('advisory_id', sa.Integer(), sa.ForeignKey('advisories.id', ondelete='CASCADE'), nullable=False),
        sa.Column('old_status', sa.String(length=30), nullable=False),
        sa.Column('new_status', sa.String(length=30), nullable=False),
        # Client work already there at the change: Undo doesn't skip it.
        sa.Column('had_client_work', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.UniqueConstraint('action_id', 'advisory_id', name='uq_advisory_bulk_action_items_action_advisory'),
    )
    op.create_index('ix_advisory_bulk_action_items_advisory_id', 'advisory_bulk_action_items', ['advisory_id'])

    print(
        'advisory_bulk_actions and advisory_bulk_action_items created '
        f"({_count('SELECT count(*) FROM advisory_tracking')} advisory_tracking rows, none changed)"
    )


def downgrade() -> None:
    actions = _count('SELECT count(*) FROM advisory_bulk_actions')
    if actions and os.environ.get('BULK_STATUS_DROP') != 'yes':
        raise RuntimeError(
            f'{actions} bulk action(s) cannot be rebuilt: nothing changed. Set BULK_STATUS_DROP=yes to '
            'drop them (the status changes themselves and their history stay).'
        )

    op.drop_index('ix_advisory_bulk_action_items_advisory_id', table_name='advisory_bulk_action_items')
    op.drop_table('advisory_bulk_action_items')
    op.drop_index('ix_advisory_bulk_actions_created_at', table_name='advisory_bulk_actions')
    op.drop_table('advisory_bulk_actions')

    print(f'{actions} bulk action(s) dropped')
