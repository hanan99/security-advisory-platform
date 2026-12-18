"""client_item_times: time spent per client item (advisory + client)

Revision ID: e5a1c9d3f7b2
Revises: d9e4b2c7a1f3
Create Date: 2026-10-22 20:00:00.000000

One row per item: minutes (1 to 5999, i.e. at most 99h 59m), who
recorded it (user id, kept NULL if the account goes, and the name as it
was) and when. Asked for when the item becomes Updated
(app/services/item_time.py). client_id NULL: the advisory's own work
("Advisory work", 0 to 5999 minutes), at most one per advisory (partial
unique index). Client work data: no grant to the collector role (new
tables get none; deploy/db/collector_role.sql), excluded by the dev
loader.

Prints counts only. Downgrade drops the table (the recorded times go;
take a backup first if they matter).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e5a1c9d3f7b2'
down_revision: Union[str, Sequence[str], None] = 'd9e4b2c7a1f3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'client_item_times',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('advisory_id', sa.Integer(), nullable=False),
        sa.Column('client_id', sa.Integer(), nullable=True),
        sa.Column('minutes', sa.Integer(), nullable=False),
        sa.Column('recorded_by_id', sa.Integer(), nullable=True),
        sa.Column('recorded_by_name', sa.String(length=200), nullable=False),
        sa.Column('recorded_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            'minutes BETWEEN 1 AND 5999 OR (client_id IS NULL AND minutes = 0)',
            name='ck_client_item_times_minutes',
        ),
        sa.ForeignKeyConstraint(['advisory_id'], ['advisories.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['recorded_by_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('advisory_id', 'client_id', name='uq_client_item_times_advisory_client'),
    )
    op.create_index(op.f('ix_client_item_times_advisory_id'), 'client_item_times', ['advisory_id'])
    op.create_index(op.f('ix_client_item_times_client_id'), 'client_item_times', ['client_id'])
    # One "advisory work" row (client_id NULL) per advisory.
    op.create_index(
        'uq_client_item_times_advisory_work', 'client_item_times', ['advisory_id'], unique=True,
        postgresql_where=sa.text('client_id IS NULL'), sqlite_where=sa.text('client_id IS NULL'),
    )

    # Counts only: CVE rows marked affected and Updated (no values read).
    bind = op.get_bind()
    updated = bind.execute(sa.text(
        "SELECT count(*) FROM client_cve_tracking WHERE is_affected AND status = 'UPDATED'"
    )).scalar()
    print(f'client_item_times: created (0 rows); {updated} affected CVE rows are Updated today, no time recorded')


def downgrade() -> None:
    rows = op.get_bind().execute(sa.text('SELECT count(*) FROM client_item_times')).scalar()
    # Dropping the table drops its indexes too.
    op.drop_table('client_item_times')
    print(f'client_item_times: dropped ({rows} recorded times removed)')
