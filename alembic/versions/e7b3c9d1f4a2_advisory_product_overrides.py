"""analysts' corrections of affected products: advisory_product_overrides

Revision ID: e7b3c9d1f4a2
Revises: d4a7c2e9f1b3
Create Date: 2026-10-12 12:00:00.000000

A new table, apart from the collected advisory_products, so collector
runs never overwrite an analyst's correction (app/services/
advisory_products.py). Nothing existing changes.

The collector role reads only (advisory_id, product_id, hidden, status),
for its detection summary: granted by deploy/db/collector_role.sql, run
again after this migration.

Downgrade drops the table (and every analyst correction in it).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e7b3c9d1f4a2'
down_revision: Union[str, Sequence[str], None] = 'd4a7c2e9f1b3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'advisory_product_overrides',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('advisory_id', sa.Integer(), nullable=False),
        sa.Column('product_id', sa.Integer(), nullable=False),
        sa.Column('hidden', sa.Boolean(), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=True),
        sa.Column('affected_versions', sa.JSON(), nullable=True),
        sa.Column('not_affected_versions', sa.JSON(), nullable=True),
        sa.Column('remediation', sa.Text(), nullable=True),
        sa.Column('updated_by_id', sa.Integer(), nullable=True),
        sa.Column('updated_by', sa.String(length=200), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IS NULL OR status IN ('affected', 'not_affected', 'under_investigation')",
            name='ck_advisory_product_overrides_status',
        ),
        sa.ForeignKeyConstraint(['advisory_id'], ['advisories.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['product_id'], ['products.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['updated_by_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'advisory_id', 'product_id',
            name='uq_advisory_product_overrides_advisory_product',
        ),
    )
    op.create_index(
        op.f('ix_advisory_product_overrides_advisory_id'),
        'advisory_product_overrides', ['advisory_id'],
    )
    op.create_index(
        op.f('ix_advisory_product_overrides_product_id'),
        'advisory_product_overrides', ['product_id'],
    )


def downgrade() -> None:
    op.drop_index(
        op.f('ix_advisory_product_overrides_product_id'),
        table_name='advisory_product_overrides',
    )
    op.drop_index(
        op.f('ix_advisory_product_overrides_advisory_id'),
        table_name='advisory_product_overrides',
    )
    op.drop_table('advisory_product_overrides')
