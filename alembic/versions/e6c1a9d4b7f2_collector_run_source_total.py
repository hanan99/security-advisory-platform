"""collector_runs.source_total (HPE library size check)

Revision ID: e6c1a9d4b7f2
Revises: c4e8a1f6d3b9
Create Date: 2026-10-23 12:00:00.000000

collector_runs.source_total (nullable): the size of the vendor's whole
source in that run, for collectors that count it (HPE: English bulletins
in the library). HPE's search fails when the library shrinks to under
half the count of its last successful run -- a changed query or field
gives a small or empty result, not an error.

Existing rows are left NULL (no backfill): until a successful run records
a count, HPE uses its fixed minimum (MIN_LIBRARY_BULLETINS). The collector
role writes the column through its existing table-level INSERT grant on
collector_runs.

Prints counts only. Downgrade drops the column.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e6c1a9d4b7f2'
down_revision: Union[str, Sequence[str], None] = 'c4e8a1f6d3b9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        'collector_runs',
        sa.Column('source_total', sa.Integer(), nullable=True),
    )

    # Counts only.
    runs = op.get_bind().execute(sa.text('SELECT count(*) FROM collector_runs')).scalar()
    print(f'collector_runs: source_total added, {runs} existing rows NULL')


def downgrade() -> None:
    op.drop_column('collector_runs', 'source_total')
