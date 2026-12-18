"""collector_runs.fallback_complete (System Health overdue check)

Revision ID: d4a8c2f6e1b3
Revises: e3b7d1a9c5f2
Create Date: 2026-10-21 10:00:00.000000

collector_runs.fallback_complete (default false): the vendor's own source
failed but its fallback source read the whole window (VMware's NVD
fallback while Broadcom blocks automated access). Such a run stays
"partial"; System Health counts it as having received data, so the
vendor isn't shown as overdue. The catch-up start is unchanged (last
"success").

Existing rows are left false (no backfill): the next run of a vendor
using its fallback sets it. The collector role writes the column through
its existing table-level INSERT grant on collector_runs.

Prints counts only. Downgrade drops the column.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd4a8c2f6e1b3'
down_revision: Union[str, Sequence[str], None] = 'e3b7d1a9c5f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        'collector_runs',
        sa.Column('fallback_complete', sa.Boolean(), server_default=sa.false(), nullable=False),
    )

    # Counts only.
    runs = op.get_bind().execute(sa.text('SELECT count(*) FROM collector_runs')).scalar()
    print(f'collector_runs: fallback_complete added, {runs} existing rows false')


def downgrade() -> None:
    op.drop_column('collector_runs', 'fallback_complete')
