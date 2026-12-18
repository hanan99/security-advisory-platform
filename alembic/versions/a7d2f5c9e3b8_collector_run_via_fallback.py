"""collector_runs.via_fallback, info_message (VMware via CERT alerts)

Revision ID: a7d2f5c9e3b8
Revises: e6c1a9d4b7f2
Create Date: 2026-10-23 16:00:00.000000

collector_runs.via_fallback (not null, default false): the vendor's own
source failed and a fallback that counts as a proper source covered the
run (VMware: CERT alerts while Broadcom blocks it). Such a run can be
"success"; the catch-up still starts from the last "success" without it.

collector_runs.info_message (nullable): a short note System Health shows
in grey, not as a problem ("via CERT alerts (Broadcom blocked)").

Existing rows get false / NULL (no backfill): earlier fallback runs were
all "partial", so the catch-up start doesn't change. The collector role
writes the columns through its existing table-level INSERT grant on
collector_runs.

Prints counts only. Downgrade drops the columns.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a7d2f5c9e3b8'
down_revision: Union[str, Sequence[str], None] = 'e6c1a9d4b7f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        'collector_runs',
        sa.Column('via_fallback', sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column(
        'collector_runs',
        sa.Column('info_message', sa.Text(), nullable=True),
    )

    # Counts only.
    runs = op.get_bind().execute(sa.text('SELECT count(*) FROM collector_runs')).scalar()
    print(f'collector_runs: via_fallback, info_message added, {runs} existing rows false / NULL')


def downgrade() -> None:
    op.drop_column('collector_runs', 'info_message')
    op.drop_column('collector_runs', 'via_fallback')
