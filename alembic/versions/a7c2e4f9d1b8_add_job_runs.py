"""add job_runs (System Health page) and collector_runs.job_run_id

Revision ID: a7c2e4f9d1b8
Revises: f8b3d6a2c4e1
Create Date: 2026-10-09 10:00:00.000000

job_runs records each run of the automatic jobs: collection windows and
catch-ups (app/scripts/collect.py, as the collector role) and the nightly
backup (deploy/backup/security-monitor-backup.sh, as the app's role).
collector_runs.job_run_id links a vendor's run to its window; existing
rows keep NULL. No foreign key: the dev loader copies collector_runs
without job_runs.

On PostgreSQL, row-level security limits every role but the table's
owner (the app's role) to collection rows: they can be added only as
"running" and changed only while still "running". So the collector role
(which gets its grants from deploy/db/collector_role.sql) can't add or
change backup rows or rewrite a finished run. The owner isn't affected.

Prints counts only. Downgrade drops the table (and its policies) and the
column.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a7c2e4f9d1b8'
down_revision: Union[str, Sequence[str], None] = 'f8b3d6a2c4e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.
COLLECTION_JOBS = "('collection-window', 'catch-up')"


def upgrade() -> None:
    """Create job_runs, add collector_runs.job_run_id."""
    op.create_table(
        'job_runs',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('job', sa.String(length=30), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('details', sa.JSON(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'ix_job_runs_job_started_at', 'job_runs', ['job', 'started_at'], unique=False,
    )

    op.add_column('collector_runs', sa.Column('job_run_id', sa.Integer(), nullable=True))
    op.create_index(
        op.f('ix_collector_runs_job_run_id'), 'collector_runs', ['job_run_id'], unique=False,
    )

    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute('ALTER TABLE job_runs ENABLE ROW LEVEL SECURITY')
        op.execute(
            'CREATE POLICY job_runs_collection_select ON job_runs FOR SELECT '
            f'USING (job IN {COLLECTION_JOBS})'
        )
        op.execute(
            'CREATE POLICY job_runs_collection_insert ON job_runs FOR INSERT '
            f"WITH CHECK (job IN {COLLECTION_JOBS} AND status = 'running')"
        )
        op.execute(
            'CREATE POLICY job_runs_collection_update ON job_runs FOR UPDATE '
            f"USING (job IN {COLLECTION_JOBS} AND status = 'running') "
            f'WITH CHECK (job IN {COLLECTION_JOBS})'
        )

    # Counts only.
    collector_runs = bind.execute(sa.text('SELECT count(*) FROM collector_runs')).scalar()
    print(
        'job_runs: created (0 rows'
        + (', row-level security on' if bind.dialect.name == 'postgresql' else '')
        + f'); collector_runs: job_run_id added, {collector_runs} existing rows left NULL'
    )


def downgrade() -> None:
    """Drop job_runs and collector_runs.job_run_id."""
    op.drop_index(op.f('ix_collector_runs_job_run_id'), table_name='collector_runs')
    op.drop_column('collector_runs', 'job_run_id')
    op.drop_index('ix_job_runs_job_started_at', table_name='job_runs')
    op.drop_table('job_runs')
