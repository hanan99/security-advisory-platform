"""Not applicable marks the advisory's not-checked clients Not affected

Revision ID: d4f1a7c3e9b2
Revises: a8c4e2f6b1d9
Create Date: 2026-11-12 14:00:00.000000

- client_cve_tracking.auto_not_affected (NOT NULL, default false): the
  row was marked Not affected because an analyst set the advisory to Not
  applicable (app/services/not_applicable_clients.py), not by hand.
  Setting the advisory to another status (or undoing the bulk change)
  puts exactly these rows back to Not checked; any change to the row by
  hand clears the mark. CHECK: only on a Not affected row.

Nothing is backfilled. Prints counts only. The downgrade stops (nothing
changed) while marked rows exist, unless NA_MARKS_DROP=yes (the rows
then stay Not affected, as if set by hand).
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd4f1a7c3e9b2'
down_revision: Union[str, Sequence[str], None] = 'a8c4e2f6b1d9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CHECK = 'NOT auto_not_affected OR not_affected_at IS NOT NULL'


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.add_column(sa.Column('auto_not_affected', sa.Boolean(), server_default=sa.text('false'),
                                   nullable=False))
        batch.create_check_constraint('ck_client_cve_tracking_auto_not_affected', CHECK)

    print(
        'client_cve_tracking.auto_not_affected added '
        f"({_count('SELECT count(*) FROM client_cve_tracking')} rows, none marked)"
    )


def downgrade() -> None:
    marked = _count('SELECT count(*) FROM client_cve_tracking WHERE auto_not_affected')
    if marked and os.environ.get('NA_MARKS_DROP') != 'yes':
        raise RuntimeError(
            f'{marked} row(s) marked Not affected by a Not applicable advisory: nothing changed. '
            'Set NA_MARKS_DROP=yes to drop the mark (they stay Not affected, as if set by hand).'
        )

    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.drop_constraint('ck_client_cve_tracking_auto_not_affected', type_='check')
        batch.drop_column('auto_not_affected')

    print(f'client_cve_tracking.auto_not_affected dropped ({marked} marked rows)')
