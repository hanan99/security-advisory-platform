"""bulk workflow status change: Completed allowed

Revision ID: b5e1d8a3c7f2
Revises: e7b2c9d4f6a1
Create Date: 2026-11-13 14:00:00.000000

The Advisories page's bulk "Set workflow status…" now offers Completed,
like the advisory page's dropdown (app/services/advisory_bulk_status.py).
advisory_bulk_actions.target_status gets 'COMPLETED' in its CHECK
constraint; the items table has none. Prints counts only. The downgrade
stops (nothing changed) while Completed bulk actions exist.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b5e1d8a3c7f2'
down_revision: Union[str, Sequence[str], None] = 'e7b2c9d4f6a1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CONSTRAINT = 'ck_advisory_bulk_actions_status'
WITH_COMPLETED = "target_status IN ('NEW', 'REVIEWING', 'APPLICABLE', 'NOT_APPLICABLE', 'COMPLETED', 'UNDO')"
WITHOUT_COMPLETED = "target_status IN ('NEW', 'REVIEWING', 'APPLICABLE', 'NOT_APPLICABLE', 'UNDO')"


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    op.drop_constraint(CONSTRAINT, 'advisory_bulk_actions', type_='check')
    op.create_check_constraint(CONSTRAINT, 'advisory_bulk_actions', WITH_COMPLETED)
    print(f"bulk actions may set Completed ({_count('SELECT count(*) FROM advisory_bulk_actions')} existing actions)")


def downgrade() -> None:
    completed = _count("SELECT count(*) FROM advisory_bulk_actions WHERE target_status = 'COMPLETED'")
    if completed:
        raise RuntimeError(
            f'{completed} bulk action(s) set Completed: nothing changed. They must go first '
            '(the status changes themselves and their history stay).'
        )
    op.drop_constraint(CONSTRAINT, 'advisory_bulk_actions', type_='check')
    op.create_check_constraint(CONSTRAINT, 'advisory_bulk_actions', WITHOUT_COMPLETED)
    print('bulk actions may no longer set Completed (0 such actions)')
