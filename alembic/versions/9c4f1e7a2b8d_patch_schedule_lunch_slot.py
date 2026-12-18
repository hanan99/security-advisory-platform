"""patch scheduling (trial): Lunch break slot 12:30-14:00

Revision ID: 9c4f1e7a2b8d
Revises: b5e1d8a3c7f2
Create Date: 2026-11-17 10:00:00.000000

A fifth slot, 12:30-14:00 "Lunch break", between 10:30-12:30 and
14:00-16:00 (app/services/patch_schedule.SLOTS). It gets the next free
bit, 16, so patch_schedules.slots' CHECK goes from 1..15 to 1..31.
Existing rows don't change; "whole day" stays the four 2-hour slots
(15). The history trigger copies the value as it is: no change there.

Prints counts only. The downgrade stops (nothing changed) while planned
dates use the lunch slot.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '9c4f1e7a2b8d'
down_revision: Union[str, Sequence[str], None] = 'b5e1d8a3c7f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CONSTRAINT = 'ck_patch_schedules_slots'
WITH_LUNCH = 'slots IS NULL OR (slots >= 1 AND slots <= 31)'
WITHOUT_LUNCH = 'slots IS NULL OR (slots >= 1 AND slots <= 15)'


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def _check(sql: str) -> None:
    with op.batch_alter_table('patch_schedules') as batch:
        batch.drop_constraint(CONSTRAINT, type_='check')
        batch.create_check_constraint(CONSTRAINT, sql)


def upgrade() -> None:
    _check(WITH_LUNCH)
    print('patch_schedules: Lunch break slot allowed '
          f"({_count('SELECT count(*) FROM patch_schedules')} existing planned dates unchanged)")


def downgrade() -> None:
    lunch = _count('SELECT count(*) FROM patch_schedules WHERE slots >= 16')
    if lunch:
        raise RuntimeError(
            f'{lunch} planned date(s) use the Lunch break slot: nothing changed. '
            'Change them to other slots first.'
        )
    _check(WITHOUT_LUNCH)
    print('patch_schedules: Lunch break slot no longer allowed (0 planned dates used it)')
