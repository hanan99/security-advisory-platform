"""users: role ("cve" or "delivery")

Revision ID: d6a2f8c4e1b9
Revises: a4d9e2c7b1f3
Create Date: 2026-10-14 09:00:00.000000

Every existing user becomes "cve" (the server default), so they keep
doing everything they do today. "delivery" users are read-only
(app/services/roles.py). Prints counts per role only.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd6a2f8c4e1b9'
down_revision: Union[str, Sequence[str], None] = 'a4d9e2c7b1f3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('users') as batch:
        batch.add_column(
            sa.Column('role', sa.String(length=20), server_default='cve', nullable=False)
        )
        batch.create_check_constraint('ck_users_role', "role IN ('cve', 'delivery')")

    counts = op.get_bind().execute(
        sa.text('SELECT role, count(*) FROM users GROUP BY role ORDER BY role')
    ).all()
    print('users by role:', ', '.join(f'{role}={n}' for role, n in counts) or 'none')


def downgrade() -> None:
    with op.batch_alter_table('users') as batch:
        batch.drop_constraint('ck_users_role', type_='check')
        batch.drop_column('role')
