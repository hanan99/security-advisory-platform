"""users: role "control_room" (read-only, never assigned)

Revision ID: a7c3e9f1d5b2
Revises: f2c8d4a6b9e1
Create Date: 2026-10-22 16:00:00.000000

Only the CHECK on users.role changes: it also allows "control_room"
(app/services/roles.py). No row changes. Prints counts per role only.

The downgrade stops (nothing changed) while any user has the role:
change them to CVE or Delivery first (set-user-role.sh).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a7c3e9f1d5b2'
down_revision: Union[str, Sequence[str], None] = 'f2c8d4a6b9e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLES_BEFORE = "role IN ('cve', 'delivery')"
ROLES_AFTER = "role IN ('cve', 'delivery', 'control_room')"


def _print_counts() -> None:
    counts = op.get_bind().execute(
        sa.text('SELECT role, count(*) FROM users GROUP BY role ORDER BY role')
    ).all()
    print('users by role:', ', '.join(f'{role}={n}' for role, n in counts) or 'none')


def upgrade() -> None:
    with op.batch_alter_table('users') as batch:
        batch.drop_constraint('ck_users_role', type_='check')
        batch.create_check_constraint('ck_users_role', ROLES_AFTER)
    _print_counts()


def downgrade() -> None:
    control_room = op.get_bind().execute(
        sa.text("SELECT count(*) FROM users WHERE role = 'control_room'")
    ).scalar()
    if control_room:
        raise RuntimeError(
            f'{control_room} user(s) have the Control room role: change them to CVE or '
            'Delivery first (set-user-role.sh); nothing was changed'
        )
    with op.batch_alter_table('users') as batch:
        batch.drop_constraint('ck_users_role', type_='check')
        batch.create_check_constraint('ck_users_role', ROLES_BEFORE)
    _print_counts()
