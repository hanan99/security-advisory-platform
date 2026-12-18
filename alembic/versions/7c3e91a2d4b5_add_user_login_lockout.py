"""add user login lockout

Revision ID: 7c3e91a2d4b5
Revises: 32abe5792d01
Create Date: 2026-09-30 13:00:00.000000

Adds the per-user counters for F7 (lock an account for 15 minutes after
7 wrong passwords). Existing users start unlocked with 0 failed attempts
(server_default), so no data migration is needed.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '7c3e91a2d4b5'
down_revision: Union[str, Sequence[str], None] = '32abe5792d01'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        'users',
        sa.Column(
            'failed_login_attempts',
            sa.Integer(),
            server_default='0',
            nullable=False,
        ),
    )
    op.add_column(
        'users',
        sa.Column(
            'locked_until',
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('users', 'locked_until')
    op.drop_column('users', 'failed_login_attempts')
