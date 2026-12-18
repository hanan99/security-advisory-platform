"""saved searches are personal: owner_id, names unique per owner

Revision ID: d4a7c2e9f1b3
Revises: c9d4e7a1f5b2
Create Date: 2026-10-12 10:00:00.000000

Saved searches used to be shared, with the saver's name typed into the
form (created_by). Now each belongs to a user and only that user sees it:

  1. adds saved_searches.owner_id (users.id, ON DELETE CASCADE, nullable);
  2. matches each existing saved search to the user whose username equals
     its created_by, compared the way login compares names (case-
     insensitive, surrounding and repeated spaces ignored: see
     app/services/auth.normalize_username);
  3. replaces the global unique index on name with a unique
     (owner_id, name), so two users can use the same name.

A saved search whose created_by matches no user keeps owner_id NULL: it
stays in the table but nobody sees it, until it's decided what to do
with those (deploy/db/saved_search_owner_counts.sql counts them).

Prints counts only, never a name. One transaction: all or nothing.

Downgrade drops owner_id and restores the global unique name index; it
stops, changing nothing, if two saved searches now share a name.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd4a7c2e9f1b3'
down_revision: Union[str, Sequence[str], None] = 'c9d4e7a1f5b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


OWNER_INDEX = 'ix_saved_searches_owner_id'
OWNER_FK = 'fk_saved_searches_owner_id_users'
NAME_INDEX = 'ix_saved_searches_name'
OWNER_NAME_UNIQUE = 'uq_saved_searches_owner_name'

users = sa.table(
    'users',
    sa.column('id', sa.Integer),
    sa.column('username', sa.String),
)

saved_searches = sa.table(
    'saved_searches',
    sa.column('id', sa.Integer),
    sa.column('name', sa.String),
    sa.column('created_by', sa.String),
    sa.column('owner_id', sa.Integer),
)


def _match_key(name: str | None) -> str:
    # As app.services.auth.normalize_username, compared lower-case like
    # the login does. Kept here so the migration doesn't change if that
    # function does.
    return ' '.join((name or '').split()).lower()


def upgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table('saved_searches') as batch:
        batch.add_column(sa.Column('owner_id', sa.Integer(), nullable=True))
        batch.create_foreign_key(
            OWNER_FK, 'users', ['owner_id'], ['id'], ondelete='CASCADE',
        )
        batch.create_index(OWNER_INDEX, ['owner_id'])

    user_ids = {
        _match_key(username): user_id
        for user_id, username in bind.execute(sa.select(users.c.id, users.c.username))
    }

    total = matched = 0
    for row_id, created_by in bind.execute(
        sa.select(saved_searches.c.id, saved_searches.c.created_by)
    ).all():
        total += 1
        owner_id = user_ids.get(_match_key(created_by))
        if owner_id is None:
            continue
        bind.execute(
            saved_searches.update()
            .where(saved_searches.c.id == row_id)
            .values(owner_id=owner_id)
        )
        matched += 1

    print(
        f'saved searches: {total} total, {matched} matched to a user, '
        f'{total - matched} unmatched (owner_id NULL, visible to nobody)'
    )

    with op.batch_alter_table('saved_searches') as batch:
        batch.drop_index(NAME_INDEX)
        batch.create_index(NAME_INDEX, ['name'], unique=False)
        batch.create_unique_constraint(OWNER_NAME_UNIQUE, ['owner_id', 'name'])


def downgrade() -> None:
    bind = op.get_bind()

    shared = bind.execute(
        sa.select(sa.func.count()).select_from(
            sa.select(saved_searches.c.name)
            .group_by(saved_searches.c.name)
            .having(sa.func.count() > 1)
            .subquery()
        )
    ).scalar()
    if shared:
        raise RuntimeError(
            f'{shared} saved search name(s) are used by more than one user; '
            'the old schema needs names unique across everyone. Rename or '
            'delete those first. Nothing was changed.'
        )

    with op.batch_alter_table('saved_searches') as batch:
        batch.drop_constraint(OWNER_NAME_UNIQUE, type_='unique')
        batch.drop_index(NAME_INDEX)
        batch.create_index(NAME_INDEX, ['name'], unique=True)
        batch.drop_index(OWNER_INDEX)
        batch.drop_constraint(OWNER_FK, type_='foreignkey')
        batch.drop_column('owner_id')
