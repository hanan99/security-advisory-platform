"""client contacts in one place: client_contacts with a primary contact

Revision ID: c9d4e7a1f5b2
Revises: b3e8f1c6d2a7
Create Date: 2026-10-09 10:00:00.000000

Contacts used to live in two places: the client's own contact_* columns
(shown in the Clients list) and the client_contacts table (shown on the
detail page). A client created with the contacts form had only the
latter, so the list showed "-".

Now client_contacts is the only source:

  1. adds client_contacts.is_primary (at most one per client, enforced by
     a partial unique index);
  2. moves each client's contact_* values into client_contacts, encrypted
     for their new row (needs the client-data keys when there is anything
     to move -- run through deploy/release/run_as_service.sh). A legacy
     contact equal to an existing contact (same name, email and phone) is
     not copied again: that contact becomes the primary one. Otherwise
     the moved contact becomes the primary one, as it's what the Clients
     list showed;
  3. clients without a primary contact get their first contact (lowest
     id) as primary;
  4. checks, with counts only, that every client that had a legacy
     contact now has a primary contact -- else stops, changing nothing;
  5. drops clients.contact_name_enc, contact_email_enc, contact_phone_enc.

Prints counts only, never a value. One transaction: all or nothing.

Downgrade re-adds the three columns and fills them from each client's
primary contact (needs the keys), then drops is_primary. Contacts moved
by the upgrade stay in client_contacts.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.services.client_crypto import decrypt, encrypt


# revision identifiers, used by Alembic.
revision: str = 'c9d4e7a1f5b2'
down_revision: Union[str, Sequence[str], None] = 'b3e8f1c6d2a7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


LEGACY = (
    # clients column -> client_contacts column
    ('contact_name', 'name'),
    ('contact_email', 'email'),
    ('contact_phone', 'phone'),
)

# name_enc is NOT NULL: a legacy contact with only an email or phone.
NO_NAME = 'Primary contact'

PRIMARY_INDEX = 'uq_client_contacts_one_primary'


def _next_contact_id(bind) -> int:
    if bind.dialect.name == 'postgresql':
        return bind.execute(sa.text(
            "SELECT nextval(pg_get_serial_sequence('client_contacts', 'id'))"
        )).scalar_one()
    return bind.execute(sa.text('SELECT COALESCE(MAX(id), 0) + 1 FROM client_contacts')).scalar_one()


def _same(value: str | None) -> str:
    return (value or '').strip().casefold()


def upgrade() -> None:
    """Move the legacy contact_* values into client_contacts and drop them."""
    bind = op.get_bind()

    op.add_column('client_contacts', sa.Column(
        'is_primary', sa.Boolean(), nullable=False, server_default=sa.false(),
    ))

    legacy_rows = bind.execute(sa.text(
        'SELECT id, contact_name_enc, contact_email_enc, contact_phone_enc FROM clients '
        'WHERE contact_name_enc IS NOT NULL OR contact_email_enc IS NOT NULL '
        'OR contact_phone_enc IS NOT NULL ORDER BY id'
    )).all()

    moved = matched = unnamed = empty = 0
    for row in legacy_rows:
        client_id = row.id
        legacy = {
            target: decrypt(
                getattr(row, f'{source}_enc'),
                table='clients', column=source, row=str(client_id),
            )
            for source, target in LEGACY
        }
        legacy = {key: (value.strip() or None) if value else None for key, value in legacy.items()}
        if not any(legacy.values()):
            empty += 1
            continue

        existing = bind.execute(sa.text(
            'SELECT id, name_enc, email_enc, phone_enc FROM client_contacts '
            'WHERE client_id = :c ORDER BY id'
        ), {'c': client_id}).all()
        same_id = None
        for contact in existing:
            values = {
                column: decrypt(
                    getattr(contact, f'{column}_enc'),
                    table='client_contacts', column=column, row=str(contact.id),
                )
                for column in ('name', 'email', 'phone')
            }
            if all(_same(values[key]) == _same(legacy[key]) for key in legacy):
                same_id = contact.id
                break

        if same_id is not None:
            matched += 1
        else:
            if not legacy['name']:
                legacy['name'] = NO_NAME
                unnamed += 1
            same_id = _next_contact_id(bind)
            bind.execute(sa.text(
                'INSERT INTO client_contacts (id, client_id, name_enc, email_enc, phone_enc, '
                'is_primary, created_at, updated_at) '
                'VALUES (:id, :c, :name, :email, :phone, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)'
            ), {
                'id': same_id,
                'c': client_id,
                **{
                    column: encrypt(
                        legacy[column], table='client_contacts', column=column, row=str(same_id),
                    )
                    for column in ('name', 'email', 'phone')
                },
            })
            moved += 1

        bind.execute(sa.text(
            'UPDATE client_contacts SET is_primary = true WHERE id = :id'
        ), {'id': same_id})

    # Every other client with contacts: the first one is primary.
    first_primary = bind.execute(sa.text(
        'UPDATE client_contacts SET is_primary = true WHERE id IN ('
        '  SELECT MIN(id) FROM client_contacts GROUP BY client_id'
        '  HAVING SUM(CASE WHEN is_primary THEN 1 ELSE 0 END) = 0'
        ')'
    )).rowcount

    # Every client with any contact (moved or not) has exactly one primary.
    without_primary = bind.execute(sa.text(
        'SELECT count(*) FROM (SELECT client_id FROM client_contacts GROUP BY client_id '
        'HAVING SUM(CASE WHEN is_primary THEN 1 ELSE 0 END) <> 1) AS wrong'
    )).scalar_one()
    if without_primary or moved + matched + empty != len(legacy_rows):
        raise RuntimeError(
            f'contacts: {without_primary} clients don\'t have exactly one primary contact '
            'after the move; nothing was changed'
        )

    op.create_index(
        PRIMARY_INDEX, 'client_contacts', ['client_id'], unique=True,
        postgresql_where=sa.text('is_primary'),
        sqlite_where=sa.text('is_primary'),
    )
    with op.batch_alter_table('clients') as batch:
        for source, _ in LEGACY:
            batch.drop_column(f'{source}_enc')

    print(
        f'contacts: {len(legacy_rows)} clients had legacy contact fields: '
        f'{moved} moved to client_contacts ({unnamed} without a name, named "{NO_NAME}"), '
        f'{matched} already there, {empty} blank; {first_primary} other clients got their first contact as primary'
    )


def downgrade() -> None:
    """Re-add the contact_* columns, filled from the primary contact."""
    bind = op.get_bind()

    with op.batch_alter_table('clients') as batch:
        for source, _ in LEGACY:
            batch.add_column(sa.Column(f'{source}_enc', sa.Text(), nullable=True))

    primaries = bind.execute(sa.text(
        'SELECT id, client_id, name_enc, email_enc, phone_enc FROM client_contacts '
        'WHERE is_primary ORDER BY client_id'
    )).all()
    for contact in primaries:
        values = {}
        for source, column in LEGACY:
            plain = decrypt(
                getattr(contact, f'{column}_enc'),
                table='client_contacts', column=column, row=str(contact.id),
            )
            values[source] = encrypt(
                plain, table='clients', column=source, row=str(contact.client_id),
            )
        bind.execute(sa.text(
            'UPDATE clients SET contact_name_enc = :contact_name, '
            'contact_email_enc = :contact_email, contact_phone_enc = :contact_phone '
            'WHERE id = :c'
        ), {**values, 'c': contact.client_id})

    op.drop_index(PRIMARY_INDEX, table_name='client_contacts')
    op.drop_column('client_contacts', 'is_primary')
    print(f'contacts: {len(primaries)} clients got their contact_* fields back from the primary contact')
