"""client_contacts: name optional (email-only or phone-only contacts)

Revision ID: a6f3c8e2d9b5
Revises: d4a8c2f6e1b3
Create Date: 2026-10-22 10:00:00.000000

A contact needs at least one of name, email or phone, not a name:
client_contacts.name_enc becomes nullable, and a check constraint keeps
fully empty rows out. Encryption is unchanged (an absent value stays
NULL). Existing rows all have a name, so nothing is rewritten; primary
flags are left as they are.

Downgrade gives nameless contacts the encrypted placeholder name
"Contact" (so the NOT NULL can come back) and drops the check. Prints
counts only.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.services.client_crypto import encrypt


# revision identifiers, used by Alembic.
revision: str = 'a6f3c8e2d9b5'
down_revision: Union[str, Sequence[str], None] = 'd4a8c2f6e1b3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CHECK = 'ck_client_contacts_not_empty'
NO_NAME = 'Contact'


def upgrade() -> None:
    op.alter_column('client_contacts', 'name_enc', existing_type=sa.Text(), nullable=True)
    op.create_check_constraint(
        CHECK, 'client_contacts',
        'name_enc IS NOT NULL OR email_enc IS NOT NULL OR phone_enc IS NOT NULL',
    )

    # Counts only.
    contacts = op.get_bind().execute(sa.text('SELECT count(*) FROM client_contacts')).scalar()
    print(f'client_contacts: name optional, {contacts} existing rows unchanged')


def downgrade() -> None:
    bind = op.get_bind()
    ids = bind.execute(sa.text('SELECT id FROM client_contacts WHERE name_enc IS NULL')).scalars().all()
    for contact_id in ids:
        bind.execute(sa.text('UPDATE client_contacts SET name_enc = :name WHERE id = :id'), {
            'id': contact_id,
            'name': encrypt(NO_NAME, table='client_contacts', column='name', row=str(contact_id)),
        })
    op.drop_constraint(CHECK, 'client_contacts', type_='check')
    op.alter_column('client_contacts', 'name_enc', existing_type=sa.Text(), nullable=False)
    print(f'client_contacts: {len(ids)} contacts without a name got the placeholder name')
