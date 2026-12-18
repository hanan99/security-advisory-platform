"""client data encryption, step 1 of 3: add the encrypted columns

Revision ID: e5c1a9d3b7f2
Revises: d4a7b2e9c1f3
Create Date: 2026-10-08 18:00:00.000000

Field-level encryption of sensitive client data (app/services/
client_crypto.py), in three separate steps:

  1. this migration: adds the *_enc columns and the contract-number blind
     index, and makes the plain name columns nullable (the new code no
     longer writes the plain columns). Needs no key.
  2. app/scripts/encrypt_client_data.py encrypt -- run as the service
     with the keys: encrypts the existing rows into the new columns.
  3. migration f8b3d6a2c4e1: drops the plain-text columns (after a
     backup).

Downgrade drops the new columns again. Rows written by the new code have
no plain values: run "encrypt_client_data.py restore-plaintext" first, or
the downgrade stops at the NOT NULL of the plain name columns.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e5c1a9d3b7f2'
down_revision: Union[str, Sequence[str], None] = 'd4a7b2e9c1f3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


ENCRYPTED_COLUMNS = {
    'clients': (
        'name', 'contract_number', 'annual_contract_fee', 'contract_type',
        'contact_name', 'contact_email', 'contact_phone', 'notes',
    ),
    'client_contacts': ('name', 'email', 'phone'),
    'client_vendors': ('remediation_notes', 'sla_remediation'),
}


def upgrade() -> None:
    """Add the encrypted columns."""
    for table, columns in ENCRYPTED_COLUMNS.items():
        for column in columns:
            op.add_column(table, sa.Column(f'{column}_enc', sa.Text(), nullable=True))

    op.add_column('clients', sa.Column('contract_number_bidx', sa.String(64), nullable=True))
    op.create_unique_constraint('uq_clients_contract_number_bidx', 'clients', ['contract_number_bidx'])

    # The new code writes only the encrypted columns.
    op.alter_column('clients', 'name', existing_type=sa.String(200), nullable=True)
    op.alter_column('client_contacts', 'name', existing_type=sa.String(200), nullable=True)


def downgrade() -> None:
    """Drop the encrypted columns (plain values must be restored first)."""
    op.alter_column('client_contacts', 'name', existing_type=sa.String(200), nullable=False)
    op.alter_column('clients', 'name', existing_type=sa.String(200), nullable=False)

    op.drop_constraint('uq_clients_contract_number_bidx', 'clients', type_='unique')
    op.drop_column('clients', 'contract_number_bidx')

    for table, columns in ENCRYPTED_COLUMNS.items():
        for column in columns:
            op.drop_column(table, f'{column}_enc')
