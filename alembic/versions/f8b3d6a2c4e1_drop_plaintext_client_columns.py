"""client data encryption, step 3 of 3: drop the plain-text columns

Revision ID: f8b3d6a2c4e1
Revises: e5c1a9d3b7f2
Create Date: 2026-10-08 18:10:00.000000

Run only after step 2 (encrypt_client_data.py encrypt, then check) and a
fresh backup. Before dropping anything it checks, with counts only, that
every row holding a plain value also holds its encrypted value; if not,
it stops and changes nothing. Then it drops the plain columns and their
indexes, and makes the encrypted name columns NOT NULL.

Downgrade re-adds the plain columns, empty (and nullable); fill them
again with "encrypt_client_data.py restore-plaintext" (needs the key).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f8b3d6a2c4e1'
down_revision: Union[str, Sequence[str], None] = 'e5c1a9d3b7f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen copy of the column list and types at the time of this migration.
PLAIN_COLUMNS = {
    'clients': {
        'name': sa.String(200),
        'contract_number': sa.String(100),
        'annual_contract_fee': sa.Numeric(12, 2),
        'contract_type': sa.String(100),
        'contact_name': sa.String(200),
        'contact_email': sa.String(320),
        'contact_phone': sa.String(100),
        'notes': sa.Text(),
    },
    'client_contacts': {
        'name': sa.String(200),
        'email': sa.String(320),
        'phone': sa.String(100),
    },
    'client_vendors': {
        'remediation_notes': sa.Text(),
        'sla_remediation': sa.Text(),
    },
}


def upgrade() -> None:
    """Drop the plain-text client columns (refuses if anything isn't encrypted)."""
    bind = op.get_bind()

    missing = 0
    for table, columns in PLAIN_COLUMNS.items():
        for column in columns:
            count = bind.execute(sa.text(
                f'SELECT count(*) FROM {table} '
                f'WHERE {column} IS NOT NULL AND {column}_enc IS NULL'
            )).scalar()
            if count:
                print(f'encryption: {table}.{column}: {count} rows not encrypted')
                missing += count
    for table in ('clients', 'client_contacts'):
        count = bind.execute(sa.text(f'SELECT count(*) FROM {table} WHERE name_enc IS NULL')).scalar()
        if count:
            print(f'encryption: {table}: {count} rows without an encrypted name')
            missing += count
    if missing:
        raise RuntimeError(
            'not dropping the plain columns: some values aren\'t encrypted yet '
            '(run encrypt_client_data.py encrypt first); nothing was changed'
        )

    op.drop_index('ix_clients_name', table_name='clients')
    op.drop_index('ix_clients_contract_number', table_name='clients')
    for table, columns in PLAIN_COLUMNS.items():
        for column in columns:
            op.drop_column(table, column)

    op.alter_column('clients', 'name_enc', existing_type=sa.Text(), nullable=False)
    op.alter_column('client_contacts', 'name_enc', existing_type=sa.Text(), nullable=False)
    print('encryption: plain-text client columns dropped')


def downgrade() -> None:
    """Re-add the plain columns, empty; restore-plaintext fills them."""
    op.alter_column('client_contacts', 'name_enc', existing_type=sa.Text(), nullable=True)
    op.alter_column('clients', 'name_enc', existing_type=sa.Text(), nullable=True)
    for table, columns in PLAIN_COLUMNS.items():
        for column, type_ in columns.items():
            op.add_column(table, sa.Column(column, type_, nullable=True))
    op.create_index('ix_clients_name', 'clients', ['name'])
    op.create_index('ix_clients_contract_number', 'clients', ['contract_number'])
    print('encryption: plain columns re-added, empty -- run encrypt_client_data.py restore-plaintext')
