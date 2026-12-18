"""client_item_times: time per client + CVE instead of per advisory + client

Revision ID: f2c8d4a6b9e1
Revises: e5a1c9d3f7b2
Create Date: 2026-10-22 22:00:00.000000

The time spent is now recorded per client + CVE, the unit of the client
status (a CVE in several advisories is asked for once; each advisory's
total includes it). Advisory work rows (client_id NULL) stay as they are.

- cve_id (FK cves, CASCADE) added; advisory_id now NULL on client rows
- unique (client_id, cve_id) instead of (advisory_id, client_id)
- check: a client row has client_id + cve_id, no advisory_id, 1 to 5999
  minutes; an advisory-work row has advisory_id only, 0 to 5999

Per advisory + client times can't be split into CVEs, so the migration
stops (nothing changed) if any exist; none were recorded in production.
Advisory work is kept. Prints counts only. Downgrade: the same, back
(stops if any per client + CVE time exists).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f2c8d4a6b9e1'
down_revision: Union[str, Sequence[str], None] = 'e5a1c9d3f7b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _client_rows() -> int:
    return op.get_bind().execute(sa.text(
        'SELECT count(*) FROM client_item_times WHERE client_id IS NOT NULL'
    )).scalar()


def upgrade() -> None:
    client_rows = _client_rows()
    if client_rows:
        raise RuntimeError(
            f'client_item_times has {client_rows} per advisory + client time(s): they can\'t be '
            'split into CVEs. Nothing changed. Remove them first (after a backup) if they are test data.'
        )
    with op.batch_alter_table('client_item_times') as batch:
        batch.drop_constraint('uq_client_item_times_advisory_client', type_='unique')
        batch.drop_constraint('ck_client_item_times_minutes', type_='check')
        batch.alter_column('advisory_id', existing_type=sa.Integer(), nullable=True)
        batch.add_column(sa.Column('cve_id', sa.Integer(), nullable=True))
        batch.create_foreign_key('fk_client_item_times_cve_id', 'cves', ['cve_id'], ['id'], ondelete='CASCADE')
        batch.create_index(batch.f('ix_client_item_times_cve_id'), ['cve_id'])
        batch.create_unique_constraint('uq_client_item_times_client_cve', ['client_id', 'cve_id'])
        batch.create_check_constraint(
            'ck_client_item_times_kind',
            '(client_id IS NOT NULL AND cve_id IS NOT NULL AND advisory_id IS NULL'
            ' AND minutes BETWEEN 1 AND 5999)'
            ' OR (client_id IS NULL AND cve_id IS NULL AND advisory_id IS NOT NULL'
            ' AND minutes BETWEEN 0 AND 5999)',
        )
    work = op.get_bind().execute(sa.text('SELECT count(*) FROM client_item_times')).scalar()
    print(f'client_item_times: per client + CVE now; 0 client times, {work} advisory work rows kept')


def downgrade() -> None:
    client_rows = _client_rows()
    if client_rows:
        raise RuntimeError(
            f'client_item_times has {client_rows} per client + CVE time(s): they can\'t be turned '
            'back into per advisory + client times. Nothing changed.'
        )
    with op.batch_alter_table('client_item_times') as batch:
        batch.drop_constraint('ck_client_item_times_kind', type_='check')
        batch.drop_constraint('uq_client_item_times_client_cve', type_='unique')
        batch.drop_index(batch.f('ix_client_item_times_cve_id'))
        batch.drop_constraint('fk_client_item_times_cve_id', type_='foreignkey')
        batch.drop_column('cve_id')
        batch.alter_column('advisory_id', existing_type=sa.Integer(), nullable=False)
        batch.create_unique_constraint('uq_client_item_times_advisory_client', ['advisory_id', 'client_id'])
        batch.create_check_constraint(
            'ck_client_item_times_minutes',
            'minutes BETWEEN 1 AND 5999 OR (client_id IS NULL AND minutes = 0)',
        )
    work = op.get_bind().execute(sa.text('SELECT count(*) FROM client_item_times')).scalar()
    print(f'client_item_times: back to per advisory + client; {work} advisory work rows kept')
