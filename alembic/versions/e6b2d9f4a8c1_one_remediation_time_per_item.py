"""One remediation time per client + advisory (not per CVE)

Revision ID: e6b2d9f4a8c1
Revises: d2a7f4c9e1b6
Create Date: 2026-11-19 18:00:00.000000

client_item_times client rows become one per client + advisory
(app/services/item_time.py): for each client + advisory the per-CVE
times are ADDED UP into one row (cve_id NULL); recorded_at / recorded_by
= the latest of them. Nothing is lost: the sum of all client minutes is
checked before and after (any difference stops the migration, nothing
changed). Advisory work rows (client_id NULL) don't change.

- The original per-CVE rows are copied, unchanged, into
  client_item_times_per_cve_backup (same columns; ids and minutes only,
  no free text; client work data: the collector role gets no grant,
  deploy/db/collector_role.sql revokes everything not listed). Dropped by
  the downgrade, or by a later cleanup once the result is confirmed.
- The workflow-history trigger is off while rows are merged (PostgreSQL),
  so the conversion writes no "time" history rows dated today (they
  would count as work in "Date of the work" reports). The existing
  history rows stay as they are.
- Constraints: unique (client_id, advisory_id) WHERE client_id IS NOT
  NULL instead of unique (client_id, advisory_id, cve_id); client rows
  have cve_id NULL and 1..59999 minutes (a sum can be over 99h 59m; the
  app still takes at most 99h 59m per entry).

Prints counts only (items, rows merged, sums over 99h 59m, items whose
times were recorded on different days).

Downgrade: an item whose merged row is unchanged (same minutes and date)
gets its original per-CVE rows back from the backup; an item time
entered or changed after the upgrade goes on the item's first CVE (by
CVE id; deleted if the advisory has no CVE, counted). Refused, nothing
changed, if such a time is over 99h 59m (it wouldn't fit one CVE).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e6b2d9f4a8c1'
down_revision: Union[str, Sequence[str], None] = 'd2a7f4c9e1b6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = 'client_item_times'
BACKUP = 'client_item_times_per_cve_backup'
TRIGGER = 'trg_client_item_times_workflow_history'
COLUMNS = 'advisory_id, client_id, cve_id, minutes, recorded_by_id, recorded_by_name, recorded_at'
OLD_ENTRY_MAX = 5999

NEW_CHECK = (
    '(client_id IS NOT NULL AND cve_id IS NULL AND advisory_id IS NOT NULL AND minutes BETWEEN 1 AND 59999)'
    ' OR (client_id IS NULL AND cve_id IS NULL AND advisory_id IS NOT NULL AND minutes BETWEEN 0 AND 5999)'
)
OLD_CHECK = (
    '(client_id IS NOT NULL AND cve_id IS NOT NULL AND advisory_id IS NOT NULL AND minutes BETWEEN 1 AND 5999)'
    ' OR (client_id IS NULL AND cve_id IS NULL AND advisory_id IS NOT NULL AND minutes BETWEEN 0 AND 5999)'
)

PER_CVE = f'FROM {TABLE} WHERE client_id IS NOT NULL AND cve_id IS NOT NULL'
CLIENT_SUM = f'SELECT COALESCE(SUM(minutes), 0) FROM {TABLE} WHERE client_id IS NOT NULL'

MERGE = f"""
INSERT INTO {TABLE} ({COLUMNS})
SELECT t.advisory_id, t.client_id, NULL, s.total, t.recorded_by_id, t.recorded_by_name, t.recorded_at
FROM {TABLE} t
JOIN (SELECT client_id, advisory_id, SUM(minutes) AS total {PER_CVE} GROUP BY client_id, advisory_id) s
  ON s.client_id = t.client_id AND s.advisory_id = t.advisory_id
WHERE t.cve_id IS NOT NULL AND t.id = (
    SELECT o.id FROM {TABLE} o
    WHERE o.client_id = t.client_id AND o.advisory_id = t.advisory_id AND o.cve_id IS NOT NULL
    ORDER BY o.recorded_at DESC, o.id DESC LIMIT 1
)
"""

# Item rows still exactly as the upgrade made them: same minutes and date
# as their backup rows (they get those rows back on downgrade).
UNCHANGED = f"""
r.client_id IS NOT NULL AND r.cve_id IS NULL AND EXISTS (
    SELECT 1 FROM {BACKUP} b WHERE b.client_id = r.client_id AND b.advisory_id = r.advisory_id
) AND r.minutes = (
    SELECT SUM(b.minutes) FROM {BACKUP} b WHERE b.client_id = r.client_id AND b.advisory_id = r.advisory_id
) AND r.recorded_at = (
    SELECT MAX(b.recorded_at) FROM {BACKUP} b WHERE b.client_id = r.client_id AND b.advisory_id = r.advisory_id
)
"""
FIRST_CVE = f"""
(SELECT ac.cve_id FROM advisory_cves ac JOIN cves c ON c.id = ac.cve_id
 WHERE ac.advisory_id = {TABLE}.advisory_id ORDER BY c.cve_id LIMIT 1)
"""


def _scalar(sql: str):
    return op.get_bind().execute(sa.text(sql)).scalar()


def _trigger(postgres: bool, action: str) -> None:
    if postgres:
        op.execute(f'ALTER TABLE {TABLE} {action} TRIGGER {TRIGGER}')


def upgrade() -> None:
    bind = op.get_bind()
    postgres = bind.dialect.name == 'postgresql'

    op.create_table(
        BACKUP,
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column('advisory_id', sa.Integer(), nullable=True),
        sa.Column('client_id', sa.Integer(), nullable=True),
        sa.Column('cve_id', sa.Integer(), nullable=True),
        sa.Column('minutes', sa.Integer(), nullable=False),
        sa.Column('recorded_by_id', sa.Integer(), nullable=True),
        sa.Column('recorded_by_name', sa.String(length=200), nullable=False),
        sa.Column('recorded_at', sa.DateTime(timezone=True), nullable=False),
    )
    if postgres:
        # Belt and braces: a default privilege must not give the collector
        # role the backup (client time data; collector_role.sql revokes it too).
        op.execute(
            "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'security_monitor_collector') THEN "
            f'REVOKE ALL ON {BACKUP} FROM security_monitor_collector; END IF; END $$'
        )
    op.execute(f'INSERT INTO {BACKUP} (id, {COLUMNS}) SELECT id, {COLUMNS} {PER_CVE}')

    before = _scalar(CLIENT_SUM)
    rows = _scalar(f'SELECT count(*) {PER_CVE}')
    items = _scalar(f'SELECT count(*) FROM (SELECT 1 {PER_CVE} GROUP BY client_id, advisory_id) g')
    over = _scalar(f'SELECT count(*) FROM (SELECT 1 {PER_CVE} GROUP BY client_id, advisory_id '
                   f'HAVING SUM(minutes) > {OLD_ENTRY_MAX}) g')
    day = "(recorded_at AT TIME ZONE 'Europe/Rome')::date" if postgres else 'date(recorded_at)'
    mixed = _scalar(f'SELECT count(*) FROM (SELECT 1 {PER_CVE} GROUP BY client_id, advisory_id '
                    f'HAVING COUNT(DISTINCT {day}) > 1) g')

    with op.batch_alter_table(TABLE) as batch:
        batch.drop_constraint('uq_client_item_times_client_advisory_cve', type_='unique')
        batch.drop_constraint('ck_client_item_times_kind', type_='check')

    _trigger(postgres, 'DISABLE')
    op.execute(MERGE)
    op.execute(f'DELETE {PER_CVE}')
    _trigger(postgres, 'ENABLE')

    op.create_index('uq_client_item_times_client_advisory', TABLE, ['client_id', 'advisory_id'], unique=True,
                    postgresql_where=sa.text('client_id IS NOT NULL'),
                    sqlite_where=sa.text('client_id IS NOT NULL'))
    with op.batch_alter_table(TABLE) as batch:
        batch.create_check_constraint('ck_client_item_times_kind', NEW_CHECK)

    after = _scalar(CLIENT_SUM)
    if after != before:
        raise RuntimeError(f'Client time total changed ({before} -> {after} minutes); nothing changed.')
    print(f'{TABLE}: {rows} per-CVE times -> {items} item times (sum of minutes unchanged); '
          f'{over} item(s) over 99h 59m; {mixed} item(s) with times recorded on different days '
          f'(they count on the latest); originals kept in {BACKUP}')


def downgrade() -> None:
    bind = op.get_bind()
    postgres = bind.dialect.name == 'postgresql'

    unchanged = [tuple(r) for r in bind.execute(sa.text(
        f'SELECT r.id, r.client_id, r.advisory_id FROM {TABLE} r WHERE {UNCHANGED}')).all()]
    unchanged_ids = {r[0] for r in unchanged}
    others = [tuple(r) for r in bind.execute(sa.text(
        f'SELECT r.id, r.minutes FROM {TABLE} r WHERE r.client_id IS NOT NULL AND r.cve_id IS NULL')).all()
        if r[0] not in unchanged_ids]
    too_big = sum(1 for _, minutes in others if minutes > OLD_ENTRY_MAX)
    if too_big:
        raise RuntimeError(f'{too_big} item time(s) entered after the upgrade are over 99h 59m and would not fit '
                           'one CVE; nothing changed.')

    op.drop_index('uq_client_item_times_client_advisory', table_name=TABLE)
    with op.batch_alter_table(TABLE) as batch:
        batch.drop_constraint('ck_client_item_times_kind', type_='check')

    _trigger(postgres, 'DISABLE')
    for row_id, client_id, advisory_id in unchanged:
        bind.execute(sa.text(f'DELETE FROM {TABLE} WHERE id = :id'), {'id': row_id})
        bind.execute(sa.text(
            f'INSERT INTO {TABLE} ({COLUMNS}) SELECT {COLUMNS} FROM {BACKUP} '
            'WHERE client_id = :client AND advisory_id = :advisory'), {'client': client_id, 'advisory': advisory_id})
    no_cve = _scalar(f'SELECT count(*) FROM {TABLE} WHERE client_id IS NOT NULL AND cve_id IS NULL '
                     f'AND {FIRST_CVE} IS NULL')
    op.execute(f'DELETE FROM {TABLE} WHERE client_id IS NOT NULL AND cve_id IS NULL AND {FIRST_CVE} IS NULL')
    op.execute(f'UPDATE {TABLE} SET cve_id = {FIRST_CVE} WHERE client_id IS NOT NULL AND cve_id IS NULL')
    _trigger(postgres, 'ENABLE')

    with op.batch_alter_table(TABLE) as batch:
        batch.create_unique_constraint('uq_client_item_times_client_advisory_cve',
                                       ['client_id', 'advisory_id', 'cve_id'])
        batch.create_check_constraint('ck_client_item_times_kind', OLD_CHECK)
    op.drop_table(BACKUP)
    print(f'{TABLE}: {len(unchanged)} item time(s) back to their per-CVE times, {len(others)} put on the '
          f"item's first CVE, {no_cve} removed (advisory without CVEs)")
