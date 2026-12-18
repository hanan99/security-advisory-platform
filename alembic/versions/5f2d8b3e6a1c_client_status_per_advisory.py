"""client CVE status and time spent per client + advisory + CVE

Revision ID: 5f2d8b3e6a1c
Revises: c3f6b8d1e4a9
Create Date: 2026-10-27 14:00:00.000000

A CVE in two advisories (e.g. of two vendors the client has) now has a
status for the client in each: a change in one advisory never touches
the other.

client_cve_tracking:
- advisory_id (FK advisories, CASCADE, required); unique client +
  advisory + CVE instead of client + CVE; index (advisory_id, client_id)
- existing rows: each one goes to every advisory of the client's vendors
  that contains the CVE (the lowest advisory id keeps the row, the
  others get copies) with its status, who / when and report dates

client_item_times (client rows; advisory work rows unchanged):
- advisory_id now set on client rows too; unique client + advisory + CVE
- existing times: to the oldest of those advisories only (published,
  else collected first; then lowest id); the others get none

Stops (nothing changed) when a status or time row has no such advisory
(the client no longer has the vendor, or the CVE is in no advisory):
it couldn't be placed. app/scripts/client_cve_per_advisory_dry_run.py
shows these counts beforehand.

Triggers (PostgreSQL): workflow_history_client_cve_status now records
advisory_id (the time trigger already does). The history and report-date
triggers are off while rows are copied or moved, so the migration writes
no history and keeps the report dates as they were.

Prints counts only. Downgrade: one row per client + CVE again, keeping
the most recently changed status and the most recently recorded time;
the others are removed (counted; they stay in workflow_history and the
audit log).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '5f2d8b3e6a1c'
down_revision: Union[str, Sequence[str], None] = 'c3f6b8d1e4a9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.

# The advisories a row t (client_id, cve_id) belongs to.
_MATCH = """
    FROM advisory_cves ac
    JOIN advisories a ON a.id = ac.advisory_id
    JOIN client_vendors cv ON cv.client_id = t.client_id AND cv.vendor_id = a.vendor_id
    WHERE ac.cve_id = t.cve_id
"""
_OLDEST = f"SELECT a.id {_MATCH} ORDER BY COALESCE(a.published_at, a.created_at), a.id LIMIT 1"

STATUS_NO_ADVISORY = f"SELECT count(*) FROM client_cve_tracking t WHERE NOT EXISTS (SELECT 1 {_MATCH})"
TIME_NO_ADVISORY = (
    f"SELECT count(*) FROM client_item_times t WHERE t.client_id IS NOT NULL AND NOT EXISTS (SELECT 1 {_MATCH})"
)
TIME_SHARED = (
    f"SELECT count(*) FROM client_item_times t WHERE t.client_id IS NOT NULL AND (SELECT count(*) {_MATCH}) > 1"
)

_TRACKING_COLUMNS = (
    'client_id, advisory_id, cve_id, status, is_affected, not_affected_at, not_affected_by_id,'
    ' reviewed_at, first_reviewed_at, scheduled_at, marked_updated_at, created_at, updated_at'
)
STATUS_FIRST = f"UPDATE client_cve_tracking t SET advisory_id = (SELECT min(a.id) {_MATCH})"
STATUS_COPIES = f"""
INSERT INTO client_cve_tracking ({_TRACKING_COLUMNS})
SELECT t.client_id, a.id, t.cve_id, t.status, t.is_affected, t.not_affected_at, t.not_affected_by_id,
       t.reviewed_at, t.first_reviewed_at, t.scheduled_at, t.marked_updated_at, t.created_at, t.updated_at
  FROM client_cve_tracking t
  JOIN advisory_cves ac ON ac.cve_id = t.cve_id
  JOIN advisories a ON a.id = ac.advisory_id
  JOIN client_vendors cv ON cv.client_id = t.client_id AND cv.vendor_id = a.vendor_id
 WHERE a.id <> t.advisory_id
"""
TIME_OLDEST = f"UPDATE client_item_times t SET advisory_id = ({_OLDEST}) WHERE t.client_id IS NOT NULL"

# Downgrade: the rows that aren't the one kept per client + CVE.
STATUS_STATE = (
    "CASE WHEN is_affected THEN status WHEN not_affected_at IS NOT NULL THEN 'NOT_AFFECTED'"
    " ELSE 'NOT_CHECKED' END"
)
STATUS_NOT_KEPT = """
    FROM client_cve_tracking t WHERE EXISTS (
        SELECT 1 FROM client_cve_tracking o
        WHERE o.client_id = t.client_id AND o.cve_id = t.cve_id
          AND (o.updated_at > t.updated_at OR (o.updated_at = t.updated_at AND o.id > t.id)))
"""
STATUS_DIFFERING = f"""
SELECT count(*) FROM (
    SELECT client_id, cve_id FROM client_cve_tracking GROUP BY client_id, cve_id
    HAVING count(DISTINCT {STATUS_STATE}) > 1) x
"""
TIME_NOT_KEPT = """
    FROM client_item_times t WHERE t.client_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM client_item_times o
        WHERE o.client_id = t.client_id AND o.cve_id = t.cve_id
          AND (o.recorded_at > t.recorded_at OR (o.recorded_at = t.recorded_at AND o.id > t.id)))
"""

CLIENT_CVE_HISTORY = r"""
CREATE OR REPLACE FUNCTION public.workflow_history_client_cve_status()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old text;
    v_new text;
    v_row public.client_cve_tracking;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old := CASE WHEN OLD.is_affected THEN OLD.status
                      WHEN OLD.not_affected_at IS NOT NULL THEN 'NOT_AFFECTED'
                      ELSE 'NOT_CHECKED' END;
        v_row := OLD;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new := CASE WHEN NEW.is_affected THEN NEW.status
                      WHEN NEW.not_affected_at IS NOT NULL THEN 'NOT_AFFECTED'
                      ELSE 'NOT_CHECKED' END;
        v_row := NEW;
    END IF;
    -- No row = Not checked.
    IF COALESCE(v_old, 'NOT_CHECKED') = COALESCE(v_new, 'NOT_CHECKED') THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, client_id, cve_id, old_status, new_status)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'client_cve_status',
            v_row.advisory_id, v_row.client_id, v_row.cve_id, v_old, v_new);
    RETURN NULL;
END
$fn$
"""

# c3f6b8d1e4a9's version, for the downgrade.
OLD_CLIENT_CVE_HISTORY = r"""
CREATE OR REPLACE FUNCTION public.workflow_history_client_cve_status()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old text;
    v_new text;
    v_row public.client_cve_tracking;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old := CASE WHEN OLD.is_affected THEN OLD.status
                      WHEN OLD.not_affected_at IS NOT NULL THEN 'NOT_AFFECTED'
                      ELSE 'NOT_CHECKED' END;
        v_row := OLD;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new := CASE WHEN NEW.is_affected THEN NEW.status
                      WHEN NEW.not_affected_at IS NOT NULL THEN 'NOT_AFFECTED'
                      ELSE 'NOT_CHECKED' END;
        v_row := NEW;
    END IF;
    -- No row = Not checked.
    IF COALESCE(v_old, 'NOT_CHECKED') = COALESCE(v_new, 'NOT_CHECKED') THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, client_id, cve_id, old_status, new_status)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'client_cve_status',
            v_row.client_id, v_row.cve_id, v_old, v_new);
    RETURN NULL;
END
$fn$
"""

# (table, its triggers), off while rows are copied or moved.
TRIGGERS = (
    ('client_cve_tracking', ('trg_client_cve_tracking_report_dates', 'trg_client_cve_tracking_workflow_history')),
    ('client_item_times', ('trg_client_item_times_workflow_history',)),
)


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def _triggers(postgres: bool, action: str) -> None:
    if not postgres:
        return
    for table, names in TRIGGERS:
        op.execute(f'ALTER TABLE {table} ' + ', '.join(f'{action} TRIGGER {name}' for name in names))


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    status_orphans = _count(STATUS_NO_ADVISORY)
    time_orphans = _count(TIME_NO_ADVISORY)
    if status_orphans or time_orphans:
        raise RuntimeError(
            f'{status_orphans} client status row(s) and {time_orphans} recorded time(s) belong to no advisory '
            "of the client's vendors, so they can't be placed. Nothing changed."
        )

    before = _count('SELECT count(*) FROM client_cve_tracking')
    times = _count('SELECT count(*) FROM client_item_times WHERE client_id IS NOT NULL')
    shared_times = _count(TIME_SHARED)

    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.add_column(sa.Column('advisory_id', sa.Integer(), nullable=True))
        batch.drop_constraint('uq_client_cve_tracking_client_cve', type_='unique')
    with op.batch_alter_table('client_item_times') as batch:
        batch.drop_constraint('uq_client_item_times_client_cve', type_='unique')
        batch.drop_constraint('ck_client_item_times_kind', type_='check')

    _triggers(postgres, 'DISABLE')
    op.execute(STATUS_FIRST)
    op.execute(STATUS_COPIES)
    op.execute(TIME_OLDEST)
    _triggers(postgres, 'ENABLE')

    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.alter_column('advisory_id', existing_type=sa.Integer(), nullable=False)
        batch.create_foreign_key(
            'fk_client_cve_tracking_advisory_id_advisories', 'advisories',
            ['advisory_id'], ['id'], ondelete='CASCADE',
        )
        batch.create_unique_constraint(
            'uq_client_cve_tracking_client_advisory_cve', ['client_id', 'advisory_id', 'cve_id'],
        )
        batch.create_index('ix_client_cve_tracking_advisory_client', ['advisory_id', 'client_id'])

    with op.batch_alter_table('client_item_times') as batch:
        batch.create_unique_constraint(
            'uq_client_item_times_client_advisory_cve', ['client_id', 'advisory_id', 'cve_id'],
        )
        batch.create_check_constraint(
            'ck_client_item_times_kind',
            '(client_id IS NOT NULL AND cve_id IS NOT NULL AND advisory_id IS NOT NULL'
            ' AND minutes BETWEEN 1 AND 5999)'
            ' OR (client_id IS NULL AND cve_id IS NULL AND advisory_id IS NOT NULL'
            ' AND minutes BETWEEN 0 AND 5999)',
        )

    if postgres:
        op.execute(CLIENT_CVE_HISTORY)

    # Counts only.
    after = _count('SELECT count(*) FROM client_cve_tracking')
    print(f'client_cve_tracking: {before} rows -> {after} (one per client + advisory + CVE; {after - before} copies)')
    print(f'client_item_times: {times} client times placed, {shared_times} of them in 2+ advisories '
          '(kept on the oldest only)')


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    differing = _count(STATUS_DIFFERING)
    status_removed = _count(f'SELECT count(*) {STATUS_NOT_KEPT}')
    time_removed = _count(f'SELECT count(*) {TIME_NOT_KEPT}')

    _triggers(postgres, 'DISABLE')
    op.execute(f'DELETE FROM client_cve_tracking WHERE id IN (SELECT t.id {STATUS_NOT_KEPT})')
    op.execute(f'DELETE FROM client_item_times WHERE id IN (SELECT t.id {TIME_NOT_KEPT})')
    _triggers(postgres, 'ENABLE')

    with op.batch_alter_table('client_item_times') as batch:
        batch.drop_constraint('ck_client_item_times_kind', type_='check')
        batch.drop_constraint('uq_client_item_times_client_advisory_cve', type_='unique')
    _triggers(postgres, 'DISABLE')
    op.execute('UPDATE client_item_times SET advisory_id = NULL WHERE client_id IS NOT NULL')
    _triggers(postgres, 'ENABLE')
    with op.batch_alter_table('client_item_times') as batch:
        batch.create_unique_constraint('uq_client_item_times_client_cve', ['client_id', 'cve_id'])
        batch.create_check_constraint(
            'ck_client_item_times_kind',
            '(client_id IS NOT NULL AND cve_id IS NOT NULL AND advisory_id IS NULL'
            ' AND minutes BETWEEN 1 AND 5999)'
            ' OR (client_id IS NULL AND cve_id IS NULL AND advisory_id IS NOT NULL'
            ' AND minutes BETWEEN 0 AND 5999)',
        )

    if postgres:
        op.execute(OLD_CLIENT_CVE_HISTORY)

    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.drop_index('ix_client_cve_tracking_advisory_client')
        batch.drop_constraint('uq_client_cve_tracking_client_advisory_cve', type_='unique')
        batch.create_unique_constraint('uq_client_cve_tracking_client_cve', ['client_id', 'cve_id'])
        batch.drop_constraint('fk_client_cve_tracking_advisory_id_advisories', type_='foreignkey')
        batch.drop_column('advisory_id')

    print(f'client_cve_tracking: {status_removed} rows removed (one kept per client + CVE, the latest change); '
          f'{differing} client + CVE had different statuses per advisory')
    print(f'client_item_times: {time_removed} times removed (one kept per client + CVE, the latest)')
