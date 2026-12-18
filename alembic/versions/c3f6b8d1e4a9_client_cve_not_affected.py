"""client CVE "Not affected" as an explicit decision, with who and when

Revision ID: c3f6b8d1e4a9
Revises: a7d2f5c9e3b8
Create Date: 2026-10-27 10:00:00.000000

client_cve_tracking gets three states instead of two:
- Affected: is_affected (unchanged)
- Not affected: not_affected_at set, not_affected_by_id = who (users.id,
  SET NULL when the account goes; NULL = unknown)
- Not checked: neither (also: no row at all). A row goes back to this
  when someone unmarks Affected or Not affected.
CHECK ck_client_cve_tracking_not_affected: never both.

Backfill, all inside the database (nothing read out): every existing row
not marked affected already counted as "Not affected" (Workflow status,
report dates), so it stays Not affected. Who and when come from its
latest workflow_history change to NOT_AFFECTED where there is one (the
user only if the account still exists); otherwise when = updated_at and
who is unknown.

Triggers (PostgreSQL only), replacing b9f3d7a2c6e4's two functions:
- workflow_history_client_cve_status: the state is the status when
  affected, NOT_AFFECTED, or NOT_CHECKED; no row counts as NOT_CHECKED
  (so creating or deleting a Not checked row records nothing; an INSERT
  still records old_status NULL, as before).
- client_cve_tracking_report_dates: first_reviewed_at is the first
  decision (Affected or Not affected), not the row's creation.
- both triggers also fire on UPDATE OF not_affected_at.

Prints counts only. The downgrade restores the old functions and
triggers and drops the columns: rows that are Not checked then count as
Not affected again (the old meaning), and who / when is lost (it stays in
the audit log and workflow_history).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c3f6b8d1e4a9'
down_revision: Union[str, Sequence[str], None] = 'a7d2f5c9e3b8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.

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
        (changed_at, actor_user_id, actor_name, kind, client_id, cve_id, old_status, new_status)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'client_cve_status',
            v_row.client_id, v_row.cve_id, v_old, v_new);
    RETURN NULL;
END
$fn$
"""

CLIENT_CVE_DATES = r"""
CREATE OR REPLACE FUNCTION public.client_cve_tracking_report_dates()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    -- The first decision: Affected or Not affected.
    IF NEW.first_reviewed_at IS NULL AND (NEW.is_affected OR NEW.not_affected_at IS NOT NULL) THEN
        NEW.first_reviewed_at := now();
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RETURN NEW;
    END IF;
    IF NEW.status = 'SCHEDULED' THEN
        NEW.scheduled_at := now();
        NEW.marked_updated_at := NULL;
    ELSIF NEW.status = 'UPDATED' THEN
        NEW.marked_updated_at := now();
    ELSE
        NEW.scheduled_at := NULL;
        NEW.marked_updated_at := NULL;
    END IF;
    RETURN NEW;
END
$fn$
"""

# b9f3d7a2c6e4's versions, for the downgrade.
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
        v_old := CASE WHEN OLD.is_affected THEN OLD.status ELSE 'NOT_AFFECTED' END;
        v_row := OLD;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new := CASE WHEN NEW.is_affected THEN NEW.status ELSE 'NOT_AFFECTED' END;
        v_row := NEW;
    END IF;
    IF v_old IS NOT DISTINCT FROM v_new THEN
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

OLD_CLIENT_CVE_DATES = r"""
CREATE OR REPLACE FUNCTION public.client_cve_tracking_report_dates()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.first_reviewed_at := COALESCE(NEW.first_reviewed_at, now());
    ELSIF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RETURN NEW;
    END IF;
    IF NEW.status = 'SCHEDULED' THEN
        NEW.scheduled_at := now();
        NEW.marked_updated_at := NULL;
    ELSIF NEW.status = 'UPDATED' THEN
        NEW.marked_updated_at := now();
    ELSE
        NEW.scheduled_at := NULL;
        NEW.marked_updated_at := NULL;
    END IF;
    RETURN NEW;
END
$fn$
"""

# (trigger name, function, events now, events before)
TRIGGERS = (
    ('trg_client_cve_tracking_report_dates', 'public.client_cve_tracking_report_dates()',
     'BEFORE INSERT OR UPDATE OF status, is_affected, not_affected_at',
     'BEFORE INSERT OR UPDATE OF status, is_affected'),
    ('trg_client_cve_tracking_workflow_history', 'public.workflow_history_client_cve_status()',
     'AFTER INSERT OR UPDATE OF status, is_affected, not_affected_at OR DELETE',
     'AFTER INSERT OR UPDATE OF status, is_affected OR DELETE'),
)

# Latest change to NOT_AFFECTED per client + CVE, of a user that still
# exists (actor_user_id has no foreign key).
_LATEST = """
    FROM workflow_history wh
    WHERE wh.kind = 'client_cve_status' AND wh.new_status = 'NOT_AFFECTED'
      AND wh.client_id = t.client_id AND wh.cve_id = t.cve_id
    ORDER BY wh.changed_at DESC, wh.id DESC
    LIMIT 1
"""
BACKFILL = f"""
UPDATE client_cve_tracking t
SET not_affected_at = COALESCE((SELECT wh.changed_at {_LATEST}), t.updated_at),
    not_affected_by_id = (SELECT u.id FROM users u WHERE u.id = (SELECT wh.actor_user_id {_LATEST}))
WHERE NOT t.is_affected
"""


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def _set_triggers(postgres: bool, *, new: bool) -> None:
    if not postgres:
        return
    for name, function, events, old_events in TRIGGERS:
        op.execute(f'DROP TRIGGER IF EXISTS {name} ON client_cve_tracking')
        op.execute(
            f'CREATE TRIGGER {name} {events if new else old_events} ON client_cve_tracking '
            f'FOR EACH ROW EXECUTE FUNCTION {function}'
        )


def upgrade() -> None:
    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.add_column(sa.Column('not_affected_at', sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column('not_affected_by_id', sa.Integer(), nullable=True))
        batch.create_foreign_key(
            'fk_client_cve_tracking_not_affected_by_id_users', 'users',
            ['not_affected_by_id'], ['id'], ondelete='SET NULL',
        )

    postgres = op.get_bind().dialect.name == 'postgresql'
    # Before the triggers change: the old ones don't fire on these columns.
    if postgres:
        op.execute(BACKFILL)
    else:
        op.execute('UPDATE client_cve_tracking SET not_affected_at = updated_at WHERE NOT is_affected')

    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.create_check_constraint(
            'ck_client_cve_tracking_not_affected',
            'not_affected_at IS NULL OR NOT is_affected',
        )

    if postgres:
        op.execute(CLIENT_CVE_HISTORY)
        op.execute(CLIENT_CVE_DATES)
    _set_triggers(postgres, new=True)

    # Counts only.
    marked = _count('SELECT count(*) FROM client_cve_tracking WHERE not_affected_at IS NOT NULL')
    known = _count('SELECT count(*) FROM client_cve_tracking WHERE not_affected_by_id IS NOT NULL')
    print(f'client_cve_tracking: {marked} rows kept as Not affected ({known} with who, {marked - known} unknown)')


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'
    unchecked = _count(
        'SELECT count(*) FROM client_cve_tracking WHERE NOT is_affected AND not_affected_at IS NULL'
    )
    if postgres:
        op.execute(OLD_CLIENT_CVE_HISTORY)
        op.execute(OLD_CLIENT_CVE_DATES)
    _set_triggers(postgres, new=False)
    with op.batch_alter_table('client_cve_tracking') as batch:
        batch.drop_constraint('ck_client_cve_tracking_not_affected', type_='check')
        batch.drop_constraint('fk_client_cve_tracking_not_affected_by_id_users', type_='foreignkey')
        batch.drop_column('not_affected_by_id')
        batch.drop_column('not_affected_at')
    print(f'Not affected columns dropped; {unchecked} Not checked rows count as Not affected again')
