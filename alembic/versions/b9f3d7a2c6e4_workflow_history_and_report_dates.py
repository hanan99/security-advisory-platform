"""permanent workflow history; report dates per advisory and client + CVE

Revision ID: b9f3d7a2c6e4
Revises: a7c3e9f1d5b2
Create Date: 2026-10-23 10:00:00.000000

- workflow_history (app/db/models.WorkflowHistory): one row per change
  of advisory status, client CVE status, recorded time, assignment and
  planned date, with who, when and old/new values (ids, statuses,
  minutes, dates only). No foreign keys (rows outlive what they refer
  to). No grant to the collector role.
- Written by AFTER triggers (PostgreSQL only) in the same transaction as
  the change, whatever made it: the API, app/services code, the
  run_as_service scripts, the auto-close / bulk-cleanup triggers, or a
  cascade. Who: the transaction-local settings secmon.actor_id /
  secmon.actor_name (app/services/workflow_history.py); "system" for a
  change made by another trigger (except deletes); "db:<login>"
  without a setting. The trigger functions are SECURITY DEFINER with a
  fixed search_path and EXECUTE revoked from PUBLIC, so the collector
  role (whose transaction runs the auto-close triggers) gets no
  privilege on the table.
- Report dates, kept by BEFORE triggers on every status change:
  advisory_tracking.first_reviewed_at / completed_at,
  client_cve_tracking.first_reviewed_at / scheduled_at /
  marked_updated_at, cves.first_seen_at (default now()).
  Backfill, all inside the database (nothing read out):
  - advisory first_reviewed_at = reviewed_at (exact where set);
    completed_at = updated_at for COMPLETED ones (approximate: a later
    CVSS correction also moves updated_at)
  - client + CVE first_reviewed_at = created_at; marked_updated_at =
    updated_at for UPDATED ones and scheduled_at = updated_at for
    SCHEDULED ones (exact: only the status changes a row); scheduled_at
    of rows already UPDATED stays unknown (NULL)
  - cves.first_seen_at = its earliest advisory's created_at

Prints counts only. The history starts empty: it records changes from
now on.

The downgrade stops (nothing changed) while workflow_history has rows,
unless WORKFLOW_HISTORY_DROP=yes: the history can't be rebuilt.
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b9f3d7a2c6e4'
down_revision: Union[str, Sequence[str], None] = 'a7c3e9f1d5b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.

# Who made the change. automatic: made by another trigger.
CREATE_ACTOR_FUNCTION = r"""
CREATE FUNCTION public.workflow_history_actor(automatic boolean, OUT actor_user_id integer, OUT actor_name text)
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    IF automatic THEN
        actor_user_id := NULL;
        actor_name := 'system';
        RETURN;
    END IF;
    actor_user_id := NULLIF(current_setting('secmon.actor_id', true), '')::integer;
    actor_name := COALESCE(NULLIF(current_setting('secmon.actor_name', true), ''), 'db:' || session_user);
END
$fn$
"""

CREATE_ADVISORY_HISTORY = r"""
CREATE FUNCTION public.workflow_history_advisory_status()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old text;
    v_new text;
    v_row public.advisory_tracking;
    v_actor record;
BEGIN
    -- No tracking row = NEW.
    IF TG_OP = 'INSERT' THEN
        v_old := 'NEW'; v_new := NEW.status; v_row := NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        v_old := OLD.status; v_new := NEW.status; v_row := NEW;
    ELSE
        v_old := OLD.status; v_new := 'NEW'; v_row := OLD;
    END IF;
    IF v_old IS NOT DISTINCT FROM v_new THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, old_status, new_status)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'advisory_status',
            v_row.advisory_id, v_old, v_new);
    RETURN NULL;
END
$fn$
"""

CREATE_CLIENT_CVE_HISTORY = r"""
CREATE FUNCTION public.workflow_history_client_cve_status()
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

CREATE_TIME_HISTORY = r"""
CREATE FUNCTION public.workflow_history_time()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old integer;
    v_new integer;
    v_row public.client_item_times;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old := OLD.minutes; v_row := OLD;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new := NEW.minutes; v_row := NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND v_old IS NOT DISTINCT FROM v_new
       AND OLD.client_id IS NOT DISTINCT FROM NEW.client_id
       AND OLD.cve_id IS NOT DISTINCT FROM NEW.cve_id
       AND OLD.advisory_id IS NOT DISTINCT FROM NEW.advisory_id THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, client_id, cve_id,
         old_minutes, new_minutes)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'time',
            v_row.advisory_id, v_row.client_id, v_row.cve_id, v_old, v_new);
    RETURN NULL;
END
$fn$
"""

CREATE_ASSIGNMENT_HISTORY = r"""
CREATE FUNCTION public.workflow_history_assignment()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old integer;
    v_new integer;
    v_row public.client_assignments;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old := OLD.assignee_id; v_row := OLD;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new := NEW.assignee_id; v_row := NEW;
    END IF;
    IF v_old IS NOT DISTINCT FROM v_new THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, client_id, stage,
         old_assignee_id, new_assignee_id)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'assignment',
            v_row.advisory_id, v_row.client_id, v_row.stage, v_old, v_new);
    RETURN NULL;
END
$fn$
"""

# The note (encrypted client data) is never read.
CREATE_PLANNED_DATE_HISTORY = r"""
CREATE FUNCTION public.workflow_history_planned_date()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old_start timestamptz;
    v_old_end timestamptz;
    v_new_start timestamptz;
    v_new_end timestamptz;
    v_advisory integer;
    v_client integer;
    v_actor record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old_start := OLD.starts_at; v_old_end := OLD.ends_at;
        v_advisory := OLD.advisory_id; v_client := OLD.client_id;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new_start := NEW.starts_at; v_new_end := NEW.ends_at;
        v_advisory := NEW.advisory_id; v_client := NEW.client_id;
    END IF;
    IF TG_OP = 'UPDATE' AND v_old_start IS NOT DISTINCT FROM v_new_start
       AND v_old_end IS NOT DISTINCT FROM v_new_end THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(TG_OP <> 'DELETE' AND pg_trigger_depth() > 1);
    INSERT INTO public.workflow_history
        (changed_at, actor_user_id, actor_name, kind, advisory_id, client_id,
         old_starts_at, new_starts_at, old_ends_at, new_ends_at)
    VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'planned_date',
            v_advisory, v_client, v_old_start, v_new_start, v_old_end, v_new_end);
    RETURN NULL;
END
$fn$
"""

# Report dates. Not SECURITY DEFINER: they only change the row itself.
CREATE_ADVISORY_DATES = r"""
CREATE FUNCTION public.advisory_tracking_report_dates()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RETURN NEW;
    END IF;
    -- Auto-close (made by a trigger) isn't a review.
    IF NEW.status <> 'NEW' AND NEW.first_reviewed_at IS NULL AND pg_trigger_depth() = 1 THEN
        NEW.first_reviewed_at := now();
    END IF;
    NEW.completed_at := CASE WHEN NEW.status = 'COMPLETED' THEN now() END;
    RETURN NEW;
END
$fn$
"""

CREATE_CLIENT_CVE_DATES = r"""
CREATE FUNCTION public.client_cve_tracking_report_dates()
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

HISTORY_FUNCTIONS = (
    'public.workflow_history_advisory_status()',
    'public.workflow_history_client_cve_status()',
    'public.workflow_history_time()',
    'public.workflow_history_assignment()',
    'public.workflow_history_planned_date()',
)
DATE_FUNCTIONS = (
    'public.advisory_tracking_report_dates()',
    'public.client_cve_tracking_report_dates()',
)
ACTOR_FUNCTION = 'public.workflow_history_actor(boolean)'

# (trigger name, table, timing and events, function)
TRIGGERS = (
    ('trg_advisory_tracking_report_dates', 'advisory_tracking',
     'BEFORE INSERT OR UPDATE OF status', DATE_FUNCTIONS[0]),
    ('trg_client_cve_tracking_report_dates', 'client_cve_tracking',
     'BEFORE INSERT OR UPDATE OF status, is_affected', DATE_FUNCTIONS[1]),
    ('trg_advisory_tracking_workflow_history', 'advisory_tracking',
     'AFTER INSERT OR UPDATE OF status OR DELETE', HISTORY_FUNCTIONS[0]),
    ('trg_client_cve_tracking_workflow_history', 'client_cve_tracking',
     'AFTER INSERT OR UPDATE OF status, is_affected OR DELETE', HISTORY_FUNCTIONS[1]),
    ('trg_client_item_times_workflow_history', 'client_item_times',
     'AFTER INSERT OR UPDATE OR DELETE', HISTORY_FUNCTIONS[2]),
    ('trg_client_assignments_workflow_history', 'client_assignments',
     'AFTER INSERT OR UPDATE OF assignee_id OR DELETE', HISTORY_FUNCTIONS[3]),
    ('trg_patch_schedules_workflow_history', 'patch_schedules',
     'AFTER INSERT OR UPDATE OF starts_at, ends_at OR DELETE', HISTORY_FUNCTIONS[4]),
)


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    op.create_table(
        'workflow_history',
        sa.Column('id', sa.BigInteger(), nullable=False),
        sa.Column('changed_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('actor_user_id', sa.Integer(), nullable=True),
        sa.Column('actor_name', sa.String(length=200), nullable=False),
        sa.Column('kind', sa.String(length=20), nullable=False),
        sa.Column('advisory_id', sa.Integer(), nullable=True),
        sa.Column('client_id', sa.Integer(), nullable=True),
        sa.Column('cve_id', sa.Integer(), nullable=True),
        sa.Column('stage', sa.String(length=10), nullable=True),
        sa.Column('old_status', sa.String(length=30), nullable=True),
        sa.Column('new_status', sa.String(length=30), nullable=True),
        sa.Column('old_minutes', sa.Integer(), nullable=True),
        sa.Column('new_minutes', sa.Integer(), nullable=True),
        sa.Column('old_assignee_id', sa.Integer(), nullable=True),
        sa.Column('new_assignee_id', sa.Integer(), nullable=True),
        sa.Column('old_starts_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('new_starts_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('old_ends_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('new_ends_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kind IN ('advisory_status', 'client_cve_status', 'time', 'assignment', 'planned_date')",
            name='ck_workflow_history_kind',
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_workflow_history_changed_at', 'workflow_history', ['changed_at'])
    op.create_index('ix_workflow_history_kind_changed_at', 'workflow_history', ['kind', 'changed_at'])
    op.create_index('ix_workflow_history_client_changed_at', 'workflow_history', ['client_id', 'changed_at'])
    op.create_index('ix_workflow_history_advisory_id', 'workflow_history', ['advisory_id'])
    op.create_index('ix_workflow_history_cve_id', 'workflow_history', ['cve_id'])
    op.create_index('ix_workflow_history_actor_changed_at', 'workflow_history', ['actor_user_id', 'changed_at'])

    for table, column in (
        ('advisory_tracking', 'first_reviewed_at'),
        ('advisory_tracking', 'completed_at'),
        ('client_cve_tracking', 'first_reviewed_at'),
        ('client_cve_tracking', 'scheduled_at'),
        ('client_cve_tracking', 'marked_updated_at'),
        ('cves', 'first_seen_at'),
    ):
        op.add_column(table, sa.Column(column, sa.DateTime(timezone=True), nullable=True))

    # Backfill inside the database, before the triggers exist.
    op.execute('UPDATE advisory_tracking SET first_reviewed_at = reviewed_at WHERE reviewed_at IS NOT NULL')
    op.execute("UPDATE advisory_tracking SET completed_at = updated_at WHERE status = 'COMPLETED'")
    op.execute('UPDATE client_cve_tracking SET first_reviewed_at = created_at')
    op.execute("UPDATE client_cve_tracking SET marked_updated_at = updated_at WHERE status = 'UPDATED'")
    op.execute("UPDATE client_cve_tracking SET scheduled_at = updated_at WHERE status = 'SCHEDULED'")
    op.execute(
        'UPDATE cves SET first_seen_at = s.first_seen FROM ('
        ' SELECT ac.cve_id, min(a.created_at) AS first_seen FROM advisory_cves ac'
        ' JOIN advisories a ON a.id = ac.advisory_id GROUP BY ac.cve_id'
        ') s WHERE s.cve_id = cves.id'
    )
    op.alter_column('cves', 'first_seen_at', server_default=sa.func.now())

    postgres = op.get_bind().dialect.name == 'postgresql'
    if postgres:
        op.execute(CREATE_ACTOR_FUNCTION)
        for create in (
            CREATE_ADVISORY_HISTORY, CREATE_CLIENT_CVE_HISTORY, CREATE_TIME_HISTORY,
            CREATE_ASSIGNMENT_HISTORY, CREATE_PLANNED_DATE_HISTORY,
            CREATE_ADVISORY_DATES, CREATE_CLIENT_CVE_DATES,
        ):
            op.execute(create)
        for function in (ACTOR_FUNCTION, *HISTORY_FUNCTIONS, *DATE_FUNCTIONS):
            op.execute(f'REVOKE ALL ON FUNCTION {function} FROM PUBLIC')
        for name, table, events, function in TRIGGERS:
            op.execute(f'CREATE TRIGGER {name} {events} ON {table} FOR EACH ROW EXECUTE FUNCTION {function}')

    # Counts only.
    count = {
        name: _count(f'SELECT count(*) FROM {table} WHERE {where}')
        for name, table, where in (
            ('reviewed', 'advisory_tracking', 'first_reviewed_at IS NOT NULL'),
            ('completed', 'advisory_tracking', 'completed_at IS NOT NULL'),
            ('reviewed_no_date', 'advisory_tracking', "status <> 'NEW' AND first_reviewed_at IS NULL"),
            ('client_reviewed', 'client_cve_tracking', 'first_reviewed_at IS NOT NULL'),
            ('client_scheduled', 'client_cve_tracking', 'scheduled_at IS NOT NULL'),
            ('client_updated', 'client_cve_tracking', 'marked_updated_at IS NOT NULL'),
            ('client_updated_no_scheduled', 'client_cve_tracking', "status = 'UPDATED' AND scheduled_at IS NULL"),
            ('cves_dated', 'cves', 'first_seen_at IS NOT NULL'),
            ('cves_undated', 'cves', 'first_seen_at IS NULL'),
        )
    }
    print(
        'workflow_history created (empty)'
        + (f'; {len(TRIGGERS)} triggers' if postgres else '; no triggers (not PostgreSQL)')
    )
    print(
        f"advisory_tracking: {count['reviewed']} first_reviewed_at, {count['completed']} completed_at "
        f"(approximate) filled; {count['reviewed_no_date']} reviewed without a date"
    )
    print(
        f"client_cve_tracking: {count['client_reviewed']} first_reviewed_at, {count['client_scheduled']} "
        f"scheduled_at, {count['client_updated']} marked_updated_at filled; "
        f"{count['client_updated_no_scheduled']} UPDATED without a scheduled date"
    )
    print(f"cves: {count['cves_dated']} first_seen_at filled, {count['cves_undated']} without an advisory")


def downgrade() -> None:
    rows = _count('SELECT count(*) FROM workflow_history')
    if rows and os.environ.get('WORKFLOW_HISTORY_DROP') != 'yes':
        raise RuntimeError(
            f'workflow_history has {rows} rows that cannot be rebuilt: nothing changed. '
            'Set WORKFLOW_HISTORY_DROP=yes to drop them.'
        )
    if op.get_bind().dialect.name == 'postgresql':
        for name, table, _events, _function in TRIGGERS:
            op.execute(f'DROP TRIGGER IF EXISTS {name} ON {table}')
        for function in (*HISTORY_FUNCTIONS, *DATE_FUNCTIONS, ACTOR_FUNCTION):
            op.execute(f'DROP FUNCTION IF EXISTS {function}')
    op.drop_column('cves', 'first_seen_at')
    for column in ('marked_updated_at', 'scheduled_at', 'first_reviewed_at'):
        op.drop_column('client_cve_tracking', column)
    for column in ('completed_at', 'first_reviewed_at'):
        op.drop_column('advisory_tracking', column)
    op.drop_table('workflow_history')
    print(f'workflow_history dropped ({rows} rows); report date columns dropped')
