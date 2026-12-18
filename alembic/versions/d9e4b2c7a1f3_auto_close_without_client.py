"""auto-close advisories whose vendor no client has; reopen when one gets it

Revision ID: d9e4b2c7a1f3
Revises: b8d2f4a6c1e9
Create Date: 2026-10-22 18:00:00.000000

- advisory_tracking.auto_closed_at (NULL): the mark of an advisory closed
  automatically because no client has its vendor. Any status change
  through the app (set_advisory_status) clears it.
- auto_close_settings: one row, the switch (enabled, OFF) and
  reopen_days (90). Changed with run_as_service.sh auto-close-no-client.
  No grant to the collector role.
- PostgreSQL only, three trigger functions, all SECURITY DEFINER with a
  fixed search_path and EXECUTE revoked from PUBLIC, doing nothing while
  the switch is off. The collector role gets no new privilege: it still
  can't read any client table, the settings or the audit log.
  - auto_close_without_client() on advisory_events INSERT of a "created"
    event: if no client has the advisory's vendor and the advisory has
    no tracking row (nobody touched it), NOT_APPLICABLE + mark + one
    audit entry as "system" ("auto: no client has this vendor"). Any
    error in it only skips the auto-close: the advisory stays New and
    the collection goes on.
  - reopen_auto_closed_on_update() on a visible "updated" event: a marked
    advisory goes back to NEW only if a client now has its vendor. Same
    error handling.
  - reopen_auto_closed_for_client_vendor() on client_vendors INSERT (new
    client, or a vendor added to a client): marked advisories of that
    vendor with a real change detected in the last reopen_days days go
    back to NEW, one audit entry each as "system" ("reopened: client now
    has this vendor"). No client value in any entry.

Prints counts only. Downgrade drops the triggers, functions, table and
column (advisories still auto-closed stay Not applicable).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd9e4b2c7a1f3'
down_revision: Union[str, Sequence[str], None] = 'b8d2f4a6c1e9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.
CLOSE_FUNCTION = 'public.auto_close_without_client()'
UPDATE_FUNCTION = 'public.reopen_auto_closed_on_update()'
CLIENT_FUNCTION = 'public.reopen_auto_closed_for_client_vendor()'
CLOSE_TRIGGER = 'trg_advisory_events_auto_close_without_client'
UPDATE_TRIGGER = 'trg_advisory_events_reopen_auto_closed'
CLIENT_TRIGGER = 'trg_client_vendors_reopen_auto_closed'

CREATE_CLOSE_FUNCTION = r"""
CREATE FUNCTION public.auto_close_without_client()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    -- Its own subtransaction: an error undoes only this block, and the
    -- advisory is saved New as usual.
    BEGIN
        IF NOT COALESCE((SELECT s.enabled FROM public.auto_close_settings s WHERE s.id = 1), false) THEN
            RETURN NULL;
        END IF;
        IF EXISTS (
            SELECT 1 FROM public.advisories a
              JOIN public.client_vendors cv ON cv.vendor_id = a.vendor_id
             WHERE a.id = NEW.advisory_id
        ) THEN
            RETURN NULL;
        END IF;

        INSERT INTO public.advisory_tracking
            (advisory_id, status, reviewed_at, auto_closed_at, created_at, updated_at)
        VALUES (NEW.advisory_id, 'NOT_APPLICABLE', now(), now(), now(), now())
        ON CONFLICT (advisory_id) DO NOTHING;

        IF FOUND THEN
            INSERT INTO public.audit_logs
                (user_id, username, action, entity_type, entity_id, changes, created_at)
            VALUES (
                NULL, 'system', 'AUTO_STATUS_CHANGE', 'ADVISORY_WORKFLOW', NEW.advisory_id::text,
                json_build_object(
                    'status', json_build_object('old', 'NEW', 'new', 'NOT_APPLICABLE'),
                    'reason', 'auto: no client has this vendor'
                ),
                now()
            );
        END IF;
    EXCEPTION WHEN OTHERS THEN
        -- Only the advisory id and the error code: no client value.
        RAISE WARNING 'auto-close skipped for advisory % (SQLSTATE %)', NEW.advisory_id, SQLSTATE;
    END;
    RETURN NULL;
END
$fn$
"""

CREATE_UPDATE_FUNCTION = r"""
CREATE FUNCTION public.reopen_auto_closed_on_update()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    BEGIN
        IF NOT COALESCE((SELECT s.enabled FROM public.auto_close_settings s WHERE s.id = 1), false) THEN
            RETURN NULL;
        END IF;

        UPDATE public.advisory_tracking t
           SET status = 'NEW',
               reviewed_at = NULL,
               auto_closed_at = NULL,
               updated_at = now()
         WHERE t.advisory_id = NEW.advisory_id
           AND t.status = 'NOT_APPLICABLE'
           AND t.auto_closed_at IS NOT NULL
           AND EXISTS (
               SELECT 1 FROM public.advisories a
                 JOIN public.client_vendors cv ON cv.vendor_id = a.vendor_id
                WHERE a.id = NEW.advisory_id
           );

        IF FOUND THEN
            INSERT INTO public.audit_logs
                (user_id, username, action, entity_type, entity_id, changes, created_at)
            VALUES (
                NULL, 'system', 'AUTO_STATUS_CHANGE', 'ADVISORY_WORKFLOW', NEW.advisory_id::text,
                json_build_object(
                    'status', json_build_object('old', 'NOT_APPLICABLE', 'new', 'NEW'),
                    'reason', 'reopened: vendor update, a client has this vendor'
                ),
                now()
            );
        END IF;
    EXCEPTION WHEN OTHERS THEN
        RAISE WARNING 'auto-close reopen skipped for advisory % (SQLSTATE %)', NEW.advisory_id, SQLSTATE;
    END;
    RETURN NULL;
END
$fn$
"""

CREATE_CLIENT_FUNCTION = r"""
CREATE FUNCTION public.reopen_auto_closed_for_client_vendor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_days integer;
    v_enabled boolean;
BEGIN
    SELECT s.enabled, s.reopen_days INTO v_enabled, v_days
      FROM public.auto_close_settings s WHERE s.id = 1;
    IF NOT COALESCE(v_enabled, false) THEN
        RETURN NULL;
    END IF;

    WITH reopened AS (
        UPDATE public.advisory_tracking t
           SET status = 'NEW',
               reviewed_at = NULL,
               auto_closed_at = NULL,
               updated_at = now()
          FROM public.advisories a
         WHERE a.id = t.advisory_id
           AND a.vendor_id = NEW.vendor_id
           AND t.status = 'NOT_APPLICABLE'
           AND t.auto_closed_at IS NOT NULL
           -- A real change detected in the window (Today's CVEs' rule).
           AND EXISTS (
               SELECT 1 FROM public.advisory_events e
                WHERE e.advisory_id = t.advisory_id
                  AND e.event_type IN ('created', 'updated')
                  AND e.visible_change
                  AND e.detected_at >= now() - make_interval(days => v_days)
           )
        RETURNING t.advisory_id
    )
    INSERT INTO public.audit_logs
        (user_id, username, action, entity_type, entity_id, changes, created_at)
    SELECT NULL, 'system', 'AUTO_STATUS_CHANGE', 'ADVISORY_WORKFLOW', r.advisory_id::text,
           json_build_object(
               'status', json_build_object('old', 'NOT_APPLICABLE', 'new', 'NEW'),
               'reason', 'reopened: client now has this vendor'
           ),
           now()
      FROM reopened r;
    RETURN NULL;
END
$fn$
"""

CREATE_TRIGGERS = (
    f"""
    CREATE TRIGGER {CLOSE_TRIGGER}
    AFTER INSERT ON advisory_events
    FOR EACH ROW
    WHEN (NEW.event_type = 'created')
    EXECUTE FUNCTION {CLOSE_FUNCTION}
    """,
    f"""
    CREATE TRIGGER {UPDATE_TRIGGER}
    AFTER INSERT ON advisory_events
    FOR EACH ROW
    WHEN (NEW.event_type = 'updated' AND NEW.visible_change)
    EXECUTE FUNCTION {UPDATE_FUNCTION}
    """,
    f"""
    CREATE TRIGGER {CLIENT_TRIGGER}
    AFTER INSERT ON client_vendors
    FOR EACH ROW
    EXECUTE FUNCTION {CLIENT_FUNCTION}
    """,
)


def upgrade() -> None:
    op.add_column(
        'advisory_tracking',
        sa.Column('auto_closed_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        'auto_close_settings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('enabled', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('reopen_days', sa.Integer(), server_default=sa.text('90'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint('id = 1', name='ck_auto_close_settings_one_row'),
        sa.CheckConstraint('reopen_days >= 1', name='ck_auto_close_settings_reopen_days'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.execute("INSERT INTO auto_close_settings (id, enabled, reopen_days) VALUES (1, false, 90)")

    bind = op.get_bind()
    postgres = bind.dialect.name == 'postgresql'
    if postgres:
        for create in (CREATE_CLOSE_FUNCTION, CREATE_UPDATE_FUNCTION, CREATE_CLIENT_FUNCTION):
            op.execute(create)
        for function in (CLOSE_FUNCTION, UPDATE_FUNCTION, CLIENT_FUNCTION):
            op.execute(f'REVOKE ALL ON FUNCTION {function} FROM PUBLIC')
        for create in CREATE_TRIGGERS:
            op.execute(create)

    # Counts only.
    rows = bind.execute(sa.text('SELECT count(*) FROM advisory_tracking')).scalar()
    print(
        f'advisory_tracking: auto_closed_at added, {rows} existing rows unmarked; '
        'auto_close_settings: switch off, reopen_days 90'
        + ('; 3 auto-close triggers created' if postgres else '')
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(f'DROP TRIGGER IF EXISTS {CLOSE_TRIGGER} ON advisory_events')
        op.execute(f'DROP TRIGGER IF EXISTS {UPDATE_TRIGGER} ON advisory_events')
        op.execute(f'DROP TRIGGER IF EXISTS {CLIENT_TRIGGER} ON client_vendors')
        for function in (CLOSE_FUNCTION, UPDATE_FUNCTION, CLIENT_FUNCTION):
            op.execute(f'DROP FUNCTION IF EXISTS {function}')
    marked = bind.execute(sa.text(
        'SELECT count(*) FROM advisory_tracking WHERE auto_closed_at IS NOT NULL'
    )).scalar()
    op.drop_table('auto_close_settings')
    op.drop_column('advisory_tracking', 'auto_closed_at')
    print(f'advisory_tracking: auto_closed_at dropped ({marked} marked rows stay Not applicable)')
