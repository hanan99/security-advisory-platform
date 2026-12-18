"""auto-close: no audit entry per auto-closed advisory

Revision ID: c4e8a1f6d3b9
Revises: b9f3d7a2c6e4
Create Date: 2026-10-23 15:00:00.000000

- auto_close_without_client() (trigger on a "created" event, migration
  d9e4b2c7a1f3) no longer writes an audit_logs entry, so auto-closed
  advisories don't fill Recent Changes. The change is still in
  workflow_history as "system" (its own trigger). The reopen functions,
  and their audit entries, are unchanged.
- advisory_tracking_report_dates() (migration b9f3d7a2c6e4): an
  auto-close isn't a review whoever makes it. It now looks at the mark
  (auto_closed_at) instead of the trigger depth, so apply-existing
  (run_as_service.sh auto-close-no-client) no longer sets
  first_reviewed_at either. The backfill clears first_reviewed_at only
  where it equals auto_closed_at (set by apply-existing, never reviewed).

Existing audit entries stay (the 7-day retention removes them). Prints
counts only. Downgrade restores both functions as they were.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c4e8a1f6d3b9'
down_revision: Union[str, Sequence[str], None] = 'b9f3d7a2c6e4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.
CLOSE_WITHOUT_AUDIT = r"""
CREATE OR REPLACE FUNCTION public.auto_close_without_client()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    -- Its own subtransaction: an error undoes only this block, and the
    -- advisory is saved New as usual. No audit entry: workflow_history
    -- records it (as "system").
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
    EXCEPTION WHEN OTHERS THEN
        -- Only the advisory id and the error code: no client value.
        RAISE WARNING 'auto-close skipped for advisory % (SQLSTATE %)', NEW.advisory_id, SQLSTATE;
    END;
    RETURN NULL;
END
$fn$
"""

# As in d9e4b2c7a1f3.
CLOSE_WITH_AUDIT = r"""
CREATE OR REPLACE FUNCTION public.auto_close_without_client()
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

DATES_BY_MARK = r"""
CREATE OR REPLACE FUNCTION public.advisory_tracking_report_dates()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RETURN NEW;
    END IF;
    -- An auto-close (marked) isn't a review, whoever makes it.
    IF NEW.status <> 'NEW' AND NEW.first_reviewed_at IS NULL AND NEW.auto_closed_at IS NULL THEN
        NEW.first_reviewed_at := now();
    END IF;
    NEW.completed_at := CASE WHEN NEW.status = 'COMPLETED' THEN now() END;
    RETURN NEW;
END
$fn$
"""

# As in b9f3d7a2c6e4.
DATES_BY_DEPTH = r"""
CREATE OR REPLACE FUNCTION public.advisory_tracking_report_dates()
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


def upgrade() -> None:
    if op.get_bind().dialect.name != 'postgresql':
        print('not PostgreSQL: nothing to change')
        return
    op.execute(CLOSE_WITHOUT_AUDIT)
    op.execute(DATES_BY_MARK)
    # Only the dates column: the history trigger watches status, and the
    # dates trigger only fires on a status change.
    cleared = op.get_bind().execute(sa.text(
        'UPDATE advisory_tracking SET first_reviewed_at = NULL '
        'WHERE auto_closed_at IS NOT NULL AND first_reviewed_at = auto_closed_at'
    )).rowcount
    print(f'auto-close: no audit entry from now on; first_reviewed_at cleared on {cleared} auto-closed advisories')


def downgrade() -> None:
    if op.get_bind().dialect.name != 'postgresql':
        return
    op.execute(CLOSE_WITH_AUDIT)
    op.execute(DATES_BY_DEPTH)
    print('auto-close: audit entry per auto-closed advisory restored')
