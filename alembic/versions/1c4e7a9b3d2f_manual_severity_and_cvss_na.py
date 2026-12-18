"""manual severity and "CVSS N/A" per advisory

Revision ID: 1c4e7a9b3d2f
Revises: f3b8d2a6c9e1
Create Date: 2026-11-05 10:00:00.000000

- advisory_tracking.cvss_na (NOT NULL, default false): "CVSS N/A" set
  by hand; who / when in the existing cvss_override_set_by / _at.
- advisory_tracking.manual_severity (+ _set_by, _set_at): severity set
  by hand, CHECK Critical / High / Medium / Low / None.
- workflow_history: new kinds 'advisory_cvss' (old/new_status: "9.1",
  "N/A" or NULL = the collected score) and 'advisory_severity' (old/new
  the manual severity or NULL), written by an AFTER trigger on
  advisory_tracking (PostgreSQL only) like the other kinds.

Nothing is backfilled. Prints counts only. The downgrade stops (nothing
changed) while any advisory has CVSS N/A or a manual severity, or such
history rows exist, unless MANUAL_SEVERITY_DROP=yes: they can't be
rebuilt.
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '1c4e7a9b3d2f'
down_revision: Union[str, Sequence[str], None] = 'f3b8d2a6c9e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


OLD_KINDS = (
    "kind IN ('advisory_status', 'client_cve_status', 'time', 'assignment', 'planned_date', 'version_note')"
)
NEW_KINDS = (
    "kind IN ('advisory_status', 'client_cve_status', 'time', 'assignment', 'planned_date', 'version_note', "
    "'advisory_cvss', 'advisory_severity')"
)
SEVERITIES = "manual_severity IN ('Critical', 'High', 'Medium', 'Low', 'None')"

FUNCTION = 'public.workflow_history_advisory_rating()'
TRIGGER = 'trg_advisory_tracking_rating_history'

# Frozen here: a migration must keep doing what it did.
CREATE_HISTORY = r"""
CREATE FUNCTION public.workflow_history_advisory_rating()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_old_cvss text;
    v_new_cvss text;
    v_old_sev text;
    v_new_sev text;
    v_actor record;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        v_old_cvss := CASE WHEN OLD.cvss_na THEN 'N/A' ELSE OLD.cvss_override::text END;
        v_old_sev := OLD.manual_severity;
    END IF;
    v_new_cvss := CASE WHEN NEW.cvss_na THEN 'N/A' ELSE NEW.cvss_override::text END;
    v_new_sev := NEW.manual_severity;
    IF v_old_cvss IS NOT DISTINCT FROM v_new_cvss AND v_old_sev IS NOT DISTINCT FROM v_new_sev THEN
        RETURN NULL;
    END IF;
    v_actor := public.workflow_history_actor(pg_trigger_depth() > 1);
    IF v_old_cvss IS DISTINCT FROM v_new_cvss THEN
        INSERT INTO public.workflow_history
            (changed_at, actor_user_id, actor_name, kind, advisory_id, old_status, new_status)
        VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'advisory_cvss',
                NEW.advisory_id, v_old_cvss, v_new_cvss);
    END IF;
    IF v_old_sev IS DISTINCT FROM v_new_sev THEN
        INSERT INTO public.workflow_history
            (changed_at, actor_user_id, actor_name, kind, advisory_id, old_status, new_status)
        VALUES (now(), v_actor.actor_user_id, v_actor.actor_name, 'advisory_severity',
                NEW.advisory_id, v_old_sev, v_new_sev);
    END IF;
    RETURN NULL;
END
$fn$
"""


def _count(sql: str) -> int:
    return op.get_bind().execute(sa.text(sql)).scalar()


def upgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    with op.batch_alter_table('advisory_tracking') as batch:
        batch.add_column(sa.Column('cvss_na', sa.Boolean(), server_default=sa.text('false'), nullable=False))
        batch.add_column(sa.Column('manual_severity', sa.String(length=30), nullable=True))
        batch.add_column(sa.Column('manual_severity_set_by', sa.String(length=200), nullable=True))
        batch.add_column(sa.Column('manual_severity_set_at', sa.DateTime(timezone=True), nullable=True))
        batch.create_check_constraint('ck_advisory_tracking_manual_severity', SEVERITIES)

    with op.batch_alter_table('workflow_history') as batch:
        batch.drop_constraint('ck_workflow_history_kind', type_='check')
        batch.create_check_constraint('ck_workflow_history_kind', NEW_KINDS)

    if postgres:
        op.execute(CREATE_HISTORY)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')
        op.execute(
            f'CREATE TRIGGER {TRIGGER} AFTER INSERT OR UPDATE OF cvss_override, cvss_na, manual_severity '
            f'ON advisory_tracking FOR EACH ROW EXECUTE FUNCTION {FUNCTION}'
        )

    # Counts only.
    print(
        f"advisory_tracking: cvss_na and manual_severity added "
        f"({_count('SELECT count(*) FROM advisory_tracking')} rows, "
        f"{_count('SELECT count(*) FROM advisory_tracking WHERE cvss_override IS NOT NULL')} with a CVSS override)"
        + ('; history trigger added' if postgres else '; no trigger (not PostgreSQL)')
    )


def downgrade() -> None:
    postgres = op.get_bind().dialect.name == 'postgresql'

    na = _count('SELECT count(*) FROM advisory_tracking WHERE cvss_na')
    manual = _count('SELECT count(*) FROM advisory_tracking WHERE manual_severity IS NOT NULL')
    history = _count("SELECT count(*) FROM workflow_history WHERE kind IN ('advisory_cvss', 'advisory_severity')")
    if (na or manual or history) and os.environ.get('MANUAL_SEVERITY_DROP') != 'yes':
        raise RuntimeError(
            f'{na} CVSS N/A, {manual} manual severity and {history} history row(s) cannot be rebuilt: '
            'nothing changed. Set MANUAL_SEVERITY_DROP=yes to drop them.'
        )

    if postgres:
        op.execute(f'DROP TRIGGER IF EXISTS {TRIGGER} ON advisory_tracking')
        op.execute(f'DROP FUNCTION IF EXISTS {FUNCTION}')

    op.execute("DELETE FROM workflow_history WHERE kind IN ('advisory_cvss', 'advisory_severity')")
    with op.batch_alter_table('workflow_history') as batch:
        batch.drop_constraint('ck_workflow_history_kind', type_='check')
        batch.create_check_constraint('ck_workflow_history_kind', OLD_KINDS)

    # CVSS N/A leaves no override: back to the collected score.
    op.execute(
        'UPDATE advisory_tracking SET cvss_override_set_by = NULL, cvss_override_set_at = NULL '
        'WHERE cvss_na AND cvss_override IS NULL'
    )
    with op.batch_alter_table('advisory_tracking') as batch:
        batch.drop_constraint('ck_advisory_tracking_manual_severity', type_='check')
        batch.drop_column('manual_severity_set_at')
        batch.drop_column('manual_severity_set_by')
        batch.drop_column('manual_severity')
        batch.drop_column('cvss_na')

    print(f'advisory_tracking: {na} CVSS N/A and {manual} manual severities dropped; {history} history rows removed')
