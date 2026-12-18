"""redact sensitive client values in existing audit log entries (F4)

Revision ID: c5d8e2f1a9b4
Revises: 7c3e91a2d4b5
Create Date: 2026-10-06 16:00:00.000000

Audit entries about clients (entity types CLIENT, CLIENT_VENDOR,
CLIENT_CVE_TRACKING) written before F4 hold client values in plain text.
This rewrites them the way app/services/audit.py now writes new ones:
only the fields in SAFE_FIELDS keep their values; every other field keeps
its name and becomes "[redacted]" (an empty value stays empty). Who,
when, which client and which fields changed are unchanged.

Only rows whose redacted form differs are updated; it prints how many,
never a value. Safe to run again (redacted rows don't change).

Downgrade is a no-op: the removed values can't be recreated. To get them
back, restore audit_logs from the dump taken before the upgrade (see the
deploy steps).
"""
from typing import Any, Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c5d8e2f1a9b4'
down_revision: Union[str, Sequence[str], None] = '7c3e91a2d4b5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen copy of the rule in app/services/audit.py at the time of this
# migration (CLIENT_SAFE_FIELDS, CLIENT_STRUCTURE_KEYS): a migration must
# keep doing what it did, whatever the app code becomes.
SAFE_FIELDS = frozenset({
    "contract_start",
    "contract_end",
    "priority",
    "analysis_enabled",
    "remediation_enabled",
    "is_affected",
    "status",
    "id",
    "vendor_id",
    "vendor_name",
})

STRUCTURE_KEYS = frozenset({
    "created",
    "deleted",
    "old",
    "new",
    "contacts",
    "vendors",
})

REDACTED = "[redacted]"


def _redact_value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, dict) and value and set(value) <= {"old", "new"}:
        return {key: _redact_value(item) for key, item in value.items()}
    return REDACTED


def redact(value: Any) -> Any:
    if isinstance(value, list):
        return [redact(item) for item in value]
    if not isinstance(value, dict):
        return _redact_value(value)
    redacted = {}
    for key, item in value.items():
        if key in STRUCTURE_KEYS:
            redacted[key] = redact(item)
        elif key in SAFE_FIELDS:
            redacted[key] = item
        else:
            redacted[key] = _redact_value(item)
    return redacted


audit_logs = sa.table(
    'audit_logs',
    sa.column('id', sa.Integer),
    sa.column('entity_type', sa.String),
    sa.column('changes', sa.JSON),
)


def upgrade() -> None:
    """Redact client values in existing audit entries."""
    bind = op.get_bind()

    rows = bind.execute(
        sa.select(audit_logs.c.id, audit_logs.c.changes)
        .where(sa.func.upper(audit_logs.c.entity_type).like('CLIENT%'))
        .where(audit_logs.c.changes.is_not(None))
    ).all()

    changed = 0
    for row_id, changes in rows:
        redacted = redact(changes)
        if redacted != changes:
            bind.execute(
                audit_logs.update()
                .where(audit_logs.c.id == row_id)
                .values(changes=redacted)
            )
            changed += 1

    # Counts only -- never a value.
    print(f"F4: {len(rows)} client audit rows checked, {changed} redacted")


def downgrade() -> None:
    """No-op: redacted values can't be recreated (restore from the
    pre-upgrade dump of audit_logs instead)."""
    print("F4: downgrade changes nothing; restore audit_logs from the pre-upgrade dump to get the old values back")
