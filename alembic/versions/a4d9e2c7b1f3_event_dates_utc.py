"""advisory events: vendor dates in their changes marked as UTC

Revision ID: a4d9e2c7b1f3
Revises: f1c8a3d5b7e9
Create Date: 2026-10-13 09:00:00.000000

An "updated" event keeps the old and new published_at / updated_at in
its changes (JSON). They were written as UTC without the zone
("2026-10-12T13:26:00"), which reads like Italian time; the code now
writes "2026-10-12T13:26:00+00:00". This adds "+00:00" to the existing
ones -- the same instant, only marked.

Only for the vendors whose times were checked to be UTC (or date-only,
stored as midnight UTC); events of any other vendor are left as they
are and counted. advisories.published_at / updated_at are timestamptz
and already hold the right instant for all these vendors, so no advisory
row changes. No event is added or removed, and detected_at and
visible_change stay as they are, so nothing new shows in Today's CVEs.

Prints counts only. Downgrade removes the "+00:00" again (also from
events written since, the format the old code writes).
"""
import json
from datetime import datetime
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a4d9e2c7b1f3'
down_revision: Union[str, Sequence[str], None] = 'f1c8a3d5b7e9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


DATE_FIELDS = ('published_at', 'updated_at')
UTC_SUFFIX = '+00:00'

# Vendors (vendors.name) whose stored dates are UTC, as checked in
# October 2026: an explicit zone in the source (Cisco +0000, Microsoft,
# Veeam, Fortinet CSAF/RSS, Ubuntu CVE updated_at), times documented or
# checked as UTC (Citrix, Ubuntu notices, NVD / cve.org records used by
# Ivanti, ManageEngine, Rubrik, Ruckus, Trend Micro), epoch values (HPE),
# or date-only values stored as midnight UTC (Commvault, HPE, Nutanix,
# Palo Alto Networks, QNAP, VMware).
UTC_VENDORS = (
    'Cisco', 'CITRIX', 'Commvault', 'Fortinet', 'HPE', 'Ivanti',
    'ManageEngine', 'Microsoft', 'Nutanix', 'Palo Alto Networks', 'QNAP',
    'Rubrik', 'Ruckus', 'Trend Micro', 'Ubuntu', 'Veeam', 'VMware',
)


def _mark_utc(value):
    """value with "+00:00" when it's a date without a zone."""
    if not isinstance(value, str):
        return value
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return value
    return value + UTC_SUFFIX if parsed.tzinfo is None else value


def _unmark_utc(value):
    if isinstance(value, str) and value.endswith(UTC_SUFFIX):
        try:
            datetime.fromisoformat(value)
        except ValueError:
            return value
        return value[: -len(UTC_SUFFIX)]
    return value


def _rewrite(convert, vendors: tuple[str, ...] | None) -> tuple[int, int]:
    """(events changed, events with dates left as they are)."""
    bind = op.get_bind()
    query = (
        "SELECT e.id, CAST(e.changes AS TEXT), v.name IN :vendors AS certain"
        " FROM advisory_events e"
        " JOIN advisories a ON a.id = e.advisory_id"
        " JOIN vendors v ON v.id = a.vendor_id"
        " WHERE e.changes IS NOT NULL"
        # A cheap first filter (also matches the words inside raw
        # source_data; the keys are checked below).
        "   AND (CAST(e.changes AS TEXT) LIKE '%published_at%'"
        "     OR CAST(e.changes AS TEXT) LIKE '%updated_at%')"
    )
    rows = bind.execute(
        sa.text(query).bindparams(sa.bindparam('vendors', expanding=True)),
        {'vendors': list(vendors or UTC_VENDORS)},
    ).all()

    changed = skipped = 0
    for event_id, raw, certain in rows:
        changes = json.loads(raw)
        if not isinstance(changes, dict) or not any(
            isinstance(changes.get(field), dict) for field in DATE_FIELDS
        ):
            continue
        if vendors is not None and not certain:
            skipped += 1
            continue
        before = json.dumps(changes, sort_keys=True)
        for field in DATE_FIELDS:
            change = changes.get(field)
            if isinstance(change, dict):
                for side in ('old', 'new'):
                    if side in change:
                        change[side] = convert(change[side])
        if json.dumps(changes, sort_keys=True) != before:
            bind.execute(
                sa.text('UPDATE advisory_events SET changes = CAST(:changes AS json) WHERE id = :id'),
                {'id': event_id, 'changes': json.dumps(changes)},
            )
            changed += 1
    return changed, skipped


def upgrade() -> None:
    changed, skipped = _rewrite(_mark_utc, UTC_VENDORS)
    print(f'advisory_events: {changed} events had their vendor dates marked as UTC')
    print(f'advisory_events: {skipped} events of vendors not checked left unchanged')
    print('advisories: 0 rows changed (published_at / updated_at already UTC)')


def downgrade() -> None:
    changed, _ = _rewrite(_unmark_utc, None)
    print(f'advisory_events: {changed} events had "+00:00" removed from their vendor dates')
