"""add advisory_events.visible_change ("real" changes for Today's CVEs)

Revision ID: d4a7b2e9c1f3
Revises: c5d8e2f1a9b4
Create Date: 2026-10-08 15:00:00.000000

An update event is a "real" change when it changed more than the vendor's
raw source_data (title, description, CVSS, severity, dates, CVEs or
products). The dashboard's Today's CVEs and the Advisories page's
"Detected today" count only those. Deciding that from `changes` on every
read means parsing large JSON (Ubuntu updates carry whole package
lists), so the answer is stored once per event instead: new events get
it from app/services/advisory_persistence.py, existing ones here.

Adds the column (NOT NULL, default true: created events and every other
update are visible), then sets it to false for existing "updated" events
whose only changed field is source_data. Prints counts only.

Downgrade drops the column; nothing else changes.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd4a7b2e9c1f3'
down_revision: Union[str, Sequence[str], None] = 'c5d8e2f1a9b4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen copy of advisory_persistence.INVISIBLE_CHANGE_FIELDS at the time
# of this migration: a migration must keep doing what it did, whatever
# the app code becomes.
INVISIBLE_CHANGE_FIELDS = frozenset({"source_data"})

advisory_events = sa.table(
    'advisory_events',
    sa.column('id', sa.Integer),
    sa.column('event_type', sa.String),
    sa.column('changes', sa.JSON),
    sa.column('visible_change', sa.Boolean),
)


def upgrade() -> None:
    """Add visible_change and set it for the existing events."""
    op.add_column(
        'advisory_events',
        sa.Column(
            'visible_change',
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )

    bind = op.get_bind()

    if bind.dialect.name == 'postgresql':
        # One statement; json_object_keys only reads the top-level keys.
        result = bind.execute(sa.text(
            """
            UPDATE advisory_events
            SET visible_change = false
            WHERE event_type = 'updated'
              AND NOT EXISTS (
                  SELECT 1
                  FROM json_object_keys(
                      COALESCE(changes, '{}'::json)
                  ) AS field
                  WHERE field <> ALL(:invisible)
              )
            """
        ), {"invisible": sorted(INVISIBLE_CHANGE_FIELDS)})
        hidden = result.rowcount
    else:
        hidden = 0
        rows = bind.execute(
            sa.select(advisory_events.c.id, advisory_events.c.changes)
            .where(advisory_events.c.event_type == 'updated')
        ).all()
        for row_id, changes in rows:
            if not any(
                field not in INVISIBLE_CHANGE_FIELDS
                for field in changes or {}
            ):
                bind.execute(
                    advisory_events.update()
                    .where(advisory_events.c.id == row_id)
                    .values(visible_change=False)
                )
                hidden += 1

    # Counts only.
    print(f"visible_change: {hidden} existing update events changed only source_data")


def downgrade() -> None:
    """Drop the column."""
    op.drop_column('advisory_events', 'visible_change')
