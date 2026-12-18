from datetime import (
    date,
    datetime,
)
from decimal import Decimal
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    AuditLog,
    User,
)


def _json_safe(
    value: Any,
) -> Any:
    if value is None:
        return None

    if isinstance(
        value,
        (str, int, float, bool),
    ):
        return value

    if isinstance(
        value,
        Decimal,
    ):
        return str(value)

    if isinstance(
        value,
        (date, datetime),
    ):
        return value.isoformat()

    if isinstance(
        value,
        dict,
    ):
        return {
            str(key): _json_safe(item)
            for key, item in value.items()
        }

    if isinstance(
        value,
        (list, tuple, set),
    ):
        return [
            _json_safe(item)
            for item in value
        ]

    return str(value)


# F4: audit entries about clients (entity types CLIENT, CLIENT_VENDOR,
# CLIENT_CVE_TRACKING, and any later CLIENT_*) record who, when, which
# client and WHICH fields changed -- but only these fields keep their
# values. Every other field (name, contract number/type, fee, contact
# name/email/phone, notes, remediation notes, SLA text, and any field
# added later) is stored as REDACTED. An allowlist, so a new free-text
# field can't leak by being forgotten here.
CLIENT_SAFE_FIELDS = frozenset({
    "contract_start",
    "contract_end",
    "priority",
    "analysis_enabled",
    "remediation_enabled",
    "is_affected",
    "not_affected",
    "is_primary",
    "status",
    "id",
    "vendor_id",
    "vendor_name",
    # Client work assignments (CLIENT_ASSIGNMENT): ids and the stage only.
    "advisory_id",
    "client_id",
    "assignee_id",
    "stage",
    # Planned patch dates (CLIENT_PATCH_SCHEDULE, trial): dates only;
    # the note's text never, just whether it changed.
    "starts_at",
    "ends_at",
    "slots",
    "note_changed",
    "cancelled",
    # Remediation time per client + advisory (CLIENT_ITEM_TIME; before:
    # per CVE, CLIENT_CVE_TIME with the CVE's database id): minutes only.
    "minutes",
    "cve_id",
    # A status set on every CVE of an advisory at once (CLIENT_ITEM_STATUS,
    # CLIENT_CVE_TRACKING): how many CVEs changed.
    "cve_count",
    # Notes per client + advisory + CVE (CLIENT_CVE_VERSION_NOTE): only
    # that the text changed (note_changed, above) or was cleared.
    "cleared",
})

# Keys that only give the entry its shape; their contents are checked
# field by field.
CLIENT_STRUCTURE_KEYS = frozenset({
    "created",
    "deleted",
    "old",
    "new",
    "contacts",
    "vendors",
})

REDACTED = "[redacted]"


def is_client_entity(
    entity_type: str,
) -> bool:
    return entity_type.upper().startswith(
        "CLIENT"
    )


def _redact_value(
    value: Any,
) -> Any:
    """A sensitive field's value: empty stays empty (so "was set" /
    "was cleared" is still visible), anything else becomes REDACTED. An
    {"old", "new"} change keeps its shape."""
    if value is None:
        return None

    if (
        isinstance(value, dict)
        and value
        and set(value) <= {"old", "new"}
    ):
        return {
            key: _redact_value(item)
            for key, item in value.items()
        }

    return REDACTED


def redact_client_changes(
    value: Any,
) -> Any:
    """The changes of a client audit entry with every value outside
    CLIENT_SAFE_FIELDS redacted (expects _json_safe output)."""
    if isinstance(value, list):
        return [
            redact_client_changes(item)
            for item in value
        ]

    if not isinstance(value, dict):
        # A bare value outside any field (shouldn't happen): not kept.
        return _redact_value(value)

    redacted = {}

    for key, item in value.items():
        if key in CLIENT_STRUCTURE_KEYS:
            redacted[key] = redact_client_changes(
                item
            )
        elif key in CLIENT_SAFE_FIELDS:
            redacted[key] = item
        else:
            redacted[key] = _redact_value(
                item
            )

    return redacted


def build_audit_changes(
    old_values: dict[str, Any],
    new_values: dict[str, Any],
) -> dict[str, Any]:
    old_values = _json_safe(
        old_values
    )

    new_values = _json_safe(
        new_values
    )

    changes = {}

    keys = (
        set(old_values)
        | set(new_values)
    )

    for key in sorted(keys):
        old = old_values.get(key)
        new = new_values.get(key)

        if old != new:
            changes[key] = {
                "old": old,
                "new": new,
            }

    return changes


# The name on audit entries the application writes by itself (e.g. the
# automatic advisory workflow changes); they have no user_id.
SYSTEM_USERNAME = "system"


def add_audit_log(
    db: Session,
    *,
    user: User | None,
    action: str,
    entity_type: str,
    entity_id: str | int | None,
    changes: dict[str, Any] | None = None,
) -> AuditLog:
    if changes is not None:
        changes = _json_safe(changes)

        # F4: enforced here, for every caller, so no client value can
        # reach audit_logs by a call site forgetting it.
        if is_client_entity(entity_type):
            changes = redact_client_changes(
                changes
            )

    # user=None: a change the system made by itself.
    audit_log = AuditLog(
        user_id=user.id if user is not None else None,
        username=(
            user.username
            if user is not None
            else SYSTEM_USERNAME
        ),
        action=action,
        entity_type=entity_type,
        entity_id=(
            str(entity_id)
            if entity_id is not None
            else None
        ),
        changes=changes,
    )

    db.add(audit_log)

    return audit_log