"""User roles and what each one may change.

Stored values are "cve", "delivery" and "control_room" (users.role);
people see the labels. A role's permissions are the only thing deciding what it may
change -- the API's write guard (app/api/auth.py, enforce_write_permission)
and the dashboard both ask here.

- "edit": any change through the API (the default for every write route).
- "set_own_item_status": change the workflow status of an item whose
  current stage is assigned to you. Delivery doesn't have it yet; giving
  it to them is adding it to PERMISSIONS["delivery"].

Control room (control room managers): read-only like Delivery, and also
never assignable -- left out of the assignee list (/api/users/), refused
by the assignment route (400), no My Workspace. A user can only become
Control room once they have no open assignments (set_user_role).
"""

from app.db.models import User

ROLE_CVE = "cve"
ROLE_DELIVERY = "delivery"
ROLE_CONTROL_ROOM = "control_room"

ROLES = (ROLE_CVE, ROLE_DELIVERY, ROLE_CONTROL_ROOM)

ROLE_LABELS = {
    ROLE_CVE: "CVE",
    ROLE_DELIVERY: "Delivery",
    ROLE_CONTROL_ROOM: "Control room",
}

# Roles whose users can be given work (either stage of a client item).
ASSIGNABLE_ROLES = frozenset({ROLE_CVE, ROLE_DELIVERY})

EDIT = "edit"
SET_OWN_ITEM_STATUS = "set_own_item_status"

PERMISSIONS: dict[str, frozenset[str]] = {
    ROLE_CVE: frozenset({EDIT, SET_OWN_ITEM_STATUS}),
    ROLE_DELIVERY: frozenset(),
    ROLE_CONTROL_ROOM: frozenset(),
}

# Write routes (method, path template) that need something other than
# "edit". None: open to every logged-in user (or to no one logged in:
# login). Every other POST / PUT / PATCH / DELETE route needs "edit".
WRITE_ROUTE_PERMISSIONS: dict[tuple[str, str], str | None] = {
    ("POST", "/api/auth/login"): None,
    ("POST", "/api/auth/logout"): None,
    ("POST", "/api/auth/change-password"): None,
    # The route itself also checks the item is assigned to the user when
    # they don't have "edit".
    ("PUT", "/api/workflow/{advisory_id}/{client_id}/status"): SET_OWN_ITEM_STATUS,
}

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

READ_ONLY_MESSAGE = "Your account is read-only."


def has_permission(user: User, permission: str) -> bool:
    # An unknown role has no permissions.
    return permission in PERMISSIONS.get(user.role, frozenset())


def is_read_only(user: User) -> bool:
    return not has_permission(user, EDIT)


def is_assignable(user: User) -> bool:
    return user.role in ASSIGNABLE_ROLES


def role_label(role: str) -> str:
    return ROLE_LABELS.get(role, role)


def parse_role(value: str) -> str:
    """A stored role from what someone typed ("CVE", "delivery",
    "Control room", "control_room", ...)."""
    wanted = " ".join(value.split()).casefold()
    for role, label in ROLE_LABELS.items():
        if wanted in (role, label.casefold()):
            return role
    raise ValueError(
        "Role must be one of: " + ", ".join(ROLE_LABELS.values())
    )


def write_permission(method: str, path: str) -> str | None:
    """What a request needs: None for reads and the open write routes."""
    if method.upper() in READ_METHODS:
        return None
    return WRITE_ROUTE_PERMISSIONS.get((method.upper(), path), EDIT)
