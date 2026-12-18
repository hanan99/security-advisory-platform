"""Change a dashboard user's role (CVE, Delivery or Control room).

    sudo bash set-user-role.sh

Asks for the user's name, shows their current role, asks for the new one
and a confirmation. The change and its audit entry are saved together;
it applies from the user's next request. Control room is refused while
the user still has open assignments ("N open assignments: reassign them
first"; checked before the confirmation and again when saving).
"""

from app.db.session import (
    SessionLocal,
)
from app.services.assignments import open_assignment_count
from app.services.auth import (
    OpenAssignmentsError,
    find_user,
    set_user_role,
)
from app.services.roles import (
    ASSIGNABLE_ROLES,
    parse_role,
    role_label,
)


def main():
    print(
        "Change Security Monitor user role"
    )
    print()

    username = input(
        "Full name: "
    ).strip()

    db = SessionLocal()

    try:
        user = find_user(
            db,
            username=username,
        )

        if user is None:
            print("Error: no user with this name.")
            raise SystemExit(1)

        print(
            f"Current role: {role_label(user.role)}"
        )

        try:
            role = parse_role(
                input("New role (CVE, Delivery or Control room): ")
            )
        except ValueError as exc:
            print(f"Error: {exc}")
            raise SystemExit(1)

        if role == user.role:
            print("No change: the user already has this role.")
            return

        if role not in ASSIGNABLE_ROLES:
            open_items = open_assignment_count(db, user)
            if open_items:
                print(f"Error: {OpenAssignmentsError(open_items)}")
                print("Nothing changed. Their open items: Workflow page, Employee = this user.")
                raise SystemExit(1)

        answer = input(
            f"Change {user.username} from {role_label(user.role)} "
            f"to {role_label(role)}? [y/N]: "
        ).strip().lower()

        if answer not in ("y", "yes"):
            print("Cancelled; nothing changed.")
            raise SystemExit(1)

        try:
            set_user_role(
                db,
                user=user,
                role=role,
            )
        except OpenAssignmentsError as exc:
            # Assigned in the meantime.
            print(f"Error: {exc}")
            print("Nothing changed.")
            raise SystemExit(1)

        db.refresh(user)

        print()
        print(
            f"Role changed: {user.username} is now {role_label(user.role)}."
        )

    finally:
        db.close()


if __name__ == "__main__":
    main()
