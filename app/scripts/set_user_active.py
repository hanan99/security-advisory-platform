"""Disable or enable a dashboard user.

    sudo bash disable-user.sh
    sudo bash enable-user.sh

Asks for the user's name, shows their name and role, asks for a
confirmation. Disabling ends all the user's sessions at once and stops
login; their history, notes and assignments stay. The change and its
audit entry ("system") are saved together.
"""

import sys

from app.db.session import (
    SessionLocal,
)
from app.services.auth import (
    find_user,
    set_user_active,
)
from app.services.roles import (
    role_label,
)


def main(argv: list[str]) -> None:
    if argv not in (["disable"], ["enable"]):
        print("usage: python -m app.scripts.set_user_active disable|enable")
        raise SystemExit(2)

    active = argv[0] == "enable"
    verb = "Enable" if active else "Disable"

    print(
        f"{verb} Security Monitor user"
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

        print(f"Name: {user.username}")
        print(f"Role: {role_label(user.role)}")
        print(f"Status: {'active' if user.is_active else 'disabled'}")

        if user.is_active == active:
            print(
                "No change: the user is already "
                f"{'active' if active else 'disabled'}."
            )
            return

        answer = input(
            f"{verb} {user.username}? [y/N]: "
        ).strip().lower()

        if answer not in ("y", "yes"):
            print("Cancelled; nothing changed.")
            raise SystemExit(1)

        ended = set_user_active(
            db,
            user=user,
            active=active,
        )

        db.refresh(user)

        print()
        if active:
            print(f"Enabled: {user.username} can log in again.")
        else:
            print(
                f"Disabled: {user.username} can no longer log in; "
                f"{ended} session(s) ended."
            )

    finally:
        db.close()


if __name__ == "__main__":
    main(sys.argv[1:])
