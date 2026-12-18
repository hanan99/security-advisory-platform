"""Reset a dashboard user's forgotten password.

    sudo bash reset-password.sh

Asks for the user's name and the new password (twice, hidden, at least
12 characters). Ends all the user's sessions and clears any lockout. The
password is never printed or logged; the audit entry ("system") records
only that it was reset.
"""

from getpass import getpass

from app.db.session import (
    SessionLocal,
)
from app.services.auth import (
    MIN_PASSWORD_LENGTH,
    find_user,
    reset_password,
)
from app.services.roles import (
    role_label,
)


def main():
    print(
        "Reset Security Monitor user password"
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
        if not user.is_active:
            print("Note: this account is disabled; it stays disabled.")

        password = getpass(
            f"New password (at least {MIN_PASSWORD_LENGTH} characters): "
        )

        password_confirm = getpass(
            "Confirm new password: "
        )

        if password != password_confirm:
            print("Passwords do not match; nothing changed.")
            raise SystemExit(1)

        try:
            ended = reset_password(
                db,
                user=user,
                new_password=password,
            )
        except ValueError as exc:
            print(f"Error: {exc}; nothing changed.")
            raise SystemExit(1)

        print()
        print(
            f"Password reset for {user.username}; "
            f"{ended} session(s) ended, lockout cleared."
        )

    finally:
        db.close()


if __name__ == "__main__":
    main()
