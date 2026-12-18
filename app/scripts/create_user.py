from getpass import getpass

from app.db.session import (
    SessionLocal,
)
from app.services.auth import (
    create_user,
)
from app.services.roles import (
    ROLE_CVE,
    parse_role,
    role_label,
)


def main():
    print(
        "Create Security Monitor user"
    )
    print()

    username = input(
        "Full name: "
    ).strip()

    role_answer = input(
        "Role (CVE, Delivery or Control room) [CVE]: "
    ).strip()

    try:
        role = (
            parse_role(role_answer)
            if role_answer
            else ROLE_CVE
        )
    except ValueError as exc:
        print(f"Error: {exc}")
        raise SystemExit(1)

    password = getpass(
        "Password: "
    )

    password_confirm = getpass(
        "Confirm password: "
    )

    if password != password_confirm:
        print(
            "Passwords do not match."
        )
        raise SystemExit(1)

    db = SessionLocal()

    try:
        user = create_user(
            db,
            username=username,
            password=password,
            role=role,
        )

        print()
        print(
            "User created:"
        )
        print(
            f"ID: {user.id}"
        )
        print(
            f"Username: {user.username}"
        )
        print(
            f"Role: {role_label(user.role)}"
        )

    except ValueError as exc:
        print()
        print(
            f"Error: {exc}"
        )
        raise SystemExit(1)

    finally:
        db.close()


if __name__ == "__main__":
    main()