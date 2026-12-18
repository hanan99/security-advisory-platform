from datetime import (
    datetime,
    timedelta,
    timezone,
)
import hashlib
import secrets

from pwdlib import PasswordHash
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.db.models import (
    User,
    UserSession,
)
from app.services.assignments import open_assignment_count
from app.services.audit import (
    SYSTEM_USERNAME,
    add_audit_log,
)
from app.services.roles import (
    ASSIGNABLE_ROLES,
    ROLE_CVE,
    ROLES,
)


password_hash = PasswordHash.recommended()

SESSION_LIFETIME = timedelta(
    hours=12
)

MIN_PASSWORD_LENGTH = 12

# Upper bound so a huge submitted "password" can't make argon2 hashing a
# denial-of-service vector.
MAX_PASSWORD_LENGTH = 1024

# F7: after this many consecutive wrong passwords (login and
# change-password count together) the account is locked for
# LOCKOUT_DURATION. While locked, every password check fails with the
# same answer as a wrong password.
MAX_FAILED_ATTEMPTS = 7
LOCKOUT_DURATION = timedelta(
    minutes=15
)

# Checked against when the username doesn't exist, so an unknown user
# takes as long to reject as a wrong password (no timing hint about which
# usernames exist).
_DUMMY_PASSWORD_HASH = password_hash.hash(
    secrets.token_urlsafe(32)
)

WRONG_CURRENT_PASSWORD_MESSAGE = "The current password is incorrect."


class PasswordChangeError(ValueError):
    """A change-password request was rejected. The message is one of the
    fixed texts below -- safe to show, and never contains any submitted
    value."""


def normalize_username(
    username: str,
) -> str:
    return " ".join(
        username.strip().split()
    )


def hash_session_token(
    token: str,
) -> str:
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_user(
    db: Session,
    *,
    username: str,
    password: str,
    role: str = ROLE_CVE,
) -> User:
    if role not in ROLES:
        raise ValueError(
            f"Unknown role: {role}"
        )

    username = normalize_username(
        username
    )

    if not username:
        raise ValueError(
            "Username is required"
        )

    # Reserved: the audit log's name for automatic changes.
    if username.lower() == SYSTEM_USERNAME:
        raise ValueError(
            f'"{SYSTEM_USERNAME}" is a reserved name'
        )

    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            (
                "Password must contain "
                f"at least {MIN_PASSWORD_LENGTH} characters"
            )
        )

    existing = db.scalar(
        select(User).where(
            func.lower(User.username)
            == username.lower()
        )
    )

    if existing is not None:
        raise ValueError(
            (
                "A user with this name "
                "already exists"
            )
        )

    user = User(
        username=username,
        password_hash=(
            password_hash.hash(
                password
            )
        ),
        is_active=True,
        role=role,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


def find_user(
    db: Session,
    *,
    username: str,
) -> User | None:
    return db.scalar(
        select(User).where(
            func.lower(User.username)
            == normalize_username(username).lower()
        )
    )


class OpenAssignmentsError(ValueError):
    """The role can't be given while the user has open assignments."""

    def __init__(self, count: int):
        self.count = count
        super().__init__(
            f"{count} open assignment{'s' if count != 1 else ''}: reassign them first"
        )


def set_user_role(
    db: Session,
    *,
    user: User,
    role: str,
) -> bool:
    """Change a user's role, with its audit entry, in one transaction.
    False (and nothing written) when it already is that role. Takes
    effect on the user's next request: the role is read each time.
    OpenAssignmentsError (nothing written) for a role that can't be
    assigned (Control room) while the user has open assignments."""
    if role not in ROLES:
        raise ValueError(
            f"Unknown role: {role}"
        )

    old_role = user.role

    if old_role == role:
        return False

    # A role that can't be assigned (Control room) while they still have
    # open work: nobody would see it in their My Workspace any more.
    if role not in ASSIGNABLE_ROLES:
        open_items = open_assignment_count(db, user)
        if open_items:
            raise OpenAssignmentsError(open_items)

    user.role = role

    # Changed from the command line (set-user-role), not by a dashboard
    # user: recorded as "system".
    add_audit_log(
        db,
        user=None,
        action="ROLE_CHANGED",
        entity_type="USER",
        entity_id=user.id,
        changes={
            "role": {
                "old": old_role,
                "new": role,
            },
        },
    )

    db.commit()

    return True


def set_user_active(
    db: Session,
    *,
    user: User,
    active: bool,
) -> int | None:
    """Disable or enable a user, with its audit entry ("system"), in one
    transaction. Disabling also ends all the user's sessions at once.
    Returns how many sessions were ended, or None (and nothing written)
    when the user already is in that state.

    History is kept: notes, audit entries and assignments still point at
    the user and show their name; an inactive user can't log in and isn't
    offered in the assignee lists."""
    if user.is_active == active:
        return None

    user.is_active = active

    ended = 0
    if not active:
        ended = db.execute(
            delete(UserSession).where(
                UserSession.user_id == user.id
            )
        ).rowcount

    add_audit_log(
        db,
        user=None,
        action="ENABLED" if active else "DISABLED",
        entity_type="USER",
        entity_id=user.id,
        changes={
            "is_active": {
                "old": not active,
                "new": active,
            },
            "sessions_ended": ended,
        },
    )

    db.commit()

    return ended


def reset_password(
    db: Session,
    *,
    user: User,
    new_password: str,
) -> int:
    """Set a new password from the command line (reset-password), end all
    the user's sessions and clear any lockout, with its audit entry
    ("system"), in one transaction. Returns how many sessions were ended.

    No password or hash is ever logged, printed or put in the audit
    entry or an error message."""
    if len(new_password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            "The password must contain at least "
            f"{MIN_PASSWORD_LENGTH} characters"
        )

    if len(new_password) > MAX_PASSWORD_LENGTH:
        raise ValueError(
            "The password must contain at most "
            f"{MAX_PASSWORD_LENGTH} characters"
        )

    was_locked = (
        user.locked_until is not None
        or user.failed_login_attempts > 0
    )

    user.password_hash = password_hash.hash(
        new_password
    )
    user.failed_login_attempts = 0
    user.locked_until = None

    ended = db.execute(
        delete(UserSession).where(
            UserSession.user_id == user.id
        )
    ).rowcount

    add_audit_log(
        db,
        user=None,
        action="PASSWORD_RESET",
        entity_type="USER",
        entity_id=user.id,
        # Only the fact and its effect -- never any password or hash.
        changes={
            "sessions_ended": ended,
            "lockout_cleared": was_locked,
        },
    )

    db.commit()

    return ended


def authenticate_user(
    db: Session,
    *,
    username: str,
    password: str,
) -> User | None:
    username = normalize_username(
        username
    )

    user = db.scalar(
        select(User).where(
            func.lower(User.username)
            == username.lower()
        )
    )

    if (
        user is None
        or not user.is_active
    ):
        # Same argon2 cost as a real check, so the response time doesn't
        # reveal whether the username exists.
        _verify_hash(
            password=password,
            hashed=_DUMMY_PASSWORD_HASH,
        )
        return None

    now = datetime.now(
        timezone.utc
    )

    locked = _is_locked(
        user=user,
        now=now,
    )

    # Verified even when the account is locked, so a locked account
    # answers exactly like a wrong password -- same message, same time.
    valid = _verify_hash(
        password=password,
        hashed=user.password_hash,
    )

    if locked:
        # Attempts during a lock neither count nor extend it.
        return None

    if not valid:
        _record_failed_attempt(
            db,
            user=user,
            source="login",
        )
        return None

    _reset_failed_attempts(
        db,
        user=user,
    )

    return user


def change_password(
    db: Session,
    *,
    user: User,
    current_token: str,
    current_password: str,
    new_password: str,
    new_password_confirm: str,
) -> int:
    """Change the user's password and end all their other sessions,
    keeping the one identified by current_token. Returns how many other
    sessions were ended. Raises PasswordChangeError with a fixed, safe
    message when the request is rejected.

    No password (current or new) or password hash is ever stored outside
    users.password_hash, logged, or put in an error message."""
    now = datetime.now(
        timezone.utc
    )

    locked = _is_locked(
        user=user,
        now=now,
    )

    # Same slow argon2 check as login; also done while locked, so a lock
    # looks exactly like a wrong password.
    current_ok = _verify_hash(
        password=current_password,
        hashed=user.password_hash,
    )

    if locked:
        raise PasswordChangeError(
            WRONG_CURRENT_PASSWORD_MESSAGE
        )

    if not current_ok:
        # Wrong current passwords count toward the same lockout as
        # wrong logins: otherwise this route would let someone holding a
        # session guess the password without limit.
        _record_failed_attempt(
            db,
            user=user,
            source="change_password",
        )
        raise PasswordChangeError(
            WRONG_CURRENT_PASSWORD_MESSAGE
        )

    # The current password was right: that's a successful check.
    _reset_failed_attempts(
        db,
        user=user,
    )

    if new_password != new_password_confirm:
        raise PasswordChangeError(
            "The new passwords don't match."
        )

    if len(new_password) < MIN_PASSWORD_LENGTH:
        raise PasswordChangeError(
            "The new password must contain at least "
            f"{MIN_PASSWORD_LENGTH} characters."
        )

    if len(new_password) > MAX_PASSWORD_LENGTH:
        raise PasswordChangeError(
            "The new password must contain at most "
            f"{MAX_PASSWORD_LENGTH} characters."
        )

    # The current password was just verified, so comparing the strings
    # is exact (and cheaper than another argon2 check).
    if new_password == current_password:
        raise PasswordChangeError(
            "The new password must be different from the current one."
        )

    user.password_hash = password_hash.hash(
        new_password
    )

    # End every other session of this user, so a stolen session can't
    # outlive the password change. The current one (the browser making
    # this request) stays logged in.
    ended = db.execute(
        delete(UserSession).where(
            UserSession.user_id == user.id,
            UserSession.token_hash
            != hash_session_token(current_token),
        )
    ).rowcount

    add_audit_log(
        db,
        user=user,
        action="PASSWORD_CHANGED",
        entity_type="USER",
        entity_id=user.id,
        # Only the fact and its effect -- never any password or hash.
        changes={
            "other_sessions_ended": ended,
        },
    )

    # Password, session removal and audit entry are saved together.
    db.commit()

    return ended


def _verify_hash(
    *,
    password: str,
    hashed: str,
) -> bool:
    try:
        return password_hash.verify(
            password,
            hashed,
        )
    except Exception:
        return False


def _is_locked(
    *,
    user: User,
    now: datetime,
) -> bool:
    locked_until = user.locked_until

    if locked_until is None:
        return False

    # SQLite (tests) returns naive datetimes; Postgres returns aware ones.
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(
            tzinfo=timezone.utc
        )

    return locked_until > now


def _record_failed_attempt(
    db: Session,
    *,
    user: User,
    source: str,
) -> None:
    """Count one wrong password; lock the account when the count reaches
    MAX_FAILED_ATTEMPTS.

    The increment is a single UPDATE ... RETURNING, not read-modify-write
    in Python: the API runs several workers, and two wrong passwords
    arriving together must count as two. Postgres holds the row lock
    until commit, so concurrent attempts are applied one after another."""
    attempts = db.execute(
        update(User)
        .where(User.id == user.id)
        .values(
            failed_login_attempts=(
                User.failed_login_attempts + 1
            )
        )
        .returning(User.failed_login_attempts)
    ).scalar_one()

    if attempts >= MAX_FAILED_ATTEMPTS:
        locked_until = datetime.now(
            timezone.utc
        ) + LOCKOUT_DURATION

        # Conditional on the count still being at the limit: if two
        # workers both reach it, only the first locks (the second sees
        # the reset count), so there's exactly one audit entry per lock.
        # The count restarts at 0, giving 7 more tries after the lock.
        locked_now = db.execute(
            update(User)
            .where(
                User.id == user.id,
                User.failed_login_attempts
                >= MAX_FAILED_ATTEMPTS,
            )
            .values(
                failed_login_attempts=0,
                locked_until=locked_until,
            )
        ).rowcount

        if locked_now:
            add_audit_log(
                db,
                user=user,
                action="ACCOUNT_LOCKED",
                entity_type="USER",
                entity_id=user.id,
                changes={
                    "failed_attempts": MAX_FAILED_ATTEMPTS,
                    "locked_until": locked_until,
                    "source": source,
                },
            )

    db.commit()


def _reset_failed_attempts(
    db: Session,
    *,
    user: User,
) -> None:
    """A correct password clears the count and any expired lock."""
    if (
        user.failed_login_attempts == 0
        and user.locked_until is None
    ):
        return

    db.execute(
        update(User)
        .where(User.id == user.id)
        .values(
            failed_login_attempts=0,
            locked_until=None,
        )
    )
    db.commit()


def create_session(
    db: Session,
    *,
    user: User,
) -> tuple[str, UserSession]:
    raw_token = secrets.token_urlsafe(
        48
    )

    token_hash = hash_session_token(
        raw_token
    )

    now = datetime.now(
        timezone.utc
    )

    session = UserSession(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=(
            now
            + SESSION_LIFETIME
        ),
    )

    db.add(session)
    db.commit()
    db.refresh(session)

    return raw_token, session


def get_user_from_session(
    db: Session,
    *,
    token: str,
) -> User | None:
    if not token:
        return None

    token_hash = hash_session_token(
        token
    )

    now = datetime.now(
        timezone.utc
    )

    session = db.scalar(
        select(UserSession)
        .join(
            User,
            User.id
            == UserSession.user_id,
        )
        .where(
            UserSession.token_hash
            == token_hash,
            UserSession.expires_at
            > now,
            User.is_active.is_(True),
        )
    )

    if session is None:
        return None

    return session.user


def delete_session(
    db: Session,
    *,
    token: str,
) -> None:
    if not token:
        return

    token_hash = hash_session_token(
        token
    )

    session = db.scalar(
        select(UserSession).where(
            UserSession.token_hash
            == token_hash
        )
    )

    if session is None:
        return

    db.delete(session)
    db.commit()


def delete_expired_sessions(
    db: Session,
) -> int:
    now = datetime.now(
        timezone.utc
    )

    sessions = db.scalars(
        select(UserSession).where(
            UserSession.expires_at
            <= now
        )
    ).all()

    count = len(sessions)

    for session in sessions:
        db.delete(session)

    if sessions:
        db.commit()

    return count