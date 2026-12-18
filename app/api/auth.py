import os
from urllib.parse import parse_qs

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    status,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
)
from sqlalchemy.orm import Session

from app.db.models import User
from app.db.session import get_db
from app.services.workflow_history import set_actor
from app.services.roles import (
    READ_ONLY_MESSAGE,
    SET_OWN_ITEM_STATUS,
    has_permission,
    is_assignable,
    is_read_only,
    role_label,
    write_permission,
)
from app.services.auth import (
    SESSION_LIFETIME,
    PasswordChangeError,
    authenticate_user,
    change_password,
    create_session,
    delete_session,
    get_user_from_session,
)

CHANGE_PASSWORD_FIELDS = (
    "current_password",
    "new_password",
    "new_password_confirm",
)


router = APIRouter(
    prefix="/api/auth",
    tags=["auth"],
)

login_router = APIRouter()

COOKIE_NAME = "security_monitor_session"

COOKIE_SECURE = (
    os.getenv(
        "AUTH_COOKIE_SECURE",
        "false",
    ).lower()
    in {
        "1",
        "true",
        "yes",
    }
)

COOKIE_MAX_AGE = int(
    SESSION_LIFETIME.total_seconds()
)


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    token = request.cookies.get(
        COOKIE_NAME
    )

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    user = get_user_from_session(
        db,
        token=token,
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
        )

    # Who made the request's workflow changes (workflow_history).
    set_actor(db, user_id=user.id, name=user.username)

    return user


def enforce_write_permission(
    request: Request,
    db: Session = Depends(get_db),
) -> None:
    """App-wide guard (every route): a write request from a user whose
    role doesn't allow it gets 403, whatever the browser sends. Every
    POST / PUT / PATCH / DELETE needs "edit" unless
    roles.WRITE_ROUTE_PERMISSIONS says otherwise, so a new write route is
    protected without doing anything. Without a valid session it lets the
    request through to the route's own 401."""
    route = request.scope.get("route")
    path = getattr(route, "path", request.url.path)

    permission = write_permission(
        request.method,
        path,
    )

    if permission is None:
        return

    user = get_user_from_session(
        db,
        token=request.cookies.get(COOKIE_NAME) or "",
    )

    if user is None:
        return

    if not has_permission(user, permission):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=READ_ONLY_MESSAGE,
        )


@router.post("/login")
async def login(
    request: Request,
    db: Session = Depends(get_db),
):
    content_type = request.headers.get(
        "content-type",
        "",
    )

    if (
        "application/x-www-form-urlencoded"
        not in content_type
    ):
        raise HTTPException(
            status_code=415,
            detail=(
                "Expected "
                "application/x-www-form-urlencoded"
            ),
        )

    raw_body = await request.body()

    try:
        body = raw_body.decode(
            "utf-8"
        )
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid request body",
        )

    values = parse_qs(
        body,
        keep_blank_values=True,
    )

    username = values.get(
        "username",
        [""],
    )[0]

    password = values.get(
        "password",
        [""],
    )[0]

    user = authenticate_user(
        db,
        username=username,
        password=password,
    )

    if user is None:
        return RedirectResponse(
            url="/login?error=1",
            status_code=303,
        )

    # Remove the previous session for this
    # browser if it already has one.
    old_token = request.cookies.get(
        COOKIE_NAME
    )

    if old_token:
        delete_session(
            db,
            token=old_token,
        )

    raw_token, _ = create_session(
        db,
        user=user,
    )

    response = RedirectResponse(
        url="/",
        status_code=303,
    )

    response.set_cookie(
        key=COOKIE_NAME,
        value=raw_token,
        max_age=COOKIE_MAX_AGE,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        path="/",
    )

    return response


@router.post("/logout")
def logout(
    request: Request,
    db: Session = Depends(get_db),
):
    token = request.cookies.get(
        COOKIE_NAME
    )

    if token:
        delete_session(
            db,
            token=token,
        )

    response = RedirectResponse(
        url="/login",
        status_code=303,
    )

    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
    )

    return response


@router.post("/change-password")
async def change_password_route(
    request: Request,
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):
    # The JSON body is read by hand instead of through a Pydantic model:
    # FastAPI's automatic 422 validation errors echo the submitted values
    # back, which here would be passwords. Every rejection below uses a
    # fixed message that contains none of the input.
    try:
        payload = await request.json()
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid request body",
        )

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=400,
            detail="Invalid request body",
        )

    values: dict[str, str] = {}

    for field in CHANGE_PASSWORD_FIELDS:
        value = payload.get(
            field,
            "",
        )

        if not isinstance(value, str):
            raise HTTPException(
                status_code=400,
                detail="Invalid request body",
            )

        values[field] = value

    # The session making this request is the one kept logged in.
    current_token = request.cookies.get(
        COOKIE_NAME
    ) or ""

    try:
        # argon2 is deliberately slow; running it in a worker thread keeps
        # this async route from blocking other requests meanwhile.
        other_sessions_ended = await run_in_threadpool(
            change_password,
            db,
            user=current_user,
            current_token=current_token,
            current_password=values["current_password"],
            new_password=values["new_password"],
            new_password_confirm=values["new_password_confirm"],
        )
    except PasswordChangeError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    return {
        "other_sessions_ended": other_sessions_ended,
    }


@router.get("/check")
def check_auth(
    current_user: User = Depends(
        get_current_user
    ),
):
    return JSONResponse(
        {
            "authenticated": True,
            "user_id": current_user.id,
            "username": current_user.username,
            "role": current_user.role,
            "role_label": role_label(current_user.role),
            "read_only": is_read_only(current_user),
        "can_set_own_item_status": has_permission(
            current_user,
            SET_OWN_ITEM_STATUS,
        ),
        }
    )


@router.get("/me")
def get_me(
    current_user: User = Depends(
        get_current_user
    ),
):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "role": current_user.role,
        "role_label": role_label(current_user.role),
        "read_only": is_read_only(current_user),
        "can_set_own_item_status": has_permission(
            current_user,
            SET_OWN_ITEM_STATUS,
        ),
        # Control room users are never given work: no My Workspace.
        "can_be_assigned": is_assignable(current_user),
    }


@login_router.get(
    "/login",
    response_class=HTMLResponse,
    include_in_schema=False,
)
def login_page(
    request: Request,
    db: Session = Depends(get_db),
):
    token = request.cookies.get(
        COOKIE_NAME
    )

    if token:
        user = get_user_from_session(
            db,
            token=token,
        )

        if user is not None:
            return RedirectResponse(
                url="/",
                status_code=303,
            )

    has_error = (
        request.query_params.get(
            "error"
        )
        == "1"
    )

    error_html = ""

    if has_error:
        error_html = """
        <div class="error">
            Incorrect name or password.
        </div>
        """

    return HTMLResponse(
        f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta
        name="viewport"
        content="width=device-width, initial-scale=1"
    >

    <title>Security Monitor Login</title>

    <script>
        // Light / dark like the dashboard: its choice in this browser
        // (localStorage "theme", set by the sidebar's sun / moon), else
        // the system setting. Before the page is drawn, so no flash.
        (function () {{
            var saved = null;
            try {{ saved = localStorage.getItem("theme"); }} catch (e) {{}}
            var dark = saved === "dark" || (saved !== "light"
                && window.matchMedia("(prefers-color-scheme: dark)").matches);
            document.documentElement.className = dark ? "dark" : "light";
        }})();
    </script>

    <style>
        /* WCAG AA in both modes: text at least 4.5:1, borders and the
           focus ring at least 3:1. */
        :root, .light {{
            color-scheme: light;
            --page: #f5f7fa;
            --card: #ffffff;
            --card-border: #e5e7eb;
            --text: #1f2937;
            --muted: #4b5563;
            --input-bg: #ffffff;
            --input-border: #6b7280;
            --accent: #1d4ed8;
            --accent-hover: #1e40af;
            --on-accent: #ffffff;
            --focus: #1d4ed8;
            --error-bg: #fef2f2;
            --error-text: #991b1b;
            --shadow: rgba(0, 0, 0, 0.08);
        }}

        .dark {{
            color-scheme: dark;
            --page: #111113;
            --card: #18191b;
            --card-border: #363a3f;
            --text: #edeef0;
            --muted: #b0b4ba;
            --input-bg: #111113;
            --input-border: #8d919b;
            --accent: #3b82f6;
            --accent-hover: #60a5fa;
            --on-accent: #0b1120;
            --focus: #93c5fd;
            --error-bg: #3b1219;
            --error-text: #ffb3b3;
            --shadow: rgba(0, 0, 0, 0.4);
        }}

        * {{
            box-sizing: border-box;
        }}

        body {{
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            background: var(--page);
            font-family:
                Arial,
                Helvetica,
                sans-serif;
            color: var(--text);
        }}

        .login-card {{
            position: relative;
            width: min(
                420px,
                calc(100% - 32px)
            );
            background: var(--card);
            border: 1px solid var(--card-border);
            border-radius: 12px;
            padding: 32px;
            box-shadow:
                0 10px 30px
                var(--shadow);
        }}

        h1 {{
            margin: 0 0 8px 0;
            font-size: 24px;
            padding-right: 44px;
        }}

        .subtitle {{
            margin: 0 0 28px 0;
            color: var(--muted);
            font-size: 14px;
        }}

        label {{
            display: block;
            margin-bottom: 6px;
            font-weight: 600;
            font-size: 14px;
        }}

        input {{
            width: 100%;
            padding: 11px 12px;
            margin-bottom: 18px;
            background: var(--input-bg);
            color: var(--text);
            border: 1px solid var(--input-border);
            border-radius: 7px;
            font-size: 15px;
        }}

        input:focus-visible,
        button:focus-visible {{
            outline: 2px solid var(--focus);
            outline-offset: 2px;
        }}

        button[type="submit"] {{
            width: 100%;
            padding: 11px 14px;
            border: 0;
            border-radius: 7px;
            background: var(--accent);
            color: var(--on-accent);
            font-size: 15px;
            font-weight: 600;
            cursor: pointer;
        }}

        button[type="submit"]:hover {{
            background: var(--accent-hover);
        }}

        .mode-toggle {{
            position: absolute;
            top: 24px;
            right: 24px;
            width: 36px;
            height: 36px;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 0;
            border: 1px solid var(--input-border);
            border-radius: 8px;
            background: transparent;
            color: var(--text);
            cursor: pointer;
        }}

        .mode-toggle svg {{
            width: 18px;
            height: 18px;
        }}

        /* The current mode, like the dashboard's button. */
        .dark .icon-sun,
        .light .icon-moon {{
            display: none;
        }}

        .error {{
            padding: 10px 12px;
            margin-bottom: 18px;
            border-radius: 7px;
            background: var(--error-bg);
            color: var(--error-text);
            font-size: 14px;
        }}
    </style>
</head>

<body>
    <main class="login-card">
        <button
            type="button"
            class="mode-toggle"
            aria-label="Switch between light and dark mode"
            title="Light / dark mode"
        >
            <svg class="icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>
            </svg>
            <svg class="icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <circle cx="12" cy="12" r="4"/>
                <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>
            </svg>
        </button>

        <h1>Security Advisory Monitor</h1>

        <p class="subtitle">
            Sign in with your analyst account.
        </p>

        {error_html}

        <form
            action="/api/auth/login"
            method="post"
        >
            <label for="username">
                Name
            </label>

            <input
                id="username"
                name="username"
                type="text"
                autocomplete="username"
                required
                autofocus
            >

            <label for="password">
                Password
            </label>

            <input
                id="password"
                name="password"
                type="password"
                autocomplete="current-password"
                required
            >

            <button type="submit">
                Sign in
            </button>
        </form>
    </main>

    <script>
        document.querySelector(".mode-toggle").addEventListener("click", function () {{
            var mode = document.documentElement.className === "dark" ? "light" : "dark";
            document.documentElement.className = mode;
            try {{ localStorage.setItem("theme", mode); }} catch (e) {{}}
        }});
    </script>
</body>
</html>
        """
    )
