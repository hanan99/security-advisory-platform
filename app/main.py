import logging

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from app.services.client_crypto import ClientDataKeyError

from app.api.advisories import router as advisories_router
from app.api.monitored_products import (
    router as monitored_products_router,
)

from app.api.products import (
    router as products_router,
)

from app.api.advisory_events import (
    router as advisory_events_router,
)

from app.api.advisory_tracking import (
    router as advisory_tracking_router,
)

from app.api.advisory_notes import (
    router as advisory_notes_router,
)
from app.api.advisory_products import (
    router as advisory_products_router,
)
from app.api.assignments import (
    router as assignments_router,
)
from app.api.users import (
    router as users_router,
)
from app.api.workflow import (
    router as workflow_router,
)

from app.api.saved_searches import (
    router as saved_searches_router,
)

from app.api.clients import (
    router as clients_router,
)

from app.api.vendors import (
    router as vendors_router,
)

from app.api.system_health import (
    router as system_health_router,
)

from app.api.review_queue import (
    router as review_queue_router,
)

# Patch scheduling (TRIAL, docs/patch-calendar-trial.md).
from app.api.patch_schedule import (
    features_router,
    router as patch_schedule_router,
)

# Reports (read-only; exports audited).
from app.api.reports import router as reports_router

from app.api import (
    advisories,
    advisory_events,
    advisory_notes,
    advisory_tracking,
    audit_logs,
    auth,
    clients,
    monitored_products,
    products,
    saved_searches,
    vendors,
)

app = FastAPI(
    title="Security Advisory Monitor",
    version="0.1.0",
    # The interactive docs and the OpenAPI schema describe every route
    # and would be served without a login (they aren't behind
    # get_current_user), so they're switched off. Nothing in the project
    # uses them; for local development, run with these set back to their
    # defaults.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    # Roles: a write from a user whose role doesn't allow it is refused
    # with 403 here, for every route (app/services/roles.py).
    dependencies=[Depends(auth.enforce_write_permission)],
)

logger = logging.getLogger("security_monitor")


@app.exception_handler(ClientDataKeyError)
async def client_data_key_error(request: Request, exc: ClientDataKeyError):
    """Client data can't be decrypted or encrypted (key missing or wrong,
    or a stored value was changed). The log says which table, column, row
    and key id; neither the log nor the response ever holds a value."""
    logger.error("client data unavailable on %s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(
        status_code=503,
        content={
            "detail": (
                "Client data unavailable: the encryption key is missing or "
                "wrong, or stored client data was changed. See the API log."
            )
        },
    )


app.include_router(advisories_router)
app.include_router(monitored_products_router)
app.include_router(products_router)
app.include_router(advisory_events_router)
app.include_router(advisory_tracking_router)
app.include_router(advisory_notes_router)
app.include_router(advisory_products_router)
app.include_router(assignments_router)
app.include_router(users_router)
app.include_router(workflow_router)
app.include_router(saved_searches_router)
app.include_router(clients_router)
app.include_router(vendors_router)
app.include_router(system_health_router)
app.include_router(review_queue_router)
app.include_router(features_router)
app.include_router(patch_schedule_router)
app.include_router(reports_router)
app.include_router(auth.router)
app.include_router(auth.login_router)
app.include_router(audit_logs.router)

@app.get("/")
def root():
    return {
        "name": "Security Advisory Monitor",
        "status": "running",
    }


@app.get("/health")
def health():
    return {"status": "ok"}

