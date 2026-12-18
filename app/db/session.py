import os

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker


DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "sqlite:///./security_monitor.db",
)


engine_options = {
    # Check each pooled connection before handing it out and replace it
    # if the server dropped it. Without this, a PostgreSQL restart left
    # dead connections in the pool, and the next requests failed with
    # "AdminShutdown: terminating connection due to administrator
    # command" (Internal Server Error on login).
    "pool_pre_ping": True,
}


if DATABASE_URL.startswith("sqlite"):
    engine_options["connect_args"] = {
        "check_same_thread": False,
    }


engine = create_engine(
    DATABASE_URL,
    **engine_options,
)


if DATABASE_URL.startswith("sqlite"):

    @event.listens_for(
        engine,
        "connect",
    )
    def enable_sqlite_foreign_keys(
        dbapi_connection,
        connection_record,
    ):
        cursor = dbapi_connection.cursor()

        cursor.execute(
            "PRAGMA foreign_keys=ON"
        )

        cursor.close()


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


def get_db():
    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()