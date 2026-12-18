"""Dry run of migration e6b2d9f4a8c1 (one remediation time per client +
advisory): what it would do, in counts only. Changes nothing (read-only
transaction) and never reads a client value -- only counts and sums of
minutes.

    .venv/bin/python -m app.scripts.item_time_per_item_dry_run

Before the migration, prints:
- per-CVE client times now, and the item times they become
- the sum of client minutes (the migration checks it is unchanged)
- items whose sum is over 99h 59m (stored; entry stays 99h 59m)
- items whose times were recorded on different days: they count on the
  latest day afterwards ("Date of the work" reports split there could
  move); 0 = every report total stays the same

After it (already migrated), prints what a downgrade would do.
"""

from sqlalchemy import inspect, text

from app.db.session import engine

PER_CVE = "FROM client_item_times WHERE client_id IS NOT NULL AND cve_id IS NOT NULL"
GROUPED = f"SELECT 1 {PER_CVE} GROUP BY client_id, advisory_id"


def _before(postgres: bool) -> tuple[tuple[str, str], ...]:
    day = "(recorded_at AT TIME ZONE 'Europe/Rome')::date" if postgres else "date(recorded_at)"
    return (
        ("per-CVE client times now", f"SELECT count(*) {PER_CVE}"),
        ("item times after the migration (one per client + advisory)", f"SELECT count(*) FROM ({GROUPED}) g"),
        ("sum of client minutes (unchanged by the migration)",
         "SELECT COALESCE(SUM(minutes), 0) FROM client_item_times WHERE client_id IS NOT NULL"),
        ("items over 99h 59m after adding up", f"SELECT count(*) FROM ({GROUPED} HAVING SUM(minutes) > 5999) g"),
        ("items with times recorded on different days (count on the latest)",
         f"SELECT count(*) FROM ({GROUPED} HAVING COUNT(DISTINCT {day}) > 1) g"),
    )


AFTER = (
    ("item times now", "SELECT count(*) FROM client_item_times WHERE client_id IS NOT NULL"),
    ("per-CVE times kept in the backup", "SELECT count(*) FROM client_item_times_per_cve_backup"),
    ("sum of client minutes",
     "SELECT COALESCE(SUM(minutes), 0) FROM client_item_times WHERE client_id IS NOT NULL"),
)


def main() -> None:
    names = set(inspect(engine).get_table_names())
    migrated = "client_item_times_per_cve_backup" in names
    postgres = engine.dialect.name == "postgresql"
    queries = AFTER if migrated else _before(postgres)
    print("Already migrated: what is there now" if migrated else "Migration e6b2d9f4a8c1, dry run")
    with engine.connect() as connection:
        if postgres:
            connection.execute(text("SET TRANSACTION READ ONLY"))
        for label, sql in queries:
            print(f"{connection.execute(text(sql)).scalar():>8}  {label}")
        connection.rollback()


if __name__ == "__main__":
    main()
