"""Dry run of migration 5f2d8b3e6a1c (client status per client + advisory
+ CVE): what it would do, in counts only. Changes nothing (read-only
transaction) and never reads a client value.

    sudo bash deploy/release/run_as_service.sh client-status-dry-run

Before the migration, prints:
- status rows now, and after the copy (one per advisory of the client's
  vendors that contains the CVE); how many are in 2+ advisories
- recorded times, and how many are in 2+ advisories (those go to the
  oldest advisory only; the others get none)
- rows of either kind that belong to no such advisory: the migration
  stops while any exist

After it (already migrated), prints what a downgrade would remove.
"""

from sqlalchemy import inspect, text

from app.db.session import engine

# The same rules as the migration (kept in step with it).
_MATCH = """
    FROM advisory_cves ac
    JOIN advisories a ON a.id = ac.advisory_id
    JOIN client_vendors cv ON cv.client_id = t.client_id AND cv.vendor_id = a.vendor_id
    WHERE ac.cve_id = t.cve_id
"""

BEFORE = (
    ("client status rows now", "SELECT count(*) FROM client_cve_tracking"),
    ("client status rows after the migration",
     f"SELECT COALESCE(sum((SELECT count(*) {_MATCH})), 0) FROM client_cve_tracking t"),
    ("client status rows in 2+ advisories (copied to each)",
     f"SELECT count(*) FROM client_cve_tracking t WHERE (SELECT count(*) {_MATCH}) > 1"),
    ("client status rows in no advisory (the migration stops if > 0)",
     f"SELECT count(*) FROM client_cve_tracking t WHERE NOT EXISTS (SELECT 1 {_MATCH})"),
    ("recorded times (client)", "SELECT count(*) FROM client_item_times WHERE client_id IS NOT NULL"),
    ("recorded times in 2+ advisories (kept on the oldest only)",
     f"SELECT count(*) FROM client_item_times t WHERE t.client_id IS NOT NULL AND (SELECT count(*) {_MATCH}) > 1"),
    ("recorded times in no advisory (the migration stops if > 0)",
     f"SELECT count(*) FROM client_item_times t WHERE t.client_id IS NOT NULL AND NOT EXISTS (SELECT 1 {_MATCH})"),
)

_STATE = (
    "CASE WHEN is_affected THEN status WHEN not_affected_at IS NOT NULL THEN 'NOT_AFFECTED'"
    " ELSE 'NOT_CHECKED' END"
)
AFTER = (
    ("client status rows now", "SELECT count(*) FROM client_cve_tracking"),
    ("status rows a downgrade would remove (one kept per client + CVE)",
     "SELECT count(*) - count(DISTINCT (client_id, cve_id)) FROM client_cve_tracking"),
    ("client + CVE with different statuses per advisory (lost on downgrade)",
     f"SELECT count(*) FROM (SELECT 1 FROM client_cve_tracking GROUP BY client_id, cve_id"
     f" HAVING count(DISTINCT {_STATE}) > 1) x"),
    ("recorded times a downgrade would remove",
     "SELECT count(*) - count(DISTINCT (client_id, cve_id)) FROM client_item_times WHERE client_id IS NOT NULL"),
)


def main() -> None:
    migrated = "advisory_id" in {c["name"] for c in inspect(engine).get_columns("client_cve_tracking")}
    queries = AFTER if migrated else BEFORE
    print("Already migrated: what a downgrade would do" if migrated else "Migration 5f2d8b3e6a1c, dry run")
    with engine.connect() as connection:
        connection.execute(text("SET TRANSACTION READ ONLY"))
        for label, sql in queries:
            print(f"{connection.execute(text(sql)).scalar():>8}  {label}")
        connection.rollback()


if __name__ == "__main__":
    main()
