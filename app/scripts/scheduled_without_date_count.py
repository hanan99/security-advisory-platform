"""Patch scheduling (trial): how many client items have a Scheduled CVE
but no planned date -- what the per-CVE bug left behind (one CVE of
several set to Scheduled was saved without asking for a date), plus
items Scheduled before the trial. Counts only: changes nothing
(read-only transaction) and never reads a client value.

    sudo bash deploy/release/run_as_service.sh scheduled-without-date

An item is advisory + client; it needs a date as soon as one affected
CVE is Scheduled (app/services/patch_schedule.schedule_states). Only
clients that have the advisory's vendor count (the same rule).
"""

from sqlalchemy import text

from app.db.session import engine

# Items (advisory + client) with at least one affected Scheduled CVE.
_SCHEDULED = """
    SELECT t.advisory_id, t.client_id,
           count(*) FILTER (WHERE t.status = 'SCHEDULED') AS scheduled_cves,
           bool_and(t.status = 'SCHEDULED') AS all_scheduled
      FROM client_cve_tracking t
      JOIN advisory_cves ac ON ac.advisory_id = t.advisory_id AND ac.cve_id = t.cve_id
      JOIN advisories a ON a.id = t.advisory_id
      JOIN client_vendors cv ON cv.client_id = t.client_id AND cv.vendor_id = a.vendor_id
     WHERE t.is_affected
     GROUP BY t.advisory_id, t.client_id
    HAVING bool_or(t.status = 'SCHEDULED')
"""
_UNDATED = f"""
    FROM ({_SCHEDULED}) i
    WHERE NOT EXISTS (SELECT 1 FROM patch_schedules p
                       WHERE p.advisory_id = i.advisory_id AND p.client_id = i.client_id)
"""

QUERIES = (
    ("items with a Scheduled CVE", f"SELECT count(*) FROM ({_SCHEDULED}) i"),
    ("...of them WITHOUT a planned date", f"SELECT count(*) {_UNDATED}"),
    ("   - only some CVEs Scheduled (the per-CVE bug)", f"SELECT count(*) {_UNDATED} AND NOT i.all_scheduled"),
    ("   - every affected CVE Scheduled (whole item, e.g. before the trial)",
     f"SELECT count(*) {_UNDATED} AND i.all_scheduled"),
    ("Scheduled CVEs in items without a planned date", f"SELECT COALESCE(sum(i.scheduled_cves), 0) {_UNDATED}"),
    ("advisories involved", f"SELECT count(DISTINCT i.advisory_id) {_UNDATED}"),
)


def main() -> None:
    print("Scheduled without a planned date (counts only)")
    with engine.connect() as connection:
        connection.execute(text("SET TRANSACTION READ ONLY"))
        for label, sql in QUERIES:
            print(f"{connection.execute(text(sql)).scalar():>8}  {label}")
        connection.rollback()


if __name__ == "__main__":
    main()
