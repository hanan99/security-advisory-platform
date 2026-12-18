"""
Ubuntu removed (app/scripts/ubuntu_remove.py, app/services/scheduled_collection.py).

On a throwaway PostgreSQL instance with fake data and throwaway keys only:

- not collected any more: not in JOBS / LANES (check_lanes still
  passes), the dashboard's vendor list or System Health's vendor links
- --dry-run: counts per table, and not a single row of any table changes
- real run: Ubuntu's advisories and everything attached, its products,
  the clients' links to it and the vendor are gone; CVEs only Ubuntu
  links are gone with their client statuses and recorded times; a shared
  CVE and its client status stay; the other vendor's rows are unchanged
  (its product "added from" an Ubuntu advisory stays, link cleared)
- workflow_history: no row deleted; the deleted work added as "system"
- one audit entry as "system": "Ubuntu removed: N advisories deleted"
- no client value in the output; a second run has nothing to do

    .venv/bin/python tests/test_ubuntu_remove.py
"""

import contextlib
import io
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
MARK = "ZZ-CLIENT-MARK-5521"


def main() -> int:
    tmp = temp_dir("ubuntu-remove-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    use_test_keys(tmp / "keys")
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(REPO / "dashboard"))

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    result = subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", "upgrade", "head"],
                            cwd=REPO, env=os.environ, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2

    from sqlalchemy import text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryEvent, AdvisoryNote, AdvisoryProduct, AdvisoryProductOverride,
        AdvisoryTracking, Client, ClientAssignment, ClientCVETracking, ClientItemTime, ClientVendor,
        MonitoredProduct, PatchSchedule, PatchScheduleNote, Product, Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.scripts import ubuntu_remove

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2

    # ------------------------------------------------------------------
    print("Not collected any more")
    from app.services.scheduled_collection import JOBS, LANES, check_lanes
    from dashboard.constants import VENDORS
    from dashboard.states.system_health import VENDOR_SITES
    check("not in JOBS / LANES", "ubuntu" not in JOBS
          and all("ubuntu" not in slugs for _, slugs in LANES))
    try:
        check_lanes()
        check("check_lanes passes", True)
    except ValueError as exc:
        check("check_lanes passes", False, str(exc))
    check("not in the dashboard's vendors or System Health links",
          all(v["slug"] != "ubuntu" for v in VENDORS) and "ubuntu" not in VENDOR_SITES)
    from app.collectors.ubuntu import UbuntuCollector
    check("collector code still there (unused)", UbuntuCollector.vendor == "Ubuntu")

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        ubuntu, other = Vendor(name="Ubuntu"), Vendor(name="Other")
        db.add_all([ubuntu, other])
        db.flush()
        x, y = Client(name=f"Fake X {MARK}"), Client(name=f"Fake Y {MARK}")
        db.add_all([x, y])
        db.flush()
        db.add_all([ClientVendor(client_id=x.id, vendor_id=ubuntu.id, remediation_notes=f"n {MARK}"),
                    ClientVendor(client_id=y.id, vendor_id=ubuntu.id),
                    ClientVendor(client_id=x.id, vendor_id=other.id)])

        def advisory(key: str, vendor: Vendor) -> Advisory:
            a = Advisory(vendor_id=vendor.id, advisory_id=key, title=f"Title {key}", cvss=7.5, severity="High",
                         published_at=now, updated_at=now, source_url=f"https://example.com/{key}",
                         source_type="html", collected_at=now, created_at=now - timedelta(days=3))
            db.add(a)
            db.flush()
            db.add(AdvisoryEvent(advisory_id=a.id, event_type="created", detected_at=now, visible_change=True))
            return a

        u1, u2, o1 = advisory("USN-1", ubuntu), advisory("USN-2", ubuntu), advisory("OTHER-1", other)
        only1, only2 = CVE(cve_id="CVE-2026-1001"), CVE(cve_id="CVE-2026-1002")
        shared, theirs = CVE(cve_id="CVE-2026-2001"), CVE(cve_id="CVE-2026-3001")
        u1.cve_links += [AdvisoryCVE(cve=only1), AdvisoryCVE(cve=shared)]
        u2.cve_links += [AdvisoryCVE(cve=only2)]
        o1.cve_links += [AdvisoryCVE(cve=shared), AdvisoryCVE(cve=theirs)]
        db.flush()

        u_pkg = Product(vendor_id=ubuntu.id, name="openssl")
        o_prod = Product(vendor_id=other.id, name="Gateway", added_from_advisory_id=u1.id)
        db.add_all([u_pkg, o_prod])
        db.flush()
        db.add_all([
            AdvisoryProduct(advisory_id=u1.id, product_id=u_pkg.id),
            AdvisoryProduct(advisory_id=o1.id, product_id=o_prod.id),
            MonitoredProduct(product_id=u_pkg.id, enabled=True),
            MonitoredProduct(product_id=o_prod.id, enabled=True),
            AdvisoryProductOverride(advisory_id=u1.id, product_id=u_pkg.id, hidden=True, updated_by="analyst"),
            AdvisoryProductOverride(advisory_id=o1.id, product_id=o_prod.id, hidden=True, updated_by="analyst"),
            AdvisoryTracking(advisory_id=u1.id, status="REVIEWING"),
            AdvisoryTracking(advisory_id=o1.id, status="REVIEWING"),
            AdvisoryNote(advisory_id=u1.id, text="looked at it", created_by="analyst"),
            AdvisoryNote(advisory_id=o1.id, text="looked at it", created_by="analyst"),
            # Per client + advisory + CVE: the shared CVE has a status in
            # USN-1 (goes) and OTHER-1 (stays).
            ClientCVETracking(client_id=x.id, advisory_id=u1.id, cve_id=only1.id, is_affected=True,
                              status="REVIEWING"),
            ClientCVETracking(client_id=y.id, advisory_id=u2.id, cve_id=only2.id, is_affected=False, status=None,
                              not_affected_at=datetime.now(timezone.utc)),
            ClientCVETracking(client_id=x.id, advisory_id=u1.id, cve_id=shared.id, is_affected=True,
                              status="SCHEDULED"),
            ClientCVETracking(client_id=x.id, advisory_id=o1.id, cve_id=shared.id, is_affected=True,
                              status="SCHEDULED"),
            ClientCVETracking(client_id=x.id, advisory_id=o1.id, cve_id=theirs.id, is_affected=True,
                              status="REVIEWING"),
            ClientAssignment(advisory_id=u1.id, client_id=x.id, stage="review"),
            ClientAssignment(advisory_id=o1.id, client_id=x.id, stage="review"),
            PatchSchedule(advisory_id=u1.id, client_id=x.id, starts_at=now + timedelta(days=2), note=f"p {MARK}"),
            PatchSchedule(advisory_id=o1.id, client_id=x.id, starts_at=now + timedelta(days=2)),
            PatchScheduleNote(advisory_id=u1.id, client_id=x.id, text=f"pn {MARK}", author_name="Fake"),
            PatchScheduleNote(advisory_id=o1.id, client_id=x.id, text="pn", author_name="Fake"),
            # Per advisory (no client), and per client + advisory (one
            # remediation time per item since migration e6b2d9f4a8c1).
            ClientItemTime(advisory_id=u1.id, minutes=15, recorded_by_name="Fake"),
            ClientItemTime(advisory_id=o1.id, minutes=10, recorded_by_name="Fake"),
            ClientItemTime(advisory_id=u1.id, client_id=x.id, minutes=20, recorded_by_name="Fake"),
            ClientItemTime(advisory_id=o1.id, client_id=x.id, minutes=25, recorded_by_name="Fake"),
        ])
        db.commit()
        ids = {"ubuntu": ubuntu.id, "other": other.id, "u1": u1.id, "u2": u2.id, "o1": o1.id,
               "only1": only1.id, "only2": only2.id, "shared": shared.id, "theirs": theirs.id,
               "u_pkg": u_pkg.id, "o_prod": o_prod.id}

    tables = [row[0] for row in engine.connect().execute(text(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
        " AND table_type = 'BASE TABLE' AND table_name <> 'alembic_version' ORDER BY 1"))]

    def snapshot() -> dict[str, set[str]]:
        with engine.connect() as c:
            return {t: {str(r) for r in c.execute(text(f"SELECT * FROM {t}"))} for t in tables}

    def scalar(sql: str, **params):
        with engine.connect() as c:
            return c.execute(text(sql), params).scalar()

    def call(*args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ubuntu_remove.main(list(args))
        return code, out.getvalue()

    # ------------------------------------------------------------------
    print("Dry run")
    before = snapshot()
    code, output = call("--dry-run")
    check("exit 0, says nothing deleted", code == 0 and "Dry run: nothing deleted." in output, output[-500:])
    check("no row of any table changed", snapshot() == before)
    check("counts per table", "advisories (advisories): 2" in output and "cves (CVEs linked to no other vendor): 2"
          in output and "client_vendors (clients' links to Ubuntu): 2" in output
          and "client_cve_tracking (client statuses in Ubuntu advisories): 3" in output
          and "client_item_times (recorded times): 2" in output, output)
    check("kept counts", "shared CVEs (also another vendor's): 1" in output
          and "client statuses on shared CVEs, in other advisories (kept): 1" in output, output)
    check("no client value in the output", MARK not in output)

    # ------------------------------------------------------------------
    print("Real run")
    history_before = scalar("SELECT count(*) FROM workflow_history")
    code, output = call("--yes")
    check("exit 0, verified", code == 0 and "Verified left: vendor 0, advisories 0, products 0, client links 0;"
          " audit entry written: 1" in output, output[-800:])
    check("no client value in the output", MARK not in output)
    check("Ubuntu advisories, products, vendor gone",
          scalar("SELECT count(*) FROM advisories WHERE id IN (:a, :b)", a=ids["u1"], b=ids["u2"]) == 0
          and scalar("SELECT count(*) FROM products WHERE id = :p", p=ids["u_pkg"]) == 0
          and scalar("SELECT count(*) FROM vendors WHERE name = 'Ubuntu'") == 0)
    check("Ubuntu-only CVEs gone, with their client statuses and recorded times",
          scalar("SELECT count(*) FROM cves WHERE id IN (:a, :b)", a=ids["only1"], b=ids["only2"]) == 0
          and scalar("SELECT count(*) FROM client_cve_tracking WHERE cve_id IN (:a, :b)",
                     a=ids["only1"], b=ids["only2"]) == 0
          and scalar("SELECT count(*) FROM client_item_times WHERE advisory_id = :u", u=ids["u1"]) == 0)
    check("shared CVE kept with its client status and recorded time",
          scalar("SELECT count(*) FROM cves WHERE id = :s", s=ids["shared"]) == 1
          and scalar("SELECT status FROM client_cve_tracking WHERE cve_id = :s", s=ids["shared"]) == "SCHEDULED"
          and scalar("SELECT minutes FROM client_item_times WHERE advisory_id = :o AND client_id IS NOT NULL",
                     o=ids["o1"]) == 25)
    check("client links to Ubuntu removed, the other kept",
          scalar("SELECT count(*) FROM client_vendors WHERE vendor_id = :v", v=ids["ubuntu"]) == 0
          and scalar("SELECT count(*) FROM client_vendors WHERE vendor_id = :v", v=ids["other"]) == 1
          and scalar("SELECT count(*) FROM clients") == 2)

    after = snapshot()
    removed = {t: before[t] - after[t] for t in tables}
    expected_removed = {"advisories": 2, "advisory_cves": 3, "advisory_events": 2, "advisory_notes": 1,
                        "advisory_product_overrides": 1, "advisory_products": 1, "advisory_tracking": 1,
                        "client_assignments": 1, "client_cve_tracking": 3, "client_item_times": 2,
                        "client_vendors": 2, "cves": 2, "monitored_products": 1, "patch_schedule_notes": 1,
                        "patch_schedules": 1, "products": 2, "vendors": 1}
    # products: Ubuntu's package, and the other vendor's row changed (link cleared).
    got = {t: len(rows) for t, rows in removed.items() if rows}
    check("only Ubuntu's rows changed; every other row identical", got == expected_removed,
          f"{got}")
    check("other vendor's product kept, its 'added from' link cleared",
          scalar("SELECT added_from_advisory_id IS NULL FROM products WHERE id = :p", p=ids["o_prod"]) is True)
    check("other vendor's advisory work all there",
          scalar("SELECT count(*) FROM advisory_cves WHERE advisory_id = :o", o=ids["o1"]) == 2
          and scalar("SELECT count(*) FROM patch_schedules WHERE advisory_id = :o", o=ids["o1"]) == 1
          # Its advisory work and the shared CVE's time (per advisory).
          and scalar("SELECT count(*) FROM client_item_times WHERE advisory_id = :o", o=ids["o1"]) == 2)

    history_after = scalar("SELECT count(*) FROM workflow_history")
    check("workflow_history: no row deleted", before["workflow_history"] <= after["workflow_history"])
    added_actors = scalar("SELECT string_agg(DISTINCT actor_name, ',') FROM workflow_history WHERE id >"
                          " (SELECT coalesce(max(id), 0) FROM workflow_history) - :n",
                          n=history_after - history_before)
    # tracking 1, client statuses 2 (only1 and the shared CVE's in USN-1;
    # the not-affected one has no status to record), assignment 1,
    # recorded times 2, patch schedule 1.
    check("deleted work added to workflow_history as system",
          history_after - history_before == 7 and added_actors == "system",
          f"{history_after - history_before} {added_actors}")
    entry = scalar("SELECT changes::text FROM audit_logs WHERE action = 'VENDOR_REMOVED' AND username = 'system'")
    check("one audit entry as system", entry is not None and "Ubuntu removed: 2 advisories deleted" in entry
          and MARK not in entry, str(entry))

    code, output = call("--dry-run")
    check("second run: nothing to do", code == 0 and "No Ubuntu vendor: nothing to do." in output, output)

    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("All passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
