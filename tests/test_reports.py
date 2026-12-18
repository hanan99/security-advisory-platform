"""
Reports (app/services/reports.py, report_export.py, app/api/reports.py,
dashboard Reports page and dashboard block).

On a throwaway PostgreSQL instance (started and stopped by the test; the
real database server is never touched), with fake data only:

- client based, both date filters: advisories and CVEs that concerned
  each client, status counts (Not checked, Affected, Not affected by hand
  and automatic, Reviewing, Scheduled, Updated), open / done, times
- Analysis time: REPORT_ANALYSIS_MINUTES per client + advisory with at
  least one Affected CVE; Not affected (by hand or automatic) and Not
  checked never count; the setting changes it in one place
- vendor based: advisories / CVEs, severity (manual first), clients
  with the vendor, affected / not affected / updated clients (one factor
  each, own column and chart bars; the old client_outcome key = all three), workflow
  status counts, times
- work date: pairs with work in the range (workflow history / report
  dates), not the audit log
- every role (CVE, Delivery, Control room) runs and exports; nothing is
  written at all, exports included (no audit entry; an old export entry
  isn't listed in Recent Changes),
  id or value
- PDF and Excel: valid files, one sheet per table, real Excel charts;
  nothing stored on the server
- bad requests: 400; no login: 401
- the dashboard: Reports block instead of Saved Searches, which are now
  listed on the Advisories page ("Saved searches": open, delete); the
  page renders; presets
- per month: only the report's advisories (note says so), by published
  month or by the month of the work, every month of the range (0 too),
  whole-number axes (screen, PDF, Excel)
- client page "Report" section: the same state code (mixin) and
  components, this client only, the same request and report as the
  Reports page with that client ticked; Open in Reports; reset per page
- who worked on it: time credited to the assigned person (remediation:
  Scheduled stage when set Updated; analysis: Review stage at the first
  decision; assigned later = current; nobody = who recorded it); items
  handled; status changes stay with who clicked; note; PDF / Excel
- selection: exactly the ticked ones; result, PDF / Excel header and
  result / header say All (every one ticked, or no id) or the chosen
  names (first 10, "+N more");
  the page's list: opens all ticked, All / None (search: the ones
  shown), "N of M selected", nothing ticked = no run ("Select at least one")
- columns (hide_summary / hide_detail): hidden columns left out of the
  summary and detail tables in order, the client / vendor column always
  stays, unknown labels ignored, limits; PDF and Excel hold only the
  ticked columns; the page's
  Columns chooser (untick hides at once, Select all / none, Reset to
  default, kept per base in this browser, sent only with exports)

    .venv/bin/python tests/test_reports.py
"""

import html
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402
from test_f4_audit_migration import start_postgres  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"
MARK = "ZZ-CLIENT-MARK-8841"
ROME = ZoneInfo("Europe/Rome")


def main() -> int:
    tmp = temp_dir("reports-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    os.environ["DATABASE_URL"] = url
    os.environ.pop("PATCH_CALENDAR_ENABLED", None)
    os.environ.pop("REPORT_ANALYSIS_MINUTES", None)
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
    check("alembic upgrade head", result.returncode == 0, result.stderr[-300:])

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, AdvisoryTracking, Client, ClientCVETracking, ClientItemTime, ClientVendor,
        Vendor,
    )
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.auth import create_user

    if engine.url.render_as_string(hide_password=False) != url:
        print(f"Refusing to run: engine points at {engine.url!r}, not the test database.")
        return 2
    raw = create_engine(url)

    def count(table: str) -> int:
        with raw.begin() as connection:
            return connection.execute(text(f"SELECT count(*) FROM {table}")).scalar()

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username="Fake Analyst", password=PASSWORD)
        create_user(db, username="Fake Delivery", password=PASSWORD, role="delivery")
        create_user(db, username="Fake Room", password=PASSWORD, role="control_room")
        v1, v2 = Vendor(name="AlphaVendor"), Vendor(name="BetaVendor")
        db.add_all([v1, v2])
        db.flush()
        cves = [CVE(cve_id=f"CVE-2026-3000{i}") for i in range(1, 6)]
        db.add_all(cves)

        def advisory(ref, vendor, days, severity, cvss):
            return Advisory(vendor_id=vendor.id, advisory_id=ref, title=f"Advisory {ref}", cvss=cvss,
                            severity=severity, published_at=now - timedelta(days=days), updated_at=now,
                            source_url=f"https://example.invalid/{ref}", source_type="html", collected_at=now)

        # A2 is old: outside "last 30 days" by published date.
        a1, a2 = advisory("AL-1", v1, 5, "High", 8.1), advisory("AL-2", v1, 400, "Critical", 9.8)
        a3, a4 = advisory("BE-3", v2, 3, "Medium", 5.0), advisory("BE-4", v2, 10, "High", 7.0)
        x, y, z = (Client(name=f"Fake Client {n} {MARK}") for n in "XYZ")
        db.add_all([a1, a2, a3, a4, x, y, z])
        db.flush()
        c1, c2, c3, c4, c5 = cves
        db.add_all([
            AdvisoryCVE(advisory_id=a1.id, cve_id=c1.id), AdvisoryCVE(advisory_id=a1.id, cve_id=c2.id),
            AdvisoryCVE(advisory_id=a2.id, cve_id=c3.id), AdvisoryCVE(advisory_id=a3.id, cve_id=c4.id),
            AdvisoryCVE(advisory_id=a4.id, cve_id=c5.id, severity="Critical"),
            # A manual severity wins over the CVE's own.
            AdvisoryTracking(advisory_id=a4.id, status="REVIEWING", manual_severity="Low"),
            ClientVendor(client_id=x.id, vendor_id=v1.id), ClientVendor(client_id=x.id, vendor_id=v2.id),
            ClientVendor(client_id=y.id, vendor_id=v1.id), ClientVendor(client_id=z.id, vendor_id=v2.id),
        ])
        db.flush()

        def track(client, adv, cve, status=None, na=False, auto=False):
            db.add(ClientCVETracking(client_id=client.id, advisory_id=adv.id, cve_id=cve.id,
                                     is_affected=status is not None, status=status,
                                     not_affected_at=now if na else None, auto_not_affected=auto))

        track(x, a1, c1, "UPDATED")
        track(x, a1, c2, na=True)            # by hand: no analysis on its own
        track(x, a3, c4, na=True, auto=True)  # automatic: never analysis
        track(y, a1, c1, "REVIEWING")
        track(y, a1, c2, "SCHEDULED")
        track(y, a2, c3, "UPDATED")          # old advisory, work now
        track(z, a3, c4, "SCHEDULED")
        db.flush()
        db.add_all([
            ClientItemTime(advisory_id=a1.id, client_id=x.id, minutes=90,
                           recorded_by_name="Fake Analyst", recorded_at=now),
            ClientItemTime(advisory_id=a2.id, client_id=y.id, minutes=30,
                           recorded_by_name="Fake Analyst", recorded_at=now),
            ClientItemTime(advisory_id=a3.id, minutes=20, recorded_by_name="Fake Analyst", recorded_at=now),
        ])
        db.commit()
        X, Y, V2 = x.id, y.id, v2.id

    def login(name: str) -> TestClient:
        session = TestClient(app)
        response = session.post("/api/auth/login", data={"username": name, "password": PASSWORD},
                                follow_redirects=False)
        assert response.status_code == 303, response.status_code
        return session

    analyst, deliverer, room = login("Fake Analyst"), login("Fake Delivery"), login("Fake Room")
    today = datetime.now(ROME).date()
    last30 = {"date_from": (today - timedelta(days=29)).isoformat(), "date_to": today.isoformat()}

    def params(base, factors, basis, ids=(), charts=()):
        return [("base", base), ("basis", basis), *last30.items(), *[("id", str(i)) for i in ids],
                *[("factor", f) for f in factors], *[("chart", c) for c in charts]]

    def table(report, key):
        found = next((t for t in report["tables"] if t["key"] == key), None)
        if not found:
            return {}
        labels = [c["label"] for c in found["columns"]]
        return {row[0]: dict(zip(labels, row)) for row in found["rows"]}

    def name(letter):
        return f"Fake Client {letter} {MARK}"

    CLIENT_FACTORS = ["concerned", "statuses", "open_done", "analysis", "remediation", "total", "severity",
                      "people", "trend", "detail", "unassigned", "critical_open", "reaction",
                      "published_to_updated", "scheduled_to_updated"]

    # ------------------------------------------------------------------
    print("Client based, published date (last 30 days)")
    response = analyst.get("/api/reports/run", params=params("client", CLIENT_FACTORS, "published",
                                                            charts=["advisories_per_vendor", "time_per_client"]))
    check("runs", response.status_code == 200, response.text[:300])
    report = response.json()
    summary = table(report, "summary")
    sx, sy, sz = summary.get(name("X"), {}), summary.get(name("Y"), {}), summary.get(name("Z"), {})
    check("X: 3 advisories (A1, BE-3, BE-4; the old AL-2 is outside), 4 CVEs",
          (sx.get("Advisories"), sx.get("CVEs")) == (3, 4), str(sx))
    check("X statuses: 1 not checked, 1 affected, 1 not affected, 1 automatic, 1 Updated",
          [sx.get(k) for k in ("Not checked", "Affected", "Not affected", "Not affected (automatic)", "Updated")]
          == [1, 1, 1, 1, 1], str(sx))
    check("Analysis: X only AL-1 (affected); BE-3 automatic Not affected and the hand one don't count",
          (sx.get("Analysis items"), sx.get("Analysis time")) == (1, 120), str(sx))
    check("Remediation 90 min, total 210", (sx.get("Remediation time"), sx.get("Total time")) == (90, 210), str(sx))
    check("Y: AL-1 only, 2 affected (Reviewing + Scheduled), open 1, done 0, analysis 120",
          (sy.get("Advisories"), sy.get("Reviewing"), sy.get("Scheduled"), sy.get("Open"), sy.get("Done"),
           sy.get("Analysis time")) == (1, 1, 1, 1, 0, 120), str(sy))
    check("Z: 2 advisories, 1 Scheduled, 1 not checked, analysis 120",
          (sz.get("Advisories"), sz.get("Scheduled"), sz.get("Not checked"), sz.get("Analysis time"))
          == (2, 1, 1, 120), str(sz))
    check("unassigned open items counted", sy.get("Unassigned open items") == 1, str(sy))
    check("a total row for all selected", summary.get("All selected", {}).get("Analysis time") == 360,
          str(summary.get("All selected")))
    severity = report and next(t for t in report["tables"] if t["key"] == "severity")["rows"]
    check("severity: manual Low wins over the CVE's own Critical (BE-4)",
          [name("X"), "Low", 1, 1] in severity and not any(r[0] == name("X") and r[1] == "Critical"
                                                            for r in severity), str(severity))
    detail = next(t for t in report["tables"] if t["key"] == "detail")
    check("detail: one row per client + advisory + CVE, dates dd-mm-yyyy",
          detail["total_rows"] == 4 + 2 + 2 and all(len(r[8]) == 10 and r[8][2] == "-" for r in detail["rows"]),
          str(detail["rows"][:2]))
    check("people: nobody assigned, so the time goes to who recorded it (the analyst)",
          any(r[1] == "Fake Analyst" and r[7] == 90 for r in next(t for t in report["tables"]
                                                                  if t["key"] == "people")["rows"]))
    check("only the chosen charts, in the chosen order",
          [c["key"] for c in report["charts"]] == ["advisories_per_vendor", "time_per_client"])
    pie = report["charts"][0]
    check("pie: advisories per vendor", dict(zip(pie["labels"], pie["series"][0]["values"]))
          == {"AlphaVendor": 1, "BetaVendor": 2}, str(pie))
    check("meta: base, date filter, generated by", report["meta"]["basis_label"] == "Advisory published date"
          and report["meta"]["generated_by"] == "Fake Analyst"
          and report["meta"]["date_to"] == today.strftime("%d-%m-%Y"))

    print("Client based, date of the work")
    report = analyst.get("/api/reports/run", params=params("client", CLIENT_FACTORS, "work", ids=[Y])).json()
    sy = table(report, "summary").get(name("Y"), {})
    check("one client chosen: only it", list(table(report, "summary")) == [name("Y")])
    check("Y: the old AL-2 counts (work now): 2 advisories, analysis 240, remediation 30",
          (sy.get("Advisories"), sy.get("Analysis time"), sy.get("Remediation time")) == (2, 240, 30), str(sy))
    report = analyst.get("/api/reports/run", params=params("client", ["concerned"], "work", ids=[X])).json()
    check("X: BE-4 (no work) left out", table(report, "summary").get(name("X"), {}).get("Advisories") == 2,
          str(table(report, "summary")))

    print("Analysis time setting")
    os.environ["REPORT_ANALYSIS_MINUTES"] = "90"
    report = analyst.get("/api/reports/run", params=params("client", ["analysis"], "published", ids=[X])).json()
    check("REPORT_ANALYSIS_MINUTES=90: 1 h 30 m per affected pair",
          table(report, "summary").get(name("X"), {}).get("Analysis time") == 90
          and report["meta"]["analysis_minutes"] == 90)
    os.environ.pop("REPORT_ANALYSIS_MINUTES")

    # ------------------------------------------------------------------
    print("Vendor based, published date")
    factors = ["counts", "severity", "workflow", "manual", "clients", "affected_clients", "not_affected_clients",
               "updated_clients", "analysis", "remediation", "total", "advisory_work", "detail", "trend", "people"]
    report = deliverer.get("/api/reports/run", params=params("vendor", factors, "published")).json()
    summary = table(report, "summary")
    alpha, beta = summary.get("AlphaVendor", {}), summary.get("BetaVendor", {})
    check("Alpha: 1 advisory, 2 CVEs, 2 clients with it; affected 2, updated 1, not affected 0",
          [alpha.get(k) for k in ("Advisories", "CVEs", "Clients with the vendor", "Affected clients",
                                  "Updated clients", "Not affected clients")] == [1, 2, 2, 2, 1, 0], str(alpha))
    check("Beta: 2 advisories; affected 1 (Z), not affected 1 (X, automatic), updated 0",
          [beta.get(k) for k in ("Advisories", "Affected clients", "Not affected clients", "Updated clients")]
          == [2, 1, 1, 0], str(beta))
    check("workflow counts: Beta 1 New, 1 Reviewing; manual severity 1",
          (beta.get("New"), beta.get("Reviewing"), beta.get("Manual severity")) == (1, 1, 1), str(beta))
    check("times: Alpha analysis 240 (X and Y on AL-1), remediation 90; Beta's 20 min advisory work is "
          "remediation (no separate column; the old advisory_work factor is simply left out)",
          (alpha.get("Analysis time"), alpha.get("Remediation time"), beta.get("Remediation time"),
           beta.get("Total time")) == (240, 90, 20, 140)
          and not any(c["label"] == "Advisory work time" for t in report["tables"] for c in t["columns"])
          and "Advisory work time" not in report["meta"]["factors"], str((alpha, beta)))
    one = deliverer.get("/api/reports/run", params=params("vendor", ["counts"], "published", ids=[V2])).json()
    check("one vendor chosen: only it", list(table(one, "summary")) == ["BetaVendor"])

    print("Vendor based, Clients group: one factor per client count")
    options = deliverer.get("/api/reports/options", params={"base": "vendor"}).json()
    clients_group = [(f["key"], f["label"]) for f in options["factors"] if f["group"] == "Clients"]
    check("Clients group: four separate checkboxes, the old combined one gone",
          clients_group == [("clients", "Clients that have the vendor"), ("affected_clients", "Affected clients"),
                            ("not_affected_clients", "Not affected clients"), ("updated_clients", "Updated clients")],
          str(clients_group))

    def vendor_run(factors, charts=()):
        return deliverer.get("/api/reports/run", params=params("vendor", factors, "published", charts=charts)).json()

    for key, column, alpha_value, beta_value in (("affected_clients", "Affected clients", 2, 1),
                                                 ("not_affected_clients", "Not affected clients", 0, 1),
                                                 ("updated_clients", "Updated clients", 1, 0)):
        alone = vendor_run([key])
        columns = [c["label"] for c in alone["tables"][0]["columns"]]
        values = table(alone, "summary")
        check(f"{key} alone: only its column, same counts as before",
              columns == ["Vendor", column] and (values["AlphaVendor"][column], values["BetaVendor"][column])
              == (alpha_value, beta_value), f"{columns} {values}")
    two = vendor_run(["counts", "updated_clients", "affected_clients"], charts=["clients_per_vendor"])
    check("two of them: their columns only, in the fixed order (Affected before Updated)",
          [c["label"] for c in two["tables"][0]["columns"]] == ["Vendor", "Advisories", "CVEs", "Affected clients",
                                                                "Updated clients"])
    bars = two["charts"][0]
    check("Clients per vendor chart: only the ticked counts",
          [s["name"] for s in bars["series"]] == ["Affected", "Updated"]
          and bars["series"][0]["values"] == [2, 1] and bars["series"][1]["values"] == [1, 0], str(bars))
    bars = vendor_run(["not_affected_clients"], charts=["clients_per_vendor"])["charts"][0]
    check("...Not affected alone: one bar per vendor", [s["name"] for s in bars["series"]] == ["Not affected"]
          and bars["series"][0]["values"] == [0, 1], str(bars))
    bars = vendor_run(["counts"], charts=["clients_per_vendor"])["charts"][0]
    check("...none of the three ticked: the chart shows all three",
          [s["name"] for s in bars["series"]] == ["Affected", "Not affected", "Updated"], str(bars))
    old = vendor_run(["counts", "client_outcome"])
    check("the old client_outcome key still works (all three columns)",
          [c["label"] for c in old["tables"][0]["columns"]][3:] == ["Affected clients", "Not affected clients",
                                                                    "Updated clients"]
          and old["meta"]["factors"][1:] == ["Affected clients", "Not affected clients", "Updated clients"])
    check("client based doesn't take them: 400",
          analyst.get("/api/reports/run", params=params("client", ["affected_clients"], "published")).status_code
          == 400 and analyst.get("/api/reports/run",
                                 params=params("client", ["client_outcome"], "published")).status_code == 400)

    # ------------------------------------------------------------------
    print("Per month: what is counted, grouping, every month, whole numbers")
    from collections import Counter

    from app.db.models import User as AppUser
    from app.services import report_export, reports as monthly

    first_of = date(today.year, today.month, 1)
    three_months = (first_of - timedelta(days=62)).replace(day=1)

    def ym(value: datetime) -> str:
        local_day = value.astimezone(ROME).date()
        return f"{local_day.month:02d}-{local_day.year}"

    def per_month(base, ids, basis, factors=("trend",), charts=("per_month",), **status):
        with SessionLocal() as db:
            me = db.scalar(__import__("sqlalchemy").select(AppUser).where(AppUser.username == "Fake Analyst"))
            request = monthly.parse_request(base, ids, three_months.isoformat(), today.isoformat(), basis,
                                            list(factors), list(charts), status.get("advisory"), status.get("client"))
            built = monthly.build(db, request, user=me, detail_limit=None)
        trend = next(t for t in built["tables"] if t["key"] == "trend")
        return {r[0]: r[1:] for r in trend["rows"]}, trend, built

    months_in_range = [f"{m:02d}-{y}" for y, m in monthly._months(three_months, today)]
    rows, trend, built = per_month("vendor", [V2], "published")
    expected = Counter([ym(now - timedelta(days=3)), ym(now - timedelta(days=10))])
    check("every month of the range, 0 included", list(rows) == months_in_range and len(rows) >= 3
          and any(v[0] == 0 for v in rows.values()), str(rows))
    check("published date: Beta's 2 advisories by published month, the rest 0",
          {m: v[0] for m, v in rows.items()} == {m: expected.get(m, 0) for m in months_in_range}, str(rows))
    check("published date: titles and columns say what is counted",
          trend["title"] == "Per month (published date)"
          and [c["label"] for c in trend["columns"]][1:] == ["Advisories published that month",
                                                               "CVE decisions on them", "CVEs Updated on them"]
          and built["charts"][0]["title"] == "Advisories in this report, by published month", str(trend["columns"]))
    check("the note: only this report's advisories, not every one collected",
          trend["note"].startswith("Only the advisories in this report: the chosen vendors' advisories published "
                                   "in the range;") and "not every advisory collected" in trend["note"]
          and "Months with nothing show 0." in trend["note"], trend["note"])
    rows, trend, _ = per_month("client", [Y], "published")
    this_month = f"{today.month:02d}-{today.year}"
    check("client, published date: AL-1 counted in its published month, the old AL-2 not (published "
          "outside the range); its decisions grouped there too",
          sum(v[0] for v in rows.values()) == 1 and rows[ym(now - timedelta(days=5))][1] == 2, str(rows))
    rows, trend, built = per_month("client", [Y], "work")
    check("date of the work: grouped by the month of the work, so the old AL-2 (worked on now) counts too",
          rows[this_month][0] == 2 and sum(v[0] for m, v in rows.items() if m != this_month) == 0
          and rows[this_month][2] == 1, str(rows))
    check("date of the work: titles and note", trend["title"] == "Per month (work date)"
          and [c["label"] for c in trend["columns"]][1] == "Advisories with work that month"
          and "that had client work in the range" in trend["note"] and "Done on" in trend["note"]
          and built["charts"][0]["title"] == "CVE decisions and updates in this report, by month of the work",
          trend["note"])
    rows, trend, _ = per_month("vendor", [V2], "published", advisory=["REVIEWING"])
    check("a status filter: named in the note, only those advisories counted",
          "status filter: Advisory status: Reviewing" in trend["note"]
          and sum(v[0] for v in rows.values()) == 1, trend["note"])
    _, _, built = per_month("client", [X, Y], "published", factors=("trend", "remediation"),
                            charts=("per_month", "time_per_client"))
    charts = {c["key"]: c for c in built["charts"]}
    check("whole numbers: count charts integer, hours not", charts["per_month"]["integer"] is True
          and charts["time_per_client"]["integer"] is False)
    check("axis step: whole numbers about 5 steps", report_export.integer_step({"series": [{"values": [0, 1]}]})
          == 1 and report_export.integer_step({"series": [{"values": [23]}]}) == 5
          and report_export.integer_step({"integer": False, "series": [{"values": [2.5]}]}) is None)
    with zipfile.ZipFile(io.BytesIO(report_export.render_xlsx(built))) as book:
        xml = "".join(book.read(n).decode() for n in book.namelist() if n.startswith("xl/charts/chart"))
    check("Excel: the count chart's axis in whole steps", '<c:majorUnit val="1"/>' in xml and 'formatCode="0"' in xml)
    check("PDF builds with whole-number axes", report_export.render_pdf(built).startswith(b"%PDF"))
    from dashboard.states.reports import chart_view

    check("dashboard: the chart gets the integer flag (no decimals on the axis)",
          chart_view(charts["per_month"])["integer"] is True and chart_view(charts["time_per_client"])["integer"]
          is False)

    # ------------------------------------------------------------------
    print("Vendor based: no \"Advisories and CVEs per vendor\" chart")
    with SessionLocal() as db:
        offered = [c["key"] for c in monthly.options(db, "vendor")["charts"]]
        me = db.scalar(__import__("sqlalchemy").select(AppUser).where(AppUser.username == "Fake Analyst"))
        every_vendor_chart = [k for k, _, _ in monthly.CHARTS["vendor"]]
        request = monthly.parse_request("vendor", [], last30["date_from"], last30["date_to"], "published",
                                        ["counts"], every_vendor_chart + ["advisories_cves_per_vendor"])
        built = monthly.build(db, request, user=me, detail_limit=None)
    check("not offered any more", "advisories_cves_per_vendor" not in offered and len(offered) == 9, str(offered))
    check("an old request with it still works and simply leaves it out",
          [c["key"] for c in built["charts"]] == every_vendor_chart
          and not any(c["title"] == "Advisories and CVEs per vendor" for c in built["charts"]))
    summary = {r[0]: r for r in built["tables"][0]["rows"]}
    check("the numbers stay in the summary table (Advisories, CVEs)",
          [c["label"] for c in built["tables"][0]["columns"]] == ["Vendor", "Advisories", "CVEs"]
          and summary["AlphaVendor"][1:] == [1, 2], str(summary))
    with zipfile.ZipFile(io.BytesIO(report_export.render_xlsx(built))) as book:
        chart_files = [n for n in book.namelist() if n.startswith("xl/charts/chart")]
        xml = "".join(book.read(n).decode() for n in chart_files)
    check("Excel: every vendor chart (9), none of it", len(chart_files) == 9
          and "Advisories and CVEs per vendor" not in xml, str(chart_files))
    import pdfplumber as _pp

    with _pp.open(io.BytesIO(report_export.render_pdf(built))) as pdf:
        pdf_text = " ".join(" ".join((page.extract_text() or "").split()) for page in pdf.pages)
    check("PDF: not there", "Advisories and CVEs per vendor" not in pdf_text and "Advisories per vendor" in pdf_text)
    from dashboard.states.reports import DEFAULT_CHARTS

    check("vendor reports open with Advisories per vendor and, of the new per-vendor charts, only "
          "Remediation (hours) per vendor ticked",
          DEFAULT_CHARTS["vendor"] == ["advisories_per_vendor", "remediation_per_vendor"])
    check("...Advisories per severity can still be chosen", "advisories_per_severity" in offered)

    print("Client based: no \"Advisories and CVEs per client\" chart")
    with SessionLocal() as db:
        offered = [c["key"] for c in monthly.options(db, "client")["charts"]]
        every_client_chart = [k for k, _, _ in monthly.CHARTS["client"]]
        request = monthly.parse_request("client", [X, Y], last30["date_from"], last30["date_to"], "published",
                                        ["concerned"], every_client_chart + ["advisories_per_client"])
        built = monthly.build(db, request, user=me, detail_limit=None)
    check("not offered any more (client page section too: same options)",
          "advisories_per_client" not in offered and len(offered) == 9, str(offered))
    check("an old request with it still works and leaves it out",
          [c["key"] for c in built["charts"]] == every_client_chart
          and not any("per client" in c["title"] and "Advisories" in c["title"] for c in built["charts"]))
    summary = table(built, "summary")
    check("the numbers stay in the summary table (Advisories, CVEs)",
          (summary[name("X")]["Advisories"], summary[name("X")]["CVEs"]) == (3, 4), str(summary))
    with zipfile.ZipFile(io.BytesIO(report_export.render_xlsx(built))) as book:
        xml = "".join(book.read(n).decode() for n in book.namelist() if n.startswith("xl/charts/chart"))
    with _pp.open(io.BytesIO(report_export.render_pdf(built))) as pdf:
        pdf_text = " ".join(" ".join((page.extract_text() or "").split()) for page in pdf.pages)
    check("Excel and PDF: not there", "Advisories and CVEs per client" not in xml
          and "Advisories and CVEs per client" not in pdf_text)
    check("client defaults: as before + Remediation (hours) per vendor (the only new one ticked)",
          DEFAULT_CHARTS["client"] == ["advisories_per_vendor", "time_per_client", "remediation_per_vendor"])

    # ------------------------------------------------------------------
    print("Exports, roles, nothing written, nothing stored")
    before = {t: count(t) for t in ("client_cve_tracking", "workflow_history", "client_item_times",
                                    "advisory_tracking", "client_assignments")}
    audits = count("audit_logs")
    every = params("client", CLIENT_FACTORS, "published", ids=[X, Y], charts=[c for c, _, _ in __import__(
        "app.services.reports", fromlist=["CHARTS"]).CHARTS["client"]])
    for label, session in (("CVE", analyst), ("Delivery", deliverer), ("Control room", room)):
        pdf = session.get("/api/reports/export.pdf", params=every)
        xlsx = session.get("/api/reports/export.xlsx", params=every)
        check(f"{label}: PDF and Excel", pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
              and xlsx.status_code == 200 and xlsx.content.startswith(b"PK"), f"{pdf.status_code} {xlsx.status_code}")
    check("attachment, no-store", "attachment" in pdf.headers.get("content-disposition", "")
          and pdf.headers.get("cache-control") == "no-store")
    with zipfile.ZipFile(io.BytesIO(xlsx.content)) as book:
        names = book.namelist()
        workbook = book.read("xl/workbook.xml").decode()
    check("Excel: Report sheet, one sheet per table, Charts + Chart data",
          all(f'name="{s}"' in workbook for s in ("Report", "Summary per client", "Detail list", "Charts",
                                                   "Chart data")), workbook[:400])
    check("Excel: real charts (every client chart: 9)",
          sum(1 for n in names if n.startswith("xl/charts/chart")) == 9, str(names))
    check("exports write nothing at all: no audit entry, nothing else changed",
          {t: count(t) for t in before} == before and count("audit_logs") == audits
          and count("audit_logs WHERE entity_type = 'REPORT'") == 0)
    # An export entry from before the change (kept 7 days): not listed.
    with raw.begin() as connection:
        connection.execute(text(
            "INSERT INTO audit_logs (username, action, entity_type, entity_id, changes, created_at) "
            "VALUES ('Fake Analyst', 'EXPORT', 'REPORT', NULL, '{\"format\": \"pdf\"}', now())"))
    listed = analyst.get("/api/audit-logs/", params={"limit": 200}).json()["items"]
    only = analyst.get("/api/audit-logs/", params={"entity_type": "REPORT"}).json()
    check("Recent Changes: export entries not shown (not even with their type)",
          not any(item["entity_type"] == "REPORT" for item in listed) and only["items"] == []
          and only["total"] == 0, str(only)[:200])
    with raw.begin() as connection:
        connection.execute(text("DELETE FROM audit_logs WHERE entity_type = 'REPORT'"))
    exports = [p for p in Path(tmp).rglob("*") if p.suffix in (".pdf", ".xlsx")] + \
        [p for p in REPO.rglob("*-report-*") if ".git" not in p.parts]
    check("no export file stored", not exports, str(exports[:3]))

    # ------------------------------------------------------------------
    print("Filter by status (nothing ticked in a group = all)")

    def filtered(base, factors, advisory=(), client=(), ids=()):
        query = params(base, factors, "published", ids=ids) + [("advisory_status", s) for s in advisory] + \
            [("client_status", s) for s in client]
        response = analyst.get("/api/reports/run", params=query)
        assert response.status_code == 200, response.text[:300]
        return response.json()

    every_factor = ["concerned", "statuses", "analysis", "remediation", "total", "severity", "detail"]
    report = filtered("client", every_factor, client=["UPDATED"])
    summary, detail = table(report, "summary"), next(t for t in report["tables"] if t["key"] == "detail")
    sx = summary.get(name("X"), {})
    check("client Updated only: X counts only its Updated CVE (1 advisory, 1 CVE, analysis 120, its 90 min)",
          [sx.get(k) for k in ("Advisories", "CVEs", "Updated", "Not affected", "Not checked", "Analysis time",
                               "Remediation time")] == [1, 1, 1, 0, 0, 120, 90], str(sx))
    check("...Y and Z: nothing Updated in the range", summary.get(name("Y"), {}).get("Advisories") == 0
          and summary.get(name("Z"), {}).get("CVEs") == 0, str(summary))
    check("...detail list: only Updated rows", detail["total_rows"] == 1
          and {r[7] for r in detail["rows"]} == {"Updated"}, str(detail["rows"]))
    check("...shown on the result", report["meta"]["status_filter"] == "Client status: Updated")
    report = filtered("client", every_factor, client=["NOT_AFFECTED"], ids=[X])
    sx = table(report, "summary").get(name("X"), {})
    check("client Not affected only: by hand and automatic; no analysis, no remediation (the Updated CVE's "
          "time is left out)", [sx.get(k) for k in ("CVEs", "Not affected", "Not affected (automatic)", "Affected",
                                                    "Analysis time", "Remediation time")] == [2, 1, 1, 0, 0, 0],
          str(sx))
    report = filtered("client", ["concerned"], advisory=["REVIEWING"])
    summary = table(report, "summary")
    check("advisory Reviewing only: just BE-4 (X and Z have it, Y doesn't)",
          [summary.get(name(c), {}).get("Advisories") for c in "XYZ"] == [1, 0, 1], str(summary))
    vendor = table(filtered("vendor", ["counts", "workflow"], advisory=["REVIEWING"]), "summary")
    check("...vendor based too: Alpha 0, Beta 1 (Reviewing)", vendor.get("AlphaVendor", {}).get("Advisories") == 0
          and vendor.get("BetaVendor", {}).get("Reviewing") == 1 and vendor.get("BetaVendor", {}).get("New") == 0,
          str(vendor))
    report = filtered("client", ["concerned", "statuses"], advisory=["NEW"], client=["SCHEDULED"])
    summary = table(report, "summary")
    check("both groups together: New advisories, Scheduled CVEs (Y on AL-1, Z on BE-3)",
          [(summary.get(name(c), {}).get("Advisories"), summary.get(name(c), {}).get("Scheduled")) for c in "XYZ"]
          == [(0, 0), (1, 1), (1, 1)], str(summary))
    check("...label", report["meta"]["status_filter"] == "Advisory status: New · Client status: Scheduled")
    report = filtered("client", every_factor, advisory=["COMPLETED"])
    check("Completed only (none here): every count, time and the detail list are empty",
          all(row[1] == 0 for row in next(t for t in report["tables"] if t["key"] == "summary")["rows"])
          and next(t for t in report["tables"] if t["key"] == "detail")["total_rows"] == 0)
    check("no status ticked = all (as before)", filtered("client", ["concerned"])["meta"]["status_filter"]
          == "All statuses")
    for label, bad in (("advisory_status", "DONE"), ("client_status", "AFFECTED")):
        query = params("client", ["concerned"], "published") + [(label, bad)]
        check(f"unknown {label}: 400", analyst.get("/api/reports/run", params=query).status_code == 400)
    query = params("vendor", ["counts"], "published") + [("advisory_status", "COMPLETED"),
                                                         ("client_status", "UPDATED")]
    xlsx = deliverer.get("/api/reports/export.xlsx", params=query)
    pdf = deliverer.get("/api/reports/export.pdf", params=query)
    with zipfile.ZipFile(io.BytesIO(xlsx.content)) as book:
        strings = book.read("xl/sharedStrings.xml").decode()
    check("Excel header: the status filter next to the date range",
          "Status filter" in strings and "Advisory status: Completed · Client status: Updated" in strings)
    check("PDF built with the filter", pdf.status_code == 200 and pdf.content.startswith(b"%PDF"))

    # ------------------------------------------------------------------
    print("Columns (summary and detail: hide_summary / hide_detail)")

    def run_hidden(base, factors, hide_summary=(), hide_detail=(), kind="run", session=analyst):
        query = params(base, factors, "published") + [("hide_summary", h) for h in hide_summary] + \
            [("hide_detail", h) for h in hide_detail]
        return session.get(f"/api/reports/{kind}", params=query)

    col_factors = ["concerned", "statuses", "analysis", "detail", "trend"]
    full = run_hidden("client", col_factors).json()
    labels = {t["key"]: [c["label"] for c in t["columns"]] for t in full["tables"]}
    hide = ["CVEs", "Not checked", "Analysis time", "Client", "Nope, not a column"]
    report = run_hidden("client", col_factors, hide_summary=hide, hide_detail=["Title", "CVSS"]).json()
    got = {t["key"]: [c["label"] for c in t["columns"]] for t in report["tables"]}
    check("summary: the hidden columns left out, the rest in the table's order",
          got["summary"] == [c for c in labels["summary"] if c not in ("CVEs", "Not checked", "Analysis time")],
          str(got["summary"]))
    check("...the client column always stays (hiding it is ignored), unknown labels ignored",
          got["summary"][0] == "Client" and "Advisories" in got["summary"])
    sx = table(report, "summary").get(name("X"), {})
    check("...values still under the right column", (sx.get("Advisories"), sx.get("Affected"),
                                                      sx.get("Analysis items")) == (3, 1, 1), str(sx))
    check("detail: Title and CVSS left out", got["detail"] == [c for c in labels["detail"]
                                                                if c not in ("Title", "CVSS")]
          and all(len(r) == len(got["detail"]) for t in report["tables"] if t["key"] == "detail" for r in t["rows"]),
          str(got["detail"]))
    check("other tables untouched (per month)", got["trend"] == labels["trend"])
    vendor = run_hidden("vendor", ["counts", "clients"], hide_summary=["Clients with the vendor", "Vendor"]).json()
    check("vendor based: the same, the vendor column stays",
          [c["label"] for c in vendor["tables"][0]["columns"]] == ["Vendor", "Advisories", "CVEs"],
          str(vendor["tables"][0]["columns"]))
    check("too many or too long hidden labels: 400",
          run_hidden("client", ["concerned"], hide_summary=[f"c{i}" for i in range(101)]).status_code == 400
          and run_hidden("client", ["concerned"], hide_detail=["x" * 101]).status_code == 400)

    def xlsx_header(content: bytes, sheet: int, row: int) -> list[str]:
        """The header row of one sheet (XlsxWriter: shared strings)."""
        with zipfile.ZipFile(io.BytesIO(content)) as book:
            strings = re.findall(r"<t[^>]*>(.*?)</t>", book.read("xl/sharedStrings.xml").decode(), re.S)
            xml = book.read(f"xl/worksheets/sheet{sheet}.xml").decode()
        cells = re.search(rf'<row r="{row}"[^>]*>(.*?)</row>', xml, re.S).group(1)
        return [html.unescape(strings[int(v)]) for v in re.findall(r'<c r="[A-Z]+\d+"[^>]*t="s"[^>]*><v>(\d+)</v>',
                                                                     cells)]

    xlsx = run_hidden("client", ["concerned", "statuses", "detail"], hide_summary=["Not affected (automatic)", "CVEs"],
                      hide_detail=["Title", "ZZ free text"], kind="export.xlsx")
    summary_head, detail_head = xlsx_header(xlsx.content, 2, 1), xlsx_header(xlsx.content, 4, 1)
    check("Excel: only the ticked summary columns, same order",
          summary_head == ["Client", "Advisories", "Not checked", "Affected", "Not affected", "Reviewing",
                           "Scheduled", "Updated"], str(summary_head))
    check("Excel: detail list without Title", "Title" not in detail_head and detail_head[:3] ==
          ["Client", "Vendor", "Advisory"] and "CVE" in detail_head, str(detail_head))
    import pdfplumber

    def pdf_text(response) -> str:
        with pdfplumber.open(io.BytesIO(response.content)) as pdf:
            return "\n".join(page.extract_text() or "" for page in pdf.pages)

    shown = pdf_text(run_hidden("client", ["statuses"], kind="export.pdf"))
    hidden_pdf = pdf_text(run_hidden("client", ["statuses"], hide_summary=["Not affected (automatic)"],
                                     kind="export.pdf"))
    check("PDF: the hidden column is gone, the others stay",
          "(automatic)" in shown and "(automatic)" not in hidden_pdf and "Scheduled" in hidden_pdf)

    # ------------------------------------------------------------------
    print("Selection: exactly the ticked ones; result / header: All or the names")
    with SessionLocal() as db:
        every_client = sorted(c.id for c in db.scalars(__import__("sqlalchemy").select(Client)))
        every_vendor = sorted(v.id for v in db.scalars(__import__("sqlalchemy").select(Vendor)))

    def chosen(base, ids, kind="run"):
        response = analyst.get(f"/api/reports/{kind}", params=params(base, ["concerned" if base == "client"
                                                                            else "counts"], "published", ids=ids))
        assert response.status_code == 200, response.text[:300]
        return response

    for base, ids, label in (
            ("client", every_client, "All clients"), ("client", [], "All clients"),
            ("client", [Y, X], f"{name('X')}, {name('Y')}"), ("client", [Y], name("Y")),
            ("vendor", every_vendor, "All vendors"), ("vendor", [V2], "BetaVendor")):
        meta = chosen(base, ids).json()["meta"]
        check(f"{base}, {len(ids) or 'no'} ids: {label!r}", meta["selection"] == label, str(meta))
    report = chosen("client", [X, Y]).json()
    check("the report uses exactly the ticked clients", sorted(table(report, "summary"))
          == sorted([name("X"), name("Y"), "All selected"]), str(list(table(report, "summary"))))
    audits = count("audit_logs")
    exports = [chosen("client", every_client, "export.xlsx"), chosen("client", [X, Y], "export.xlsx"),
               chosen("vendor", [V2], "export.pdf"), chosen("client", [X, Y], "export.pdf")]
    report_sheet = [cell for row in range(3, 11) for cell in xlsx_header(exports[1].content, 1, row)]
    check("Excel header (Report sheet): the chosen names",
          report_sheet[2:4] == ["Clients", f"{name('X')}, {name('Y')}"], str(report_sheet))
    with zipfile.ZipFile(io.BytesIO(exports[0].content)) as book:
        check("...all ticked: All clients", "All clients" in book.read("xl/sharedStrings.xml").decode())
    import pdfplumber as _plumber
    with _plumber.open(io.BytesIO(exports[2].content)) as pdf:
        first = pdf.pages[0].extract_text()
    check("PDF header (vendor): the vendor's name", "Vendors: BetaVendor" in first, first[:300])
    with _plumber.open(io.BytesIO(exports[3].content)) as pdf:
        head = " ".join(pdf.pages[0].extract_text().split("Summary per client")[0].split())
    check("PDF header (client): the chosen names", f"Clients: {name('X')}, {name('Y')}" in head, head)
    check("these exports wrote nothing either", count("audit_logs") == audits)
    with SessionLocal() as db:
        extra = [Client(name=f"Fake Extra {n:02d}") for n in range(12, 0, -1)]
        db.add_all(extra)
        db.commit()
        extra_ids = [c.id for c in extra]
    meta = chosen("client", extra_ids).json()["meta"]
    check("more than 10: the first 10 (A-Z) and '+2 more'", meta["selection"]
          == ", ".join(f"Fake Extra {n:02d}" for n in range(1, 11)) + " +2 more", meta["selection"])
    meta = chosen("client", extra_ids[:2] + [X, Y] + extra_ids[2:8]).json()["meta"]
    check("exactly 10: all names, no '+N more'", "more" not in meta["selection"]
          and meta["selection"].count(", ") == 9, meta["selection"])

    # ------------------------------------------------------------------
    print("Who worked on it: time credited to the assigned person")
    from sqlalchemy import select as sa_select

    from app.db.models import ClientAssignment, User
    from app.services import reports as report_service

    with SessionLocal() as db:
        create_user(db, username="Fake Reviewer", password=PASSWORD)
        create_user(db, username="Fake Patcher", password=PASSWORD)
        alpha = db.scalar(sa_select(Vendor).where(Vendor.name == "AlphaVendor"))
        ids = {}
        for ref in ("AL-9", "AL-10", "AL-11"):
            cve = CVE(cve_id=f"CVE-2026-39{ref[-2:].replace('-', '0')}")
            adv = Advisory(vendor_id=alpha.id, advisory_id=ref, title=f"Advisory {ref}", cvss=7.0, severity="High",
                           published_at=now, updated_at=now, source_url=f"https://example.invalid/{ref}",
                           source_type="html", collected_at=now)
            db.add_all([cve, adv])
            db.flush()
            db.add(AdvisoryCVE(advisory_id=adv.id, cve_id=cve.id))
            ids[ref] = (adv.id, cve.cve_id)
        users = {u.username: u.id for u in db.scalars(sa_select(User))}
        # AL-9 / X: Review and Scheduled assigned BEFORE the analyst sets it
        # Updated (the analyst is neither).
        db.add_all([
            ClientAssignment(advisory_id=ids["AL-9"][0], client_id=X, stage="review",
                             assignee_id=users["Fake Reviewer"], assigned_at=now),
            ClientAssignment(advisory_id=ids["AL-9"][0], client_id=X, stage="update",
                             assignee_id=users["Fake Patcher"], assigned_at=now),
        ])
        db.commit()

    def set_updated(client_id, ref, minutes):
        advisory_id, cve = ids[ref]
        response = analyst.put(f"/api/clients/{client_id}/cves/{cve}/tracking",
                               json={"advisory_id": advisory_id, "status": "UPDATED", "is_affected": True,
                                     "time_spent": {cve: minutes}})
        assert response.status_code == 200, response.text[:300]

    set_updated(X, "AL-9", 50)
    set_updated(Y, "AL-10", 25)      # nobody assigned, ever
    set_updated(X, "AL-11", 15)      # nobody assigned then...
    with SessionLocal() as db:
        # ...AL-11: the Scheduled stage assigned only afterwards (current).
        db.add(ClientAssignment(advisory_id=ids["AL-11"][0], client_id=X, stage="update",
                                assignee_id=users["Fake Patcher"], assigned_at=now))
        # AL-9: the Scheduled person changed after the update: no effect.
        row = db.scalar(sa_select(ClientAssignment).where(ClientAssignment.advisory_id == ids["AL-9"][0],
                                                          ClientAssignment.stage == "update"))
        row.assignee_id = users["Fake Reviewer"]
        db.commit()
        me = db.scalar(sa_select(User).where(User.username == "Fake Analyst"))
        request = report_service.parse_request("client", [X, Y], last30["date_from"], last30["date_to"],
                                               "published", ["people"], [])
        built = report_service.build(db, request, user=me, detail_limit=None)
    people = next(t for t in built["tables"] if t["key"] == "people")
    people_labels = [c["label"] for c in people["columns"]]
    by = {(r[0], r[1]): dict(zip(people_labels, r)) for r in people["rows"]}
    patcher, reviewer = by.get((name("X"), "Fake Patcher"), {}), by.get((name("X"), "Fake Reviewer"), {})
    check("columns: items handled, analysis and remediation time",
          people_labels[-3:] == ["Items handled", "Analysis time", "Remediation time"], str(people_labels))
    check("remediation -> the Scheduled person at the moment it was set Updated (AL-9: 50 min), not the "
          "analyst who clicked, nor the person assigned later",
          patcher.get("Remediation time") == 50 + 15 and reviewer.get("Remediation time") == 0, str(by))
    check("nobody assigned then -> the current Scheduled assignee (AL-11: 15 min to the Patcher)",
          patcher.get("Items handled") == 2, str(patcher))
    check("analysis -> the Review person at the first decision (AL-9: 2 h to the Reviewer)",
          reviewer.get("Analysis time") == 120 and reviewer.get("Items handled") == 1, str(reviewer))
    analyst_y = by.get((name("Y"), "Fake Analyst"), {})
    check("nobody assigned at all -> the user who recorded it (AL-10: 25 min and its 2 h analysis to the analyst)",
          analyst_y.get("Remediation time") == 25 and analyst_y.get("Analysis time") >= 120, str(analyst_y))
    check("status changes stay with who really clicked (the analyst, not the assignees)",
          patcher.get("Status changes in the range") == 0 and reviewer.get("Status changes in the range") == 0
          and by.get((name("X"), "Fake Analyst"), {}).get("Status changes in the range", 0) >= 2, str(by))
    check("the note under the table", people["note"].startswith(
        "Time is credited to the assigned person; if nobody was assigned, to the person who recorded it."))
    from app.services.report_export import render_pdf, render_xlsx

    xlsx_bytes = render_xlsx(built)
    with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as book:
        strings = book.read("xl/sharedStrings.xml").decode()
    check("Excel: the note and the new columns", "Time is credited to the assigned person" in strings
          and "Items handled" in strings and "Fake Patcher" in strings)
    import pdfplumber as _pdf

    with _pdf.open(io.BytesIO(render_pdf(built))) as pdf:
        pdf_text = " ".join(" ".join(page.extract_text().split()) for page in pdf.pages)
    check("PDF: the note and the credited person", "Time is credited to the assigned person" in pdf_text
          and "Fake Patcher" in pdf_text, pdf_text[:300])

    print("Bad requests and login")
    for label, bad in (("unknown factor", params("client", ["nope"], "published")),
                       ("no factor", params("client", [], "published")),
                       ("end before start", [("base", "client"), ("date_from", "2026-05-02"), ("date_to", "2026-05-01"),
                                             ("factor", "concerned")]),
                       ("unknown client", params("client", ["concerned"], "published", ids=[999999])),
                       ("bad base", params("product", ["concerned"], "published")),
                       ("bad chart", params("client", ["concerned"], "published", charts=["nope"]))):
        check(f"{label}: 400", analyst.get("/api/reports/run", params=bad).status_code == 400)
    anonymous = TestClient(app)
    check("no login: 401 on every route", all(anonymous.get(f"/api/reports/{r}", params=every).status_code == 401
                                              for r in ("run", "export.pdf", "export.xlsx", "options")))
    options = room.get("/api/reports/options", params={"base": "vendor"}).json()
    check("options: vendors, factors, charts, analysis setting",
          [c["name"] for c in options["choices"]] == ["AlphaVendor", "BetaVendor"]
          and options["analysis_minutes"] == 120 and options["default_basis"] == "published"
          and not any(f["key"] == "planned" for f in
                      room.get("/api/reports/options", params={"base": "client"}).json()["factors"]))

    # ------------------------------------------------------------------
    print("Dashboard")
    from dashboard.states.reports import ReportsState, preset_range

    june = date(2026, 6, 17)
    check("presets", preset_range("last_30", june) == (date(2026, 5, 19), june)
          and preset_range("this_month", june) == (date(2026, 6, 1), june)
          and preset_range("last_month", june) == (date(2026, 5, 1), date(2026, 5, 31))
          and preset_range("this_quarter", june) == (date(2026, 4, 1), june)
          and preset_range("this_year", june) == (date(2026, 1, 1), june)
          and preset_range("last_month", date(2026, 1, 9)) == (date(2025, 12, 1), date(2025, 12, 31)))
    from dashboard.pages.dashboard_page import index
    from dashboard.pages.reports_page import reports_page
    page = str(index().render())
    rendered_reports = str(reports_page().render())
    check("page: Filter by status, both groups, before Run report",
          "Filter by status" in rendered_reports and "NOT_APPLICABLE" in rendered_reports
          and "NOT_CHECKED" in rendered_reports
          and rendered_reports.index("Filter by status") < rendered_reports.index("Run report"))
    import inspect
    check("the dashboard buttons open it with the default statuses (set on load, nothing in the URL)",
          "self._default_statuses()" in inspect.getsource(ReportsState._load_base)
          and "/reports?base=client" in page and "/reports?base=vendor" in page
          and "advisory_status" not in page and "client_status" not in page)
    check("dashboard: Reports block with the two buttons, no Saved Searches block",
          "Client based report" in page and "Vendor based report" in page and "/reports?base=client" in page
          and "Saved Searches" not in page)
    from dashboard.pages.advisories_page import advisories_page
    from dashboard.states.saved_searches import summary
    advisories = str(advisories_page().render())
    check("saved searches still reachable: the Advisories page lists them (open, delete), loads them on open",
          "Saved searches" in advisories and "saved_search_id=" not in page and "Delete saved search" in advisories
          and "load_saved_searches" in (REPO / "dashboard/dashboard/dashboard.py").read_text())
    check("...with the same summary as before", summary({"vendor": ["Cisco"], "severity": "High", "min_cvss": 7})
          == "Cisco · High · CVSS ≥ 7" and summary({}) == "No filters")
    rendered = str(reports_page().render())
    check("Reports page: base, dates, factors, charts, table scroll, exports",
          all(w in rendered for w in ("Client based", "Vendor based", "Run report", "Export PDF", "Export Excel",
                                      "overflowX", "PieChart", "BarChart")), "")
    check("state: base from the URL", "base" in ReportsState.load_page.fn.__code__.co_names
          or "query_parameters" in ReportsState.load_page.fn.__code__.co_names)

    print("Dashboard: Columns")
    from dashboard.states.reports import parse_hidden, table_view

    check("Columns button, Select all / none, Reset to default on the page",
          all(w in rendered for w in ("Columns", "Select none", "Reset to default", "is always shown")), "")
    check("the choice is kept in this browser (localStorage)",
          getattr(ReportsState.get_fields()["hidden_columns"].default, "name", "") == "report_hidden_columns")
    check("a broken stored choice counts as nothing hidden",
          parse_hidden("not json") == {} and parse_hidden("[1]") == {}
          and parse_hidden('{"client": {"summary": ["A", 3], "people": ["B"]}, "x": {}}')
          == {"client": {"summary": ["A"]}})
    state = ReportsState(_reflex_internal_init=True)
    state.base = "client"
    state.report_tables = [table_view(t) for t in full["tables"]]
    summary_labels = labels["summary"]

    def shown(key="summary"):
        return next(t for t in state.tables if t["key"] == key)

    check("default: every column ticked and shown", shown()["columns"] == summary_labels
          and all(c["shown"] for c in shown()["choices"]) and state.hidden_columns == "{}")
    check("the list: every column but the client one, in the table's order",
          [c["label"] for c in shown()["choices"]] == summary_labels[1:])
    state.toggle_column("summary", "CVEs")
    state.toggle_column("summary", "Not checked")
    check("untick: hidden at once (no new run), rows follow",
          shown()["columns"] == [c for c in summary_labels if c not in ("CVEs", "Not checked")]
          and all(len(r) == len(shown()["columns"]) for r in shown()["rows"])
          and shown()["columns_label"] == f"Columns ({len(summary_labels) - 3} of {len(summary_labels) - 1})")
    check("the client column can't be hidden", (state.toggle_column("summary", "Client"), shown()["columns"][0])[1]
          == "Client")
    check("exports send the hidden columns; a run doesn't",
          [p for p in state._params(export=True) if p[0].startswith("hide")]
          == [("hide_summary", "CVEs"), ("hide_summary", "Not checked")]
          and not [p for p in state._params() if p[0].startswith("hide")])
    check("kept in this browser per base (the vendor base has its own)",
          json.loads(state.hidden_columns) == {"client": {"summary": ["CVEs", "Not checked"]}})
    state.base = "vendor"
    check("...vendor base: nothing hidden", not [p for p in state._params(export=True) if p[0].startswith("hide")])
    state.base = "client"
    state.toggle_column("summary", "CVEs")
    check("tick again: shown", "CVEs" in shown()["columns"] and "Not checked" not in shown()["columns"])
    state.hide_all_columns("summary")
    check("Select none: only the client column", shown()["columns"] == ["Client"]
          and not any(c["shown"] for c in shown()["choices"]))
    state.show_all_columns("summary")
    check("Select all: every column", shown()["columns"] == summary_labels)
    state.toggle_column("detail", "Title")
    state.toggle_column("summary", "CVEs")
    state.reset_columns("summary")
    check("Reset to default: that table back to every column, nothing remembered for it",
          shown()["columns"] == summary_labels and "Title" not in shown("detail")["columns"]
          and json.loads(state.hidden_columns) == {"client": {"detail": ["Title"]}})
    other = [t for t in state.tables if t["key"] not in ("summary", "detail")]
    check("other tables have no chooser", other and not any(t["choosable"] for t in other))

    print("Dashboard: client / vendor list (All ticks every box)")
    check("All and None buttons, count, the hint", all(w in rendered for w in (
        "select_all", "select_none", "selection_label", "Select at least one")) and "None ticked = all" not in rendered)
    check("the page (and the dashboard buttons) opens with every one ticked",
          "self.selected = [c[\"id\"] for c in self.choices]" in inspect.getsource(ReportsState._load_base))
    pick = ReportsState(_reflex_internal_init=True)
    pick.choices = [{"id": str(i), "name": n} for i, n in enumerate(["Fake Acme", "Fake Beta", "Fake Acme Two",
                                                                      "Fake Gamma"], start=1)]
    pick.selected = [c["id"] for c in pick.choices]
    pick.factors, pick.date_from, pick.date_to = ["concerned"], "2026-11-01", "2026-11-19"

    def ids():
        return [v for k, v in pick._params() if k == "id"]

    check("all ticked: '4 of 4 selected', the report asks for all (no id list)",
          pick.selection_label == "4 of 4 selected" and ids() == [] and pick.can_run and pick.all_shown_ticked)
    pick.toggle_choice("2")
    check("untick one: '3 of 4 selected', exactly the ticked ids", pick.selection_label == "3 of 4 selected"
          and ids() == ["1", "3", "4"] and not pick.all_shown_ticked)
    pick.select_all()
    check("All: every box ticked again", pick.selected == ["1", "2", "3", "4"])
    pick.select_all()
    check("All again: every box unticked; Run report and exports off, 'Select at least one'",
          pick.selected == [] and not pick.can_run and pick.run_hint == "Select at least one"
          and pick.selection_label == "0 of 4 selected")
    pick.search = "acme"
    pick.select_all()
    check("with a search: All ticks only the ones shown", pick.selected == ["1", "3"] and ids() == ["1", "3"])
    pick.search = ""
    pick.select_all()
    pick.search = "gamma"
    pick.select_none()
    check("None with a search: unticks only the ones shown", pick.selected == ["1", "2", "3"])
    pick.search = ""
    pick.select_none()
    check("None: unticks all", pick.selected == [] and not pick.can_run)
    pick.toggle_choice("4")
    check("one ticked: runs with just it", pick.can_run and ids() == ["4"] and pick.run_hint == "")

    print("Client page: the \"Report\" section (the same code, this client only)")
    import asyncio

    from dashboard.components.client_report import client_report_section
    from dashboard.states.reports import ClientReportState, ReportsBase

    check("one set of code: both states are copies of the same base (mixin), each with its own values",
          issubclass(ReportsState, ReportsBase) and issubclass(ClientReportState, ReportsBase)
          and ReportsState.get_full_name() != ClientReportState.get_full_name())
    check("column choices remembered the same way (one localStorage entry)",
          getattr(ClientReportState.get_fields()["hidden_columns"].default, "name", "")
          == getattr(ReportsState.get_fields()["hidden_columns"].default, "name", "") == "report_hidden_columns")
    section = ClientReportState(_reflex_internal_init=True)
    check("collapsed by default", section.expanded is False and section.has_report is False)

    async def fake_load(self, base):
        """The options the API would give (no API call in this test)."""
        self.base = base
        self.choices = [{"id": str(X), "name": name("X")}, {"id": str(Y), "name": name("Y")}]
        self.selected = [c["id"] for c in self.choices]
        self.factor_options = [{"key": "concerned", "label": "Advisories", "group": "Advisories"}]
        self.factors, self.charts, self.basis = ["concerned"], [], "work"
        self.date_from, self.date_to = last30["date_from"], last30["date_to"]

    real_load = ReportsBase._load_base
    ClientReportState._load_base = fake_load
    try:
        asyncio.run(section.toggle(X, name("X")))
    finally:
        ClientReportState._load_base = real_load
    check("opened: this client only (no list), client based", section.expanded and section.base == "client"
          and section.choices == [{"id": str(X), "name": name("X")}] and section.selected == [str(X)]
          and section.reports_href == f"/reports?base=client&client={X}")
    page = ReportsState(_reflex_internal_init=True)
    page.choices = [{"id": str(X), "name": name("X")}, {"id": str(Y), "name": name("Y")}]
    page.selected = [str(X)]
    page.base, page.basis, page.factors, page.charts = "client", "work", ["concerned"], []
    page.date_from, page.date_to = last30["date_from"], last30["date_to"]
    check("the request is the Reports page's with only this client ticked", section._params() == page._params()
          and ("id", str(X)) in section._params(), str(section._params()))
    with SessionLocal() as db:
        me = db.scalar(__import__("sqlalchemy").select(AppUser).where(AppUser.username == "Fake Analyst"))

        def build(params):
            values: dict[str, list[str]] = {}
            for key, value in params:
                values.setdefault(key, []).append(value)
            one = lambda key: values.get(key, [""])[0]  # noqa: E731
            request = monthly.parse_request(one("base"), values.get("id"), one("date_from"), one("date_to"),
                                            one("basis"), values.get("factor"), values.get("chart"))
            built = monthly.build(db, request, user=me, detail_limit=None)
            built["meta"].pop("generated_at")
            return built

        from_section, from_page = build(section._params(export=True)), build(page._params(export=True))
    check("same report: same numbers and header (the client's name)", from_section == from_page
          and from_section["meta"]["selection"] == name("X")
          and list(table(from_section, "summary")) == [name("X")], str(from_section["meta"]))
    check("the section always sends this client (never \"all\", even as the only choice)",
          [p for p in section._params() if p[0] == "id"] == [("id", str(X))])
    section.has_report = True
    section.reset_section()
    check("another client page: collapsed again, nothing kept", not section.expanded and section.for_client == ""
          and not section.has_report)
    import inspect

    check("\"Open in Reports\": the Reports page ticks only that client (?client=)",
          '"client"' in inspect.getsource(ReportsState.load_page.fn)
          and "self.selected = [client_id]" in inspect.getsource(ReportsState.load_page.fn))
    rendered_section = str(client_report_section().render())
    from dashboard.pages.client_detail_page import client_detail_page

    client_page = str(client_detail_page().render())
    check("on the client page, before Recent related CVEs: header, arrow, Open in Reports, the Reports "
          "page's controls", all(w in rendered_section for w in (
              "Report for this client", "Open in Reports", "/reports?base=client&client=", "Run report",
              "Export PDF", "Export Excel", "Filter by status", "Date range", "client_report_state"))
          and client_page.index("Report for this client") < client_page.index("Recent related CVEs")
          and "chooseWho" not in rendered_section and "Search clients" not in rendered_section)
    check("reset when a client page opens", "ClientReportState.reset_section"
          in (REPO / "dashboard/dashboard/dashboard.py").read_text())

    fake = advisory_work_and_vendor_charts(check, now, today)
    status_defaults_and_vendor_filter(check, today, fake)
    one_time_per_item_and_contract(check, now, today)

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


def advisory_work_and_vendor_charts(check, now: datetime, today: date) -> None:
    """Advisory work time = remediation (vendor: whole; client: split equally
    between the clients Affected for the advisory; none Affected = not in
    client reports), credited to who entered it; the per-vendor charts
    (Remediation (hours) per vendor, Total CVEs reported per vendor, CVE
    trend) on screen, PDF and Excel. Its own fake vendors and clients."""
    import pdfplumber
    from sqlalchemy import select as sa_select

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, Client, ClientCVETracking, ClientItemTime, ClientVendor, User, Vendor,
    )
    from app.db.session import SessionLocal
    from app.services import report_export, reports
    from dashboard.states.reports import DEFAULT_CHARTS, chart_view
    from dashboard.states.reports import hours_label as screen_hours

    print("Advisory work time is remediation; per-vendor charts")
    this_month = today.replace(day=1)
    previous = (this_month - timedelta(days=1)).replace(day=1)
    in_previous = datetime.combine(previous.replace(day=10), datetime.min.time().replace(hour=12), tzinfo=timezone.utc)
    with SessionLocal() as db:
        gamma, delta, epsilon = Vendor(name="GammaVendor"), Vendor(name="DeltaVendor"), Vendor(name="EpsilonVendor")
        p, q, r = (Client(name=f"Fake Client {n} {MARK}") for n in "PQR")
        cves = {ref: CVE(cve_id=f"CVE-2026-4{i:04d}") for i, ref in enumerate(("g1a", "g1b", "g2a", "d1a"))}
        db.add_all([gamma, delta, epsilon, p, q, r, *cves.values()])
        db.flush()

        def advisory(ref, vendor, published):
            return Advisory(vendor_id=vendor.id, advisory_id=ref, title=f"Advisory {ref}", cvss=7.5, severity="High",
                            published_at=published, updated_at=now, source_url=f"https://example.invalid/{ref}",
                            source_type="html", collected_at=published)

        g1, g2, d1 = advisory("GA-1", gamma, now), advisory("GA-2", gamma, in_previous), advisory("DE-1", delta, now)
        db.add_all([g1, g2, d1])
        db.flush()
        db.add_all([
            AdvisoryCVE(advisory_id=g1.id, cve_id=cves["g1a"].id), AdvisoryCVE(advisory_id=g1.id, cve_id=cves["g1b"].id),
            AdvisoryCVE(advisory_id=g2.id, cve_id=cves["g2a"].id), AdvisoryCVE(advisory_id=d1.id, cve_id=cves["d1a"].id),
            *[ClientVendor(client_id=c.id, vendor_id=gamma.id) for c in (p, q, r)],
            ClientVendor(client_id=p.id, vendor_id=delta.id),
        ])
        db.flush()

        def track(client, adv, cve, status=None, na=False):
            db.add(ClientCVETracking(client_id=client.id, advisory_id=adv.id, cve_id=cves[cve].id,
                                     is_affected=status is not None, status=status,
                                     not_affected_at=now if na else None, auto_not_affected=False))

        # GA-1: P and Q Affected, R Not affected -> its 3h split 1h30 + 1h30.
        track(p, g1, "g1a", "UPDATED")
        track(q, g1, "g1a", "REVIEWING")
        track(r, g1, "g1a", na=True)
        track(p, d1, "d1a", "SCHEDULED")
        db.flush()
        db.add_all([
            ClientItemTime(advisory_id=g1.id, client_id=p.id, minutes=30,
                           recorded_by_name="Fake Analyst", recorded_at=now),
            ClientItemTime(advisory_id=g1.id, minutes=180, recorded_by_name="Fake Delivery", recorded_at=now),
            # GA-2: nobody Affected; recorded 40 days ago.
            ClientItemTime(advisory_id=g2.id, minutes=60, recorded_by_name="Fake Delivery",
                           recorded_at=now - timedelta(days=40)),
        ])
        db.commit()
        P, Q, R = p.id, q.id, r.id
        G, D, E = gamma.id, delta.id, epsilon.id
        me = db.scalar(sa_select(User).where(User.username == "Fake Analyst"))

    def run(base, ids, factors, charts=(), basis="published", start=previous, end=today):
        with SessionLocal() as db:
            request = reports.parse_request(base, ids, start.isoformat(), end.isoformat(), basis, factors, charts)
            return reports.build(db, request, user=me, detail_limit=None)

    def rows(report, key):
        found = next((t for t in report["tables"] if t["key"] == key), None)
        if not found:
            return {}
        labels = [c["label"] for c in found["columns"]]
        return {tuple(row[:2]) if key == "people" else row[0]: dict(zip(labels, row)) for row in found["rows"]}

    def client(letter):
        return f"Fake Client {letter} {MARK}"

    every_chart = ["remediation_per_vendor", "cves_per_vendor", "cve_trend"]
    report = run("client", [P, Q, R], ["remediation", "analysis", "total", "people"], every_chart)
    summary = rows(report, "summary")
    sp, sq, sr = (summary.get(client(c), {}) for c in "PQR")
    check("client: remediation = time per client + an equal share of the advisory work (P 30 min + 1h30)",
          (sp.get("Remediation time"), sp.get("Analysis time"), sp.get("Total time")) == (120, 240, 360), str(sp))
    check("client: Q's share 1h30; R (Not affected) gets none",
          (sq.get("Remediation time"), sr.get("Remediation time")) == (90, 0), str((sq, sr)))
    check("client: no client Affected (GA-2's 1h) = not counted in client reports",
          summary.get("All selected", {}).get("Remediation time") == 30 + 180, str(summary.get("All selected")))
    people = rows(report, "people")
    check("who worked on it: the advisory work share goes to who entered it (client time stays credited as "
          "before)", people.get((client("P"), "Fake Delivery"), {}).get("Remediation time") == 90
          and people.get((client("P"), "Fake Analyst"), {}).get("Remediation time") == 30
          and people.get((client("Q"), "Fake Delivery"), {}).get("Remediation time") == 90
          and people.get((client("Q"), "Fake Delivery"), {}).get("Items handled") == 0, str(people))
    alone = rows(run("client", [Q], ["remediation"]), "summary")
    check("one client chosen (the client page's report): the split still counts every Affected client",
          alone.get(client("Q"), {}).get("Remediation time") == 90, str(alone))
    worked = rows(run("client", [Q], ["remediation", "concerned"], basis="work", start=today), "summary")
    check("date of the work: advisory work recorded in the range brings the Affected clients' item in",
          (worked.get(client("Q"), {}).get("Remediation time"), worked.get(client("Q"), {}).get("Advisories"))
          == (90, 1), str(worked))

    vendor = run("vendor", [G, D, E], ["remediation", "total", "people", "detail", "advisory_work"], every_chart)
    summary = rows(vendor, "summary")
    check("vendor: each advisory's work time added to its vendor's remediation (30 + 3h + 1h)",
          summary.get("GammaVendor", {}).get("Remediation time") == 30 + 180 + 60
          and summary.get("DeltaVendor", {}).get("Remediation time") == 0, str(summary))
    detail = rows(vendor, "detail")
    check("vendor detail: an advisory's remediation includes its advisory work time",
          (detail.get("GammaVendor") or {}) and sorted(row[-1] for row in next(
              t for t in vendor["tables"] if t["key"] == "detail")["rows"] if row[0] == "GammaVendor") == [60, 210])
    people = rows(vendor, "people")
    check("vendor who worked on it: advisory work to who entered it",
          people.get(("GammaVendor", "Fake Delivery"), {}).get("Remediation time") == 240, str(people))
    worked = rows(run("vendor", [G], ["remediation"], basis="work", start=today), "summary")
    check("vendor, date of the work: only advisory work recorded in the range (GA-2's 40 days ago left out)",
          worked.get("GammaVendor", {}).get("Remediation time") == 210, str(worked))
    check("old requests: advisory_work alone is no factor any more (400 message)",
          _raises(lambda: reports.parse_request("vendor", [], previous.isoformat(), today.isoformat(), "published",
                                                ["advisory_work"], [])))
    check("the separate factor isn't offered", "advisory_work" not in {
        k for k, _, _ in reports.FACTORS["vendor"]} and vendor["meta"]["factors"] == [
        "Remediation time", "Total time", "Who worked on it", "Detail list"], str(vendor["meta"]["factors"]))
    check("a fraction of a minute shows rounded (screen and PDF)", reports.hours_label(33.33) == "33m"
          and reports.hours_label(89.6) == "1h 30m" and screen_hours(89.6) == "1h 30m")

    charts = {c["key"]: c for c in vendor["charts"]}
    check("charts: the three new ones, in the Charts list order", list(charts) == every_chart, str(list(charts)))
    bars = charts["remediation_per_vendor"]
    check("Remediation (hours) per vendor: a bar per vendor, hours (with the advisory work)",
          bars["title"] == "Remediation (hours) per vendor" and bars["type"] == "bar"
          and bars["labels"] == ["DeltaVendor", "EpsilonVendor", "GammaVendor"]
          and bars["series"][0]["values"] == [0, 0, 4.5] and bars["integer"] is False, str(bars))
    pie = charts["cves_per_vendor"]
    check("Total CVEs reported per vendor: pie, vendors with 0 left out (Epsilon), name + percent on slices",
          pie["type"] == "pie" and pie["labels"] == ["DeltaVendor", "GammaVendor"]
          and pie["series"][0]["values"] == [1, 3] and pie.get("slice_labels") is True
          and reports.slice_labels(pie) == ["DeltaVendor 25%", "GammaVendor 75%"], str(pie))
    check("...Epsilon stays in the table", "EpsilonVendor" in summary, str(list(summary)))
    trend = charts["cve_trend"]
    months = [reports.month_name(previous.year, previous.month), reports.month_name(today.year, today.month)]
    check("CVE trend: per vendor a bar per month of the range (month names), a line with the total",
          trend["type"] == "combo" and trend["integer"] is True and [s["name"] for s in trend["series"]] == months
          and trend["labels"] == ["DeltaVendor", "EpsilonVendor", "GammaVendor"]
          and [s["values"] for s in trend["series"]] == [[0, 0, 1], [1, 0, 2]]
          and trend["line"] == {"name": "Total", "values": [1, 0, 3]}, str(trend))
    worked = {c["key"]: c for c in run("vendor", [G], ["counts"], ["cve_trend", "cves_per_vendor"], basis="work",
                                       start=this_month)["charts"]}
    check("CVE trend, date of the work: by the month of the work (GA-1's CVEs this month)",
          worked["cve_trend"]["line"]["values"] == [2] and worked["cve_trend"]["series"][-1]["values"] == [2]
          and worked["cves_per_vendor"]["series"][0]["values"] == [2], str(worked))
    client_charts = {c["key"]: c for c in report["charts"]}
    check("client based: the same charts for the chosen clients' vendors (remediation with the shares)",
          client_charts["remediation_per_vendor"]["labels"] == ["DeltaVendor", "GammaVendor"]
          and client_charts["remediation_per_vendor"]["series"][0]["values"] == [0, 3.5]
          and client_charts["cves_per_vendor"]["series"][0]["values"] == [1, 3]
          and client_charts["cve_trend"]["line"]["values"] == [1, 3], str(client_charts))
    check("defaults: of the new charts only Remediation (hours) per vendor is ticked",
          all("remediation_per_vendor" in DEFAULT_CHARTS[b] and "cves_per_vendor" not in DEFAULT_CHARTS[b]
              and "cve_trend" not in DEFAULT_CHARTS[b] for b in ("client", "vendor")))

    combo, slices = chart_view(trend), chart_view(pie)
    check("screen: the trend as bars per month (own colours) + a total line",
          [b["name"] for b in combo["bars"]] == months and len({b["color"] for b in combo["bars"]}) == 2
          and combo["line_name"] == "Total" and combo["data"][2] == {"name": "GammaVendor", "m0": 1, "m1": 2,
                                                                     "total": 3}, str(combo))
    check("screen: the pie's slices say \"GammaVendor 75%\"", slices["slice_labels"] is True
          and [d["slice"] for d in slices["data"]] == ["DeltaVendor 25%", "GammaVendor 75%"], str(slices["data"]))

    with zipfile.ZipFile(io.BytesIO(report_export.render_xlsx(vendor))) as book:
        chart_xml = [book.read(n).decode() for n in sorted(book.namelist()) if n.startswith("xl/charts/chart")]
    trend_xml = next((x for x in chart_xml if "<c:lineChart>" in x), "")
    pie_xml = next((x for x in chart_xml if "<c:pieChart>" in x), "")
    check("Excel: real charts; the trend is one bar + line chart, whole-number axis",
          len(chart_xml) == 3 and "<c:barChart>" in trend_xml and '<c:majorUnit val="1"/>' in trend_xml
          and 'formatCode="0"' in trend_xml, str(len(chart_xml)))
    check("Excel: the CVE pie shows the vendor name and percentage on each slice",
          '<c:showCatName val="1"/>' in pie_xml and '<c:showPercent val="1"/>' in pie_xml)
    with pdfplumber.open(io.BytesIO(report_export.render_pdf(vendor))) as pdf:
        text_ = " ".join(" ".join((page.extract_text() or "").split()) for page in pdf.pages)
    check("PDF: the three charts, slice labels, months and the total line in the legend",
          all(w in text_ for w in ("Remediation (hours) per vendor", "Total CVEs reported per vendor",
                                   "GammaVendor 75%", "CVE trend", months[0], months[1], "Total")), text_[-600:])
    check("PDF / Excel header: what remediation holds", "advisory work time" in text_)
    long_range = run("vendor", [G, D], ["counts"], ["cve_trend"], start=today - timedelta(days=700))
    check("a long range (24 months) still builds the PDF and Excel",
          len(long_range["charts"][0]["series"]) >= 24
          and report_export.render_pdf(long_range).startswith(b"%PDF")
          and report_export.render_xlsx(long_range).startswith(b"PK"))
    return {"clients": [P, Q, R], "vendors": [G, D], "start": previous, "me": "Fake Analyst"}


def status_defaults_and_vendor_filter(check, today: date, fake: dict) -> None:
    """Filter by status opens with Completed + Updated (Reports page, the
    client page's section, the dashboard buttons); Reset to default / Clear.
    The client based detail list's Vendor header filter: on screen at once,
    exports follow, summary and charts unchanged. Fake data only."""
    import asyncio
    import contextlib
    import inspect

    import httpx
    from sqlalchemy import select as sa_select

    from app.api.reports import report_request
    from app.db.models import User
    from app.db.session import SessionLocal
    from app.services import report_export, reports
    from dashboard.pages.reports_page import reports_page
    from dashboard.states import reports as screen
    from dashboard.states.reports import ClientReportState, ReportsState, table_view

    print("Filter by status: Completed + Updated by default")

    @contextlib.asynccontextmanager
    async def offline(*_args, **_kwargs):
        """No API in this test: the options request fails at once."""
        raise httpx.ConnectError("offline (test)")
        yield  # pragma: no cover

    real_client = screen.api_client
    screen.api_client = offline
    try:
        opened = []
        for cls in (ReportsState, ClientReportState):
            form = cls(_reflex_internal_init=True)
            form.advisory_statuses, form.client_statuses = ["NEW"], []
            asyncio.run(form._load_base("client"))
            opened.append((form.advisory_statuses, form.client_statuses))
            vendor_form = cls(_reflex_internal_init=True)
            asyncio.run(vendor_form._load_base("vendor"))
            opened.append((vendor_form.advisory_statuses, vendor_form.client_statuses))
    finally:
        screen.api_client = real_client
    check("Reports page and client page section (client and vendor based) open with Completed + Updated",
          opened == [(["COMPLETED"], ["UPDATED"])] * 4, str(opened))
    form = ReportsState(_reflex_internal_init=True)
    form.reset_statuses()
    form.factors, form.date_from, form.date_to = ["concerned"], "2026-11-01", "2026-11-19"
    form.choices, form.selected = [{"id": "1", "name": "Fake"}], ["1"]
    check("...sent with the report", [p for p in form._params() if p[0].endswith("_status")]
          == [("advisory_status", "COMPLETED"), ("client_status", "UPDATED")]
          and form.status_summary == "Advisory status: Completed · Client status: Updated")
    form.toggle_client_status("SCHEDULED")
    form.toggle_advisory_status("COMPLETED")
    check("can still be changed", (form.advisory_statuses, form.client_statuses) == ([], ["UPDATED", "SCHEDULED"]))
    form.clear_statuses()
    check("Clear unticks all (= every status)", (form.advisory_statuses, form.client_statuses) == ([], [])
          and not [p for p in form._params() if p[0].endswith("_status")])
    form.reset_statuses()
    check("Reset to default ticks Completed + Updated again",
          (form.advisory_statuses, form.client_statuses) == (["COMPLETED"], ["UPDATED"]))
    rendered = str(reports_page().render())
    check("page: Clear and Reset to default buttons, the default named",
          all(w in rendered for w in ("clear_statuses", "reset_statuses", "Reset to default",
                                      "Default: Completed advisories and Updated client CVEs")))

    print("Detail list (client based): Vendor header filter")
    with SessionLocal() as db:
        me = db.scalar(sa_select(User).where(User.username == fake["me"]))

        def build(base, ids, hide_vendor=(), hide_detail=()):
            request = reports.parse_request(base, ids, fake["start"].isoformat(), today.isoformat(), "published",
                                            ["concerned" if base == "client" else "counts", "remediation", "detail"],
                                            ["cves_per_vendor", "remediation_per_vendor"],
                                            hide_detail=hide_detail, hide_vendor=hide_vendor)
            return request, reports.build(db, request, user=me, detail_limit=None)

        _, full = build("client", fake["clients"])
        request, only_gamma = build("client", fake["clients"], hide_vendor=["DeltaVendor"])
        _, vendor_based = build("vendor", fake["vendors"], hide_vendor=["DeltaVendor"])
        _, unknown = build("client", fake["clients"], hide_vendor=["NoSuchVendor"])

    def detail(report):
        return next(t for t in report["tables"] if t["key"] == "detail")

    check("the detail list carries every vendor in it (the dropdown's list)",
          detail(full)["vendors"] == ["DeltaVendor", "GammaVendor"], str(detail(full).get("vendors")))
    check("hide_vendor: that vendor's rows left out of the detail list, with a note",
          request.hidden_vendors == ["DeltaVendor"] and {r[1] for r in detail(only_gamma)["rows"]} == {"GammaVendor"}
          and detail(only_gamma)["total_rows"] == sum(r[1] == "GammaVendor" for r in detail(full)["rows"])
          and detail(only_gamma)["note"] == "Vendors shown (1 of 2): GammaVendor."
          and detail(only_gamma)["vendors"] == ["DeltaVendor", "GammaVendor"], str(detail(only_gamma)["note"]))
    check("...summary tables and charts unchanged",
          [t for t in only_gamma["tables"] if t["key"] != "detail"] == [t for t in full["tables"] if t["key"] != "detail"]
          and only_gamma["charts"] == full["charts"])
    check("an unknown vendor name changes nothing (no note)", detail(unknown)["rows"] == detail(full)["rows"]
          and detail(unknown)["note"] == "")
    check("vendor based ignores it (only the client detail list has the filter)",
          not reports.parse_request("vendor", [], "2026-11-01", "2026-11-19", None, ["counts"], [],
                                    hide_vendor=["X"]).hidden_vendors
          and "vendors" not in detail(vendor_based) and any(r[0] == "DeltaVendor" for r in detail(vendor_based)["rows"]))
    check("the API takes hide_vendor (repeated)", report_request(
        base="client", id=[], date_from="2026-11-01", date_to="2026-11-19", basis=None, factor=["detail"], chart=[],
        advisory_status=[], client_status=[], hide_summary=[], hide_detail=[],
        hide_vendor=["Fake A", "Fake B"]).hidden_vendors == ["Fake A", "Fake B"])
    check("too many hidden vendors: 400", _raises(lambda: reports.parse_request(
        "client", [], "2026-11-01", "2026-11-19", None, ["detail"], [],
        hide_vendor=[f"V{i}" for i in range(reports.MAX_HIDDEN_VENDORS + 1)])))
    with zipfile.ZipFile(io.BytesIO(report_export.render_xlsx(only_gamma))) as book:
        strings = book.read("xl/sharedStrings.xml").decode()
    check("Excel: the detail list holds only the ticked vendors (and says so)",
          "GA-1" in strings and "DE-1" not in strings and "Vendors shown (1 of 2)" in strings)
    import pdfplumber

    with pdfplumber.open(io.BytesIO(report_export.render_pdf(only_gamma))) as pdf:
        pdf_text = " ".join(" ".join((page.extract_text() or "").split()) for page in pdf.pages)
    check("PDF: the same", "GA-1" in pdf_text and "DE-1" not in pdf_text and "Vendors shown (1 of 2)" in pdf_text)

    state = ReportsState(_reflex_internal_init=True)
    state.base = "client"
    state.report_tables = [table_view(t) for t in full["tables"]]
    state.choices, state.selected = [{"id": str(i), "name": "Fake"} for i in fake["clients"]], []
    state.factors, state.date_from, state.date_to = ["detail"], fake["start"].isoformat(), today.isoformat()

    def shown():
        return next(t for t in state.tables if t["key"] == "detail")

    every = len(detail(full)["rows"])
    check("screen: all vendors ticked by default, the Vendor header has the filter, no filter icon",
          shown()["vendor_filter"] and shown()["vendor_col"] == 1 and not shown()["filtered"]
          and [v["label"] for v in shown()["vendors"]] == ["DeltaVendor", "GammaVendor"]
          and all(v["shown"] for v in shown()["vendors"]) and len(shown()["rows"]) == every)
    state.toggle_vendor("DeltaVendor")
    check("untick: its rows hidden at once (no new run), the header shows the filter icon",
          {r[1] for r in shown()["rows"]} == {"GammaVendor"} and shown()["filtered"]
          and [v["shown"] for v in shown()["vendors"]] == [False, True])
    check("...only the detail list changes on screen",
          [t for t in state.tables if t["key"] != "detail"]
          == [screen.shown_table(table_view(t), []) for t in full["tables"] if t["key"] != "detail"])
    check("exports send the unticked vendors; a run doesn't",
          [p for p in state._params(export=True) if p[0] == "hide_vendor"] == [("hide_vendor", "DeltaVendor")]
          and not [p for p in state._params() if p[0] == "hide_vendor"])
    state.toggle_vendor("NoSuchVendor")
    check("an unknown vendor can't be toggled", state.hidden_vendors == ["DeltaVendor"])
    state.hide_all_vendors()
    check("Unselect all: no rows, the header (and its dropdown) stays to tick them again",
          shown()["rows"] == [] and shown()["filtered"] and shown()["vendor_filter"])
    state.show_all_vendors()
    check("Select all: every row again", len(shown()["rows"]) == every and not shown()["filtered"])
    state.toggle_vendor("GammaVendor")
    state.toggle_column("detail", "Vendor")
    check("Vendor column hidden (Columns): the filter is set aside, all rows, nothing sent",
          not shown()["vendor_filter"] and len(shown()["rows"]) == every
          and not [p for p in state._params(export=True) if p[0] == "hide_vendor"])
    state.toggle_column("detail", "Title")
    state.toggle_column("detail", "Vendor")
    check("...shown again: the filter is back; with another column hidden it follows the Vendor column",
          shown()["vendor_filter"] and shown()["columns"][shown()["vendor_col"]] == "Vendor"
          and {r[shown()["vendor_col"]] for r in shown()["rows"]} == {"DeltaVendor"})
    vendor_state = ReportsState(_reflex_internal_init=True)
    vendor_state.base = "vendor"
    vendor_state.report_tables = [table_view(t) for t in vendor_based["tables"]]
    check("vendor based detail list: no vendor filter",
          not next(t for t in vendor_state.tables if t["key"] == "detail")["vendor_filter"])
    check("every vendor ticked again for each new report and when a form opens",
          all("self.hidden_vendors = []" in inspect.getsource(getattr(f, "fn", f)) for f in (
              screen.ReportsBase.run, screen.ReportsBase._load_base, ClientReportState.reset_section)))
    check("page: the Vendor header dropdown (Select all / Unselect all, filter icon)",
          all(w in rendered for w in ("Filter vendors", "Unselect all", "toggle_vendor", "show_all_vendors",
                                      "hide_all_vendors", "Some vendors hidden")))


def one_time_per_item_and_contract(check, now: datetime, today: date) -> None:
    """One remediation time per client + advisory; "Analysis only" clients
    (contract type Analisi): remediation 0 (an old time stays stored) and
    no share of the advisory work; analysis Affected only for both
    contract types; the client status filter (an item's time counts with
    a kept Updated CVE); the detail list shows the item's time on its
    first CVE row only. Its own fake vendor and clients."""
    from sqlalchemy import select as sa_select

    from app.db.models import (
        CVE, Advisory, AdvisoryCVE, Client, ClientCVETracking, ClientItemTime, ClientVendor, User, Vendor,
    )
    from app.db.session import SessionLocal
    from app.services import reports

    print("One remediation time per item; Analysis only clients")
    with SessionLocal() as db:
        omega = Vendor(name="OmegaVendor")
        s = Client(name=f"Fake Client S {MARK}", contract_type="Analisi")
        t = Client(name=f"Fake Client T {MARK}", contract_type="Analisi+Remediation")
        cves = [CVE(cve_id=f"CVE-2026-4800{i}") for i in range(1, 4)]
        db.add_all([omega, s, t, *cves])
        db.flush()

        def advisory(ref):
            return Advisory(vendor_id=omega.id, advisory_id=ref, title=f"Advisory {ref}", cvss=7.0, severity="High",
                            published_at=now, updated_at=now, source_url=f"https://example.invalid/{ref}",
                            source_type="html", collected_at=now)

        o1, o2 = advisory("OM-1"), advisory("OM-2")
        db.add_all([o1, o2])
        db.flush()
        c1, c2, c3 = cves
        db.add_all([AdvisoryCVE(advisory_id=o1.id, cve_id=c1.id), AdvisoryCVE(advisory_id=o1.id, cve_id=c2.id),
                    AdvisoryCVE(advisory_id=o2.id, cve_id=c3.id),
                    ClientVendor(client_id=s.id, vendor_id=omega.id), ClientVendor(client_id=t.id, vendor_id=omega.id)])
        db.flush()

        def track(client, adv, cve, status=None, na=False):
            db.add(ClientCVETracking(client_id=client.id, advisory_id=adv.id, cve_id=cve.id,
                                     is_affected=status is not None, status=status,
                                     not_affected_at=now if na else None, auto_not_affected=False))

        track(t, o1, c1, "UPDATED")
        track(t, o1, c2, "REVIEWING")
        track(s, o1, c1, "UPDATED")
        track(s, o1, c2, "UPDATED")
        track(s, o2, c3, na=True)            # Not affected by hand: no analysis (Affected only)
        db.flush()
        db.add_all([
            ClientItemTime(advisory_id=o1.id, client_id=t.id, minutes=50, recorded_by_name="Fake Analyst",
                           recorded_at=now),
            # Stored before S became Analysis only: kept, counts 0.
            ClientItemTime(advisory_id=o1.id, client_id=s.id, minutes=40, recorded_by_name="Fake Analyst",
                           recorded_at=now),
            ClientItemTime(advisory_id=o1.id, minutes=60, recorded_by_name="Fake Delivery", recorded_at=now),
        ])
        db.commit()
        S, T, OMEGA = s.id, t.id, omega.id
        me = db.scalar(sa_select(User).where(User.username == "Fake Analyst"))

    def run(base, ids, factors, client_statuses=()):
        with SessionLocal() as db:
            request = reports.parse_request(base, ids, today.isoformat(), today.isoformat(), "published", factors, [],
                                            None, list(client_statuses))
            return reports.build(db, request, user=me, detail_limit=None)

    def table(report, key):
        found = next((x for x in report["tables"] if x["key"] == key), None)
        if not found:
            return {}, []
        labels = [c["label"] for c in found["columns"]]
        return {row[0]: dict(zip(labels, row)) for row in found["rows"]}, found["rows"]

    def name(letter):
        return f"Fake Client {letter} {MARK}"

    report = run("client", [S, T], ["remediation", "analysis", "people", "detail"])
    summary, _ = table(report, "summary")
    ss, st = summary.get(name("S"), {}), summary.get(name("T"), {})
    check("T: its one item time (50) + the whole advisory work (60): S, Analysis only, doesn't share it",
          st.get("Remediation time") == 110, str(st))
    check("S (Analysis only): remediation 0 though a time is stored", ss.get("Remediation time") == 0, str(ss))
    check("analysis: 2h per client + advisory with an Affected CVE, both contract types; S's Not affected "
          "OM-2 doesn't count", (ss.get("Analysis time"), st.get("Analysis time")) == (120, 120), str(summary))
    _, detail = table(report, "detail")
    t_rows = [row for row in detail if row[0] == name("T") and row[2] == "OM-1"]
    s_rows = [row for row in detail if row[0] == name("S")]
    check("detail list: the item's time on its first CVE row only; none for S",
          [row[-1] for row in t_rows] == [50, None] and all(row[-1] is None for row in s_rows), str(detail))
    _, people = table(report, "people")
    check("who worked on it: no remediation for S, T's time to who recorded it",
          all(row[-1] == 0 for row in people if row[0] == name("S"))
          and any(row[1] == "Fake Analyst" and row[-1] == 50 for row in people if row[0] == name("T")), str(people))
    updated, _ = table(run("client", [T], ["remediation"], ["UPDATED"]), "summary")
    reviewing, _ = table(run("client", [T], ["remediation"], ["REVIEWING"]), "summary")
    check("client status filter: the item's time counts with a kept Updated CVE (Updated: 50 + 60), not "
          "without (Reviewing: only the advisory work share, 60)",
          updated.get(name("T"), {}).get("Remediation time") == 110
          and reviewing.get(name("T"), {}).get("Remediation time") == 60, f"{updated} {reviewing}")
    vendor, _ = table(run("vendor", [OMEGA], ["remediation"]), "summary")
    check("vendor: T's item time + the advisory work; S's stored time left out",
          vendor.get("OmegaVendor", {}).get("Remediation time") == 50 + 60, str(vendor))


def _raises(action) -> bool:
    try:
        action()
    except ValueError:
        return True
    return False


if __name__ == "__main__":
    sys.exit(main())
