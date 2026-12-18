"""
HPE score and severity are the ones its bulletin page shows.

HPESBHF05181: the page's overall risk is Medium (10 CVEs, all Medium) and
each CVE has a v3.1 score (4.4) in the BACKGROUND table and a v4.0 score
(5.9) in the References list; we stored 4.4 High (first row; the search
index's rating). Now:
- rule: every score line is read (table rows and "CVE - 5.9 CVSS:4.0/..."
  lines); per CVE the newest version; advisory CVSS = the highest; per-CVE
  severity = its own score's band; advisory severity = the page's overall
  risk (/cve/summary panel), else the highest score's band, else the
  search index's rating
- an analyst's manual severity still wins
- recompute script (pages faked): --dry-run changes nothing; real run
  rewrites advisory + CVE links, no advisory events, dates kept; second
  run changes nothing; the next collection run sees no change (no
  event); --undo puts the old values back
- an advisory stored by the old rules and collected again with the new
  ones: rules-only change, not shown as "Updated"
- advisory page: "CVSS <score>" doesn't wrap

Fake data in a temporary SQLite database, no network.

    .venv/bin/python tests/test_hpe_severity.py
"""

import os
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

C1, C2, C3 = "CVE-2026-90401", "CVE-2026-90402", "CVE-2026-90403"
V31 = "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:N"
V40 = "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:H/SA:N"


def bulletin_html(*, table: list[tuple[str, str, float]], references: list[str]) -> str:
    rows = "".join(f"<tr><td>{c}</td><td>{v}</td><td>{s}</td></tr>" for c, v, s in table)
    refs = "".join(f"<li>{line}</li>" for line in references)
    return (
        "<div><p>Release Date: 2026-11-10</p><p>Last Updated: 2026-11-10</p>"
        "<h2>VULNERABILITY SUMMARY</h2><p>Fake summary.</p>"
        f"<p>References:</p><ul>{refs}</ul>"
        "<h2>SUPPORTED SOFTWARE VERSIONS</h2><p>Fake Server Gen11 - Prior to 1.0</p>"
        f"<h2>BACKGROUND</h2><table>{rows}</table>"
        "<h2>RESOLUTION</h2><p>Update.</p><h2>HISTORY</h2><p>Version:1</p></div>"
    )


def main() -> int:
    db_path = temp_dir("hpe-severity-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from sqlalchemy import func, select

    from app.api.advisories import _effective_severity
    from app.collectors.hpe import normalize_hpe_bulletin, overall_risk, parse_hpe_bulletin
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent
    from app.db.session import SessionLocal, engine
    from app.scripts.hpe_severity_recompute import recompute
    from app.services.advisory_persistence import save_advisory_record
    from app.services.advisory_tracking import set_manual_severity

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def record(advisory_id, html, summary, index="High"):
        detail = parse_hpe_bulletin(html)
        raw = {
            "kmdocid": advisory_id.lower() + "en_us",
            "kmdocfulltitle": f"{advisory_id} rev.1 - Fake Server, Multiple Vulnerabilities",
            "kmdoccveids": " ".join(detail["cves"]),
            "kmdoccvesecurity": [index] if index else [],
        }
        return normalize_hpe_bulletin(raw, detail, summary)

    medium = [{"cvssSeverityName": "MEDIUM", "count": 3}]
    html_05181 = bulletin_html(
        table=[(C1, V31, 4.4), (C2, f"({V31})", 4.4), (C3, V31, 7.1)],
        references=[f"{C1} - 5.9 {V40}", f"{C2} - 4.0 {V40}", f"{C3} - 5.1 {V40}"],
    )

    print("Rule")
    r = record("HPESBHF90181", html_05181, medium)
    by_cve = {d.cve_id: (d.cvss, d.severity) for d in r.cve_details}
    check("per CVE: newest version (v4.0 over v3.1), own band",
          by_cve == {C1: (5.9, "Medium"), C2: (4.0, "Medium"), C3: (5.1, "Medium")}, str(by_cve))
    check("v4.0 lower than v3.1 still wins (C3 7.1 -> 5.1)", by_cve[C3][0] == 5.1)
    check("advisory CVSS = highest (5.9)", r.cvss == 5.9, str(r.cvss))
    check("severity = page's overall risk, not the index's High", r.severity == "Medium", r.severity)
    check("all scores kept in source_data",
          r.source_data["cvss_scores"][C1] == {"3.1": 4.4, "4.0": 5.9}, str(r.source_data["cvss_scores"]))
    check("vector of the used version", r.source_data["cvss_vectors"][C1] == V40)

    v3_only = bulletin_html(table=[(C1, V31, 9.8), (C2, V31, 3.7)], references=[])
    for label, summary, expected in [
        ("empty risk panel -> band of the highest score", [], "Critical"),
        ("risk panel not read -> band of the highest score", None, "Critical"),
        ("panel: highest severity present (count > 0)",
         [{"cvssSeverityName": "CRITICAL", "count": 0}, {"cvssSeverityName": "HIGH", "count": 1},
          {"cvssSeverityName": "LOW", "count": 1}], "High"),
    ]:
        got = record("HPESBHF90170", v3_only, summary)
        check(label, got.severity == expected, got.severity)
    got = record("HPESBHF90170", v3_only, [])
    check("v3.1 only: v3.1 scores", {d.cvss for d in got.cve_details} == {9.8, 3.7} and got.cvss == 9.8)
    unscored = bulletin_html(table=[], references=[f"Some text naming {C1}"])
    got = record("HPESBHF90171", unscored, None, index="Low")
    check("no score, no panel -> the index's rating", (got.cvss, got.severity) == (None, "Low"),
          f"{got.cvss} {got.severity}")
    check("overall_risk ignores junk", overall_risk([{"cvssSeverityName": "?", "count": 2}, "x"]) is None)

    def save(records) -> None:
        with SessionLocal() as db:
            for rec in records:
                save_advisory_record(db, rec)
            db.commit()

    def state():
        with SessionLocal() as db:
            rows = db.scalars(select(Advisory)).all()
            scores = {
                x.advisory_id: (x.cvss, x.severity,
                                tuple(sorted((l.cve.cve_id, l.cvss, l.severity) for l in x.cve_links)))
                for x in rows
            }
            dates = {x.advisory_id: (x.updated_at, x.published_at) for x in rows}
            return scores, db.scalar(select(func.count()).select_from(AdvisoryEvent)), dates

    print("Recompute script")
    new = record("HPESBHF90181", html_05181, medium)
    old = new.model_copy(deep=True)
    old.cvss, old.severity = 7.1, "High"  # what the old collector stored
    for d in old.cve_details:
        d.cvss, d.severity = {C1: (4.4, "Medium"), C2: (4.4, "Medium"), C3: (7.1, "High")}[d.cve_id]
    old.source_data = {k: v for k, v in old.source_data.items()
                       if k not in ("cvss_scores", "page_risk", "index_severity")}
    save([old])
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory))
        records = {advisory.id: new}
        set_manual_severity(db, advisory_id=advisory.id, severity="Low", set_by="Fake Analyst")
        db.commit()

    before, events_before, dates_before = state()
    with SessionLocal() as db:
        recompute(db, dry_run=True, undo=False, records=records)
    check("dry run changes nothing", state()[0] == before)

    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False, records=records)
    after, events_after, dates_after = state()
    expected = (5.9, "Medium", ((C1, 5.9, "Medium"), (C2, 4.0, "Medium"), (C3, 5.1, "Medium")))
    check("7.1 High -> 5.9 Medium (advisory and CVE links)", after["HPESBHF90181"] == expected,
          str(after["HPESBHF90181"]))
    check("no advisory events written", events_after == events_before, f"{events_before} -> {events_after}")
    check("dates unchanged", dates_after == dates_before)
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory))
        check("manual severity still wins (Low)", _effective_severity(advisory) == "Low",
              str(_effective_severity(advisory)))
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False, records=records)
    check("second run changes nothing", state()[0] == after)

    print("Undo")
    with SessionLocal() as db:
        recompute(db, dry_run=True, undo=True)
    check("--undo --dry-run changes nothing", state()[0] == after)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=True)
    undone, events_after, _ = state()
    check("--undo puts 7.1 High back", undone == before, str(undone))
    check("--undo writes no events", events_after == events_before)

    def visible_updates() -> int:
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(AdvisoryEvent).where(
                AdvisoryEvent.visible_change.is_(True), AdvisoryEvent.event_type == "updated"))

    print("Collection after the run")
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False, records=records)
    save([record("HPESBHF90181", html_05181, medium)])
    check("next collection run: same values, nothing shown as Updated",
          state()[0] == after and visible_updates() == 0, f"{state()[0]}, {visible_updates()} visible")
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False, records=records)
    check("run again after collection: skipped (already new)", state()[0] == after)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=True)
    check("--undo after a collection: rebuilt from the stored scores (7.1 High)",
          state()[0] == before, str(state()[0]))

    print("Old rules -> new rules on collection")
    old2 = old.model_copy(deep=True)
    old2.advisory_id = "HPESBHF90182"
    save([old2])
    with SessionLocal() as db:  # stored before HPE got the rules stamp
        stored = db.scalar(select(Advisory).where(Advisory.advisory_id == "HPESBHF90182"))
        stored.source_data = {k: v for k, v in stored.source_data.items() if k != "collector_rules"}
        db.commit()
    fresh = record("HPESBHF90181", html_05181, medium)
    fresh.advisory_id = "HPESBHF90182"
    save([fresh])
    with SessionLocal() as db:
        stored = db.scalar(select(Advisory).where(Advisory.advisory_id == "HPESBHF90182"))
        check("rules-only change: new values stored, not shown as Updated",
              (stored.cvss, stored.severity) == (5.9, "Medium") and visible_updates() == 0,
              f"{stored.cvss} {stored.severity}, {visible_updates()} visible updates")
    fresh = fresh.model_copy(deep=True)
    fresh.updated_at = fresh.updated_at.replace(day=12)
    fresh.cvss, fresh.severity = 8.0, "High"
    save([fresh])
    check("a real HPE revision later is still shown as Updated", visible_updates() == 1,
          str(visible_updates()))

    print("Advisory page")
    page = (REPO / "dashboard/dashboard/pages/advisory_detail_page.py").read_text()
    start = page.index('"CVSS ",')
    check("'CVSS <score>' text has white_space=nowrap",
          'white_space="nowrap"' in page[start:start + 200])

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
