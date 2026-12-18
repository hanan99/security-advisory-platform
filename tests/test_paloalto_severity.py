"""
Palo Alto score and severity are the ones its advisory page shows.

The page shows "Severity 4.6 · MEDIUM": the CVSS v4.0 threat score
(CVSS-BT, base + Exploit Maturity), not the base score (8.2 HIGH) we
used to store. Now:
- rule (score_from_metrics): v4.0 threatScore / threatSeverity when
  present; else v4.0 base; else v3.1 / v3.0 base; nothing -> None
- collector (fake HTTP): stores 4.6 Medium (advisory and CVE), keeps the
  base in source_data (cvss_base / severity_base); the advisory page gets
  "Base 8.2" (cvss_base, None when equal to the score)
- an analyst's CVSS override still wins
- recompute script (--dry-run changes nothing; real run): score from the
  stored table badge, base kept; no advisory events, dates kept; the next
  collection run then sees no change (no event); a second run changes
  nothing; --undo puts the base score back
- Palo Alto raising Exploit Maturity (threat score up) is a visible update

Fake data in a temporary SQLite database, fake HTTP (no network).

    .venv/bin/python tests/test_paloalto_severity.py
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]

A, B = "CVE-2026-90329", "CVE-2026-90330"


def main() -> int:
    db_path = temp_dir("paloalto-severity-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    import httpx
    from sqlalchemy import func, select

    import app.collectors.paloalto as paloalto
    from app.api.advisories import _cvss_base, _effective_cvss, _effective_severity
    from app.collectors.paloalto import PaloAltoCollector, score_from_metrics
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent
    from app.db.session import SessionLocal, engine
    from app.scripts.paloalto_severity_recompute import recompute
    from app.services.advisory_persistence import save_advisory_record
    from app.services.advisory_tracking import set_cvss_override

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def v4(base, base_sev, threat=None, threat_sev=None) -> dict:
        data = {"version": "4.0", "baseScore": base, "baseSeverity": base_sev, "exploitMaturity": "UNREPORTED"}
        if threat is not None:
            data |= {"threatScore": threat, "threatSeverity": threat_sev}
        return {"format": "CVSS", "cvssV4_0": data}

    print("Rule")
    for label, metrics, expected in [
        ("v4 threat score used", [v4(8.2, "HIGH", 4.6, "MEDIUM")], (4.6, "Medium", 8.2, "High")),
        ("v4 threat 1.3 LOW", [v4(5.3, "MEDIUM", 1.3, "LOW")], (1.3, "Low", 5.3, "Medium")),
        ("no threat score -> v4 base", [v4(7.0, "HIGH")], (7.0, "High", 7.0, "High")),
        ("no v4 -> v3.1 base", [{"cvssV3_1": {"baseScore": 6.5, "baseSeverity": "MEDIUM"}}],
         (6.5, "Medium", 6.5, "Medium")),
        ("v4 wins over v3.1 (any order)",
         [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}, v4(8.6, "HIGH", 6.1, "MEDIUM")],
         (6.1, "Medium", 8.6, "High")),
        ("threat score without a rating -> band", [v4(8.6, "HIGH", 6.1, None)], (6.1, "Medium", 8.6, "High")),
        ("informational 0.0 NONE", [v4(0.0, "NONE", 0.0, "NONE")], (0.0, "None", 0.0, "None")),
        ("unscored", [], (None, None, None, None)),
    ]:
        got = score_from_metrics(metrics)
        got = (got["cvss"], got["severity"], got["cvss_base"], got["severity_base"])
        check(label, got == expected, str(got))

    print("Collector (fake HTTP)")
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    threat = {A: (8.2, "HIGH", 4.6, "MEDIUM"), B: (8.6, "HIGH", 6.1, "MEDIUM")}

    def listing() -> str:
        rows = ""
        for cve_id, (_, _, score, sev) in threat.items():
            rows += (
                f'<tr><td><b class="{sev.lower()}">{score}</b></td>'
                f'<td><a href="/{cve_id}">{cve_id}\nFake issue {cve_id}</a></td>'
                '<td><div class="vflx"><div>PAN-OS 11.2</div></div></td>'
                '<td><div class="vflx"><div>&lt; 11.2.5</div></div></td>'
                '<td><div class="vflx"><div>&gt;= 11.2.5</div></div></td>'
                f"<td>{today}</td><td>{today}</td></tr>"
            )
        return f"<table>{rows}</table>"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            page = request.url.params.get("page")
            return httpx.Response(200, text=listing() if page == "1" else "<table></table>")
        if path.startswith("/json/"):
            base, base_sev, score, sev = threat[path.removeprefix("/json/")]
            return httpx.Response(200, json={"containers": {"cna": {
                "descriptions": [{"lang": "en", "value": "Fake description."}],
                "metrics": [v4(base, base_sev, score, sev)]}}})
        return httpx.Response(404)

    real_client = httpx.Client
    paloalto.httpx.Client = lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)

    def collect() -> dict:
        return {r.advisory_id: r for r in PaloAltoCollector(lookback_days=30).fetch()}

    def save(records) -> None:
        with SessionLocal() as db:
            for record in records:
                save_advisory_record(db, record)
            db.commit()

    records = collect()
    a = records[A]
    check("4.6 Medium stored (advisory and CVE)",
          (a.cvss, a.severity, a.cve_details[0].cvss, a.cve_details[0].severity) == (4.6, "Medium", 4.6, "Medium"),
          f"{a.cvss} {a.severity} {a.cve_details[0]}")
    check("base kept in source_data",
          (a.source_data["cvss_base"], a.source_data["severity_base"]) == (8.2, "High"), str(a.source_data))
    save([a])
    with SessionLocal() as db:
        advisory = db.scalar(select(Advisory).where(Advisory.advisory_id == A))
        check("advisory page: 'Base 8.2'", _cvss_base(advisory) == 8.2, str(_cvss_base(advisory)))
        set_cvss_override(db, advisory_id=advisory.id, cvss=9.1, set_by="Fake Analyst")
        db.commit()
        check("CVSS override wins (9.1 Critical)",
              _effective_cvss(advisory) == 9.1 and _effective_severity(advisory) == "Critical",
              f"{_effective_cvss(advisory)} {_effective_severity(advisory)}")

    print("Recompute script")
    # B as the old collector stored it: base score, table badge in source_data.
    old = records[B].model_copy(deep=True)
    old.cvss, old.severity = 8.6, "High"
    for detail in old.cve_details:
        detail.cvss, detail.severity = 8.6, "High"
    old.source_data = {k: v for k, v in old.source_data.items() if k not in ("cvss_base", "severity_base")}
    save([old])

    def state() -> tuple[dict, int, dict]:
        with SessionLocal() as db:
            rows = db.scalars(select(Advisory)).all()
            scores = {x.advisory_id: (x.cvss, x.severity, x.cve_links[0].cvss, x.cve_links[0].severity,
                                      (x.source_data or {}).get("cvss_base")) for x in rows}
            dates = {x.advisory_id: (x.updated_at, x.published_at) for x in rows}
            return scores, db.scalar(select(func.count()).select_from(AdvisoryEvent)), dates

    before, events_before, dates_before = state()
    with SessionLocal() as db:
        recompute(db, dry_run=True, undo=False)
    check("dry run changes nothing", state()[0] == before, str(state()[0]))

    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)
    after, events_after, dates_after = state()
    check("B: 8.6 High -> 6.1 Medium (advisory and CVE link), base 8.6 kept",
          after[B] == (6.1, "Medium", 6.1, "Medium", 8.6), str(after[B]))
    check("A (already new) untouched", after[A] == before[A], str(after[A]))
    check("no advisory events written", events_after == events_before, f"{events_before} -> {events_after}")
    check("dates unchanged", dates_after == dates_before)
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=False)
    check("second run changes nothing", state()[0] == after)

    save(collect().values())
    check("next collection run: no change, no event", state()[1] == events_before and state()[0] == after,
          f"{state()[1]} events; {state()[0]}")

    print("Exploit Maturity raised")
    threat[B] = (8.6, "HIGH", 8.0, "HIGH")
    save([collect()[B]])
    with SessionLocal() as db:
        event = db.scalars(select(AdvisoryEvent).order_by(AdvisoryEvent.id.desc())).first()
        check("visible 'Updated' event with the new score",
              event is not None and event.event_type == "updated" and event.visible_change
              and "cvss" in (event.changes or {}) and event.advisory.advisory_id == B,
              str(event and (event.event_type, event.visible_change, event.changes)))
    check("B now 8.0 High", state()[0][B][:2] == (8.0, "High"), str(state()[0][B]))

    print("Undo")
    events_before = state()[1]
    with SessionLocal() as db:
        recompute(db, dry_run=False, undo=True)
    undone, events_after, _ = state()
    check("--undo puts the base score back", undone[B] == (8.6, "High", 8.6, "High", None)
          and undone[A][:2] == (8.2, "High"), str(undone))
    check("--undo writes no events", events_after == events_before)

    paloalto.httpx.Client = real_client
    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
