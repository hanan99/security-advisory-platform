"""
Fortinet and Rubrik problem runs (collector_runs, 05.11-09.11.2026).

Fortinet (429s, dropped connections, TLS EOFs; then fortiguard.fortinet.com
so slow that every CVRF timed out, 09.11 14:47: run failed). Against a mock
HTTP transport, with a fake clock and a temporary database:
- the feed is the first request; Retry-After honoured; a dropped
  connection and a TLS EOF retried (30 s, 60 s)
- at most 5 CVRFs per run, newest first, 1-2 s apart; the ID scan only
  with budget left, after the highest saved/listed ID
- every CVRF timing out: all feed items saved from the feed, "details
  pending" (note), run partial with a grey note, no issue; a timeout
  doesn't stop the next CVRF and isn't retried
- later runs fill them in (same advisory, an invisible update, no
  "Updated"), then success; an unchanged feed refetches nothing saved; a
  revised feed item is refetched
- 403, or a dropped connection after every retry, stops all CVRF requests
- no CVRF starts without a full timeout left in the time budget; worst
  case under the 60-minute vendor limit
- an empty feed is success; the feed down is "failed"

Rubrik (CVE-2022-30984 on 08.11 and 09.11, CVE-2024-36068: "Failed to
fetch cve.org detail: The read operation timed out" -- that request goes
to NVD): one retry with a longer timeout; NVD still silent -> the CVE's
date and description from cve.org; the run stays clean (grey info note).
Ivanti: cve.org retried once with a longer timeout, then the record is
built from NVD (products from CPEs, saved without removing products).

Fake data in a temporary SQLite database; no outside network.

    .venv/bin/python tests/test_collector_retries.py
"""

import os
import subprocess
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "fortinet" / "cvrf"

PLACEHOLDER = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<cvrfdoc xmlns="http://www.icasi.org/CVRF/schema/cvrf/1.1"></cvrfdoc>'
)


def main() -> int:
    db_path = temp_dir("collector-retries-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    import httpx

    from app.collectors import ivanti, nvd, rubrik
    from app.collectors.fortinet import FortinetCollector
    from app.db.base import Base
    from app.db.session import engine
    from app.services.collector_runner import run_collector

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    # ------------------------------------------------------------------
    # Fortinet
    # ------------------------------------------------------------------
    from sqlalchemy import func, select

    from app.collectors.fortinet import FortinetCollector, details_pending_note
    from app.db.models import Advisory, AdvisoryEvent
    from app.db.session import SessionLocal

    FEED = "https://fortiguard.fortinet.com/rss/ir.xml"
    FILESTORE = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
    TEMPLATE = (FIXTURES / "FG-IR-26-154.xml").read_bytes()

    def cvrf_doc(advisory_id: str) -> bytes:
        fixture = FIXTURES / f"{advisory_id}.xml"
        if fixture.exists():
            return fixture.read_bytes()
        return TEMPLATE.replace(b"FG-IR-26-154", advisory_id.encode())

    def reset_db():
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)

    def listing_html(rows):
        """A PSIRT listing page: rows of (advisory_id, "Nov 10, 2026", [CVEs])."""
        return "".join(
            f'<div class="container-xxl"><div class="row" id="fwb_id_{n}"><div class="col-md-3">'
            f"<b>{i} Fake flaw</b><br>" + "".join(f'<b class="cve">{c}</b>' for c in cves)
            + f"</div><div><small>{d}</small><small><b>Published:</b> <br>{d}</small></div></div></div>"
            for n, (i, d, cves) in enumerate(rows, 1)
        )

    OLD_ROW = [("FG-IR-20-001", "Jan 10, 2020", [])]  # default: nothing in the window

    def fortinet(feed_answers, cvrf=None, budget=None, listing=None):
        """A collector against a mock site, with a fake clock that sleeps
        and timeouts move forward. feed_answers: what successive feed
        requests get (a Response or an exception; the last one repeats).
        cvrf(advisory_id) -> "ok" (a CVRF document), ("ok", seconds) (one
        that took that long), "missing" (the placeholder), "timeout", or
        a status code; default "missing"."""
        log: list[str] = []
        sleeps: list[float] = []
        clock = [0.0]
        feed = list(feed_answers)

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            log.append(url)
            if url == FEED:
                return httpx.Response(302, headers={"Location": FILESTORE})
            if url == FILESTORE:
                answer = feed.pop(0) if len(feed) > 1 else feed[0]
                if isinstance(answer, Exception):
                    raise answer
                return answer
            if "/psirt?page=" in url:
                page = int(url.rsplit("=", 1)[1])
                answer = (listing or {1: OLD_ROW}).get(page, [])
                if isinstance(answer, int):
                    return httpx.Response(answer)
                if isinstance(answer, str):  # a whole page as served
                    return httpx.Response(200, text=answer)
                return httpx.Response(200, text=listing_html(answer))
            if "/psirt/cvrf/" in url:
                advisory_id = url.rsplit("/", 1)[1]
                answer = cvrf(advisory_id) if cvrf else "missing"
                if isinstance(answer, tuple):
                    answer, seconds = answer
                    clock[0] += seconds
                if answer == "timeout":
                    clock[0] += FortinetCollector.CVRF_TIMEOUT
                    raise httpx.ReadTimeout("The read operation timed out", request=request)
                if isinstance(answer, int):
                    return httpx.Response(answer)
                body = cvrf_doc(advisory_id) if answer == "ok" else PLACEHOLDER
                return httpx.Response(200, content=body, headers={"content-type": "application/xml"})
            return httpx.Response(404)

        def sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        collector = FortinetCollector(sleep=sleep, clock=lambda: clock[0])
        collector._new_client = lambda: httpx.Client(
            transport=httpx.MockTransport(handler),
            follow_redirects=True,
            headers=FortinetCollector.HEADERS,
        )
        if budget is not None:
            collector.RUN_BUDGET_SECONDS = budget
        return collector, log, sleeps

    def feed_of(*items):
        """items: (advisory_id, "YYYY-MM-DD") newest first, or bare IDs."""
        xml = "".join(
            f"<item><title>Fake advisory {i} in FortiOS (CVE-2026-9{i[-3:]}01)</title>"
            f"<link>https://fortiguard.fortinet.com/psirt/{i}</link>"
            f"<description><![CDATA[<p><strong>CVSSv3 Score:</strong> 8.1</p>"
            f"<p>A fake flaw in FortiOS and FortiProxy.</p>]]></description>"
            f"<pubDate>{d} 00:00:00 -0700</pubDate></item>"
            for i, d in (
                (it, "Mon, 02 Nov 2026") if isinstance(it, str) else (it[0], it[1])
                for it in items
            )
        )
        return httpx.Response(200, content=(
            '<?xml version="1.0"?><rss version="2.0"><channel><title>FortiGuard</title>'
            f"{xml}</channel></rss>").encode(), headers={"content-type": "application/rss+xml"})

    def cvrf_ids(log):
        return [u.rsplit("/", 1)[1] for u in log if "/psirt/cvrf/" in u]

    def saved_fortinet():
        with SessionLocal() as db:
            return {
                a.advisory_id: (a.source_data or {})
                for a in db.scalars(select(Advisory)).all()
            }

    def events(advisory_id):
        with SessionLocal() as db:
            return [
                (e.event_type, e.visible_change)
                for e in db.scalars(
                    select(AdvisoryEvent).join(Advisory)
                    .where(Advisory.advisory_id == advisory_id)
                    .order_by(AdvisoryEvent.id)
                ).all()
            ]

    print("Fortinet: 429 with Retry-After on the feed, CVRFs fine")
    reset_db()
    collector, log, sleeps = fortinet(
        [httpx.Response(429, headers={"Retry-After": "90"}),
         feed_of(("FG-IR-26-160", "Wed, 12 Aug 2026"), ("FG-IR-26-154", "Tue, 14 Jul 2026"))],
        cvrf=lambda i: "ok" if i in ("FG-IR-26-154", "FG-IR-26-160") else "missing",
    )
    result = run_collector(collector)
    check("the feed is the first request", log[0] == FEED, log[0])
    check("Retry-After: 90 waited (not the 30 s back-off)", 90.0 in sleeps and 30.0 not in sleeps, str(sleeps))
    check("success, both saved complete", result.status == "success"
          and sorted(saved_fortinet()) == ["FG-IR-26-154", "FG-IR-26-160"]
          and not any(d.get("details_pending") for d in saved_fortinet().values()),
          f"{result.status} {saved_fortinet()} {collector.issues}")
    check("CVRFs newest first, then the ID scan until 5 misses",
          cvrf_ids(log) == ["FG-IR-26-160", "FG-IR-26-154"] + [f"FG-IR-26-{n}" for n in range(161, 166)],
          str(cvrf_ids(log)))
    pauses = [s for s in sleeps if s != 90.0]
    check("a 1-2 s pause before each request after the feed (CVRFs + 1 listing page)",
          len(pauses) == 8 and all(1.0 <= s <= 2.0 for s in pauses), str(sleeps))
    check("run note: 'CVRF: 7 fetched'", collector.info_message == "CVRF: 7 fetched",
          str(collector.info_message))

    print("Fortinet: disconnect, TLS EOF, then the feed")
    reset_db()
    collector, log, sleeps = fortinet(
        [httpx.RemoteProtocolError("Server disconnected without sending a response."),
         httpx.ConnectError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol"),
         feed_of("FG-IR-26-163")],
        cvrf=lambda i: "ok" if i == "FG-IR-26-163" else "missing",
    )
    result = run_collector(collector)
    check("waited 30 s, then 60 s; success", [s for s in sleeps if s >= 30] == [30.0, 60.0]
          and result.status == "success", f"{sleeps} {result.status} {collector.issues}")

    print("Fortinet: the first CVRF times out (fortiguard throttled)")
    reset_db()
    ids = [f"FG-IR-26-{n}" for n in range(176, 169, -1)]  # 176 newest ... 170
    feed7 = feed_of(*[(i, f"Mon, {d:02d} Nov 2026") for i, d in zip(ids, range(8, 1, -1))])
    collector, log, sleeps = fortinet([feed7], cvrf=lambda i: "timeout")
    result = run_collector(collector)
    saved = saved_fortinet()
    check("one CVRF tried (the newest), not retried; the timeout stops the rest",
          cvrf_ids(log) == ids[:1], str(cvrf_ids(log)))
    check("all 7 saved from the feed, details pending",
          sorted(saved) == sorted(ids) and all(d.get("details_pending") for d in saved.values()), str(saved))
    check("partial, no issue, note 'Details pending for 7 (...; CVRF: 0 fetched, stopped: timeout (180 s))'",
          result.status == "partial" and collector.issues == []
          and (collector.info_message or "").startswith(
              "Details pending for 7 (saved from the RSS feed; CVRF: 0 fetched, stopped: timeout (180 s)):"),
          f"{result.status} {collector.issues} {collector.info_message}")
    with SessionLocal() as db:
        a = db.scalar(select(Advisory).where(Advisory.advisory_id == "FG-IR-26-176"))
        feed_ok = (a.title.startswith("Fake advisory FG-IR-26-176") and a.cvss == 8.1
                   and [l.cve.cve_id for l in a.cve_links] == ["CVE-2026-917601"]
                   and sorted(l.product.name for l in a.product_links) == ["FortiOS", "FortiProxy"]
                   and a.source_url == "https://fortiguard.fortinet.com/psirt/FG-IR-26-176")
        note = details_pending_note(a.source_data)
    check("feed item: title, CVSS, CVE, products named, link", feed_ok, "")
    check("advisory page note", note is not None and "details pending" in note, str(note))

    print("Fortinet: the first slow answer stops the CVRFs (it is still used)")
    answers = {ids[0]: "ok", ids[1]: "ok", ids[2]: ("ok", 34.0)}
    collector, log, _ = fortinet([feed7], cvrf=lambda i: answers.get(i, "ok"))
    result = run_collector(collector)
    saved = saved_fortinet()
    pending = sorted(i for i, d in saved.items() if d.get("details_pending"))
    check("3 CVRFs, newest first; none after the slow one", cvrf_ids(log) == ids[:3], str(cvrf_ids(log)))
    check("still 7 advisories; the 4 oldest pending; partial", len(saved) == 7
          and pending == sorted(ids[3:]) and result.status == "partial", f"{pending} {result.status}")
    check("note: 'CVRF: 3 fetched, stopped: slow answer (34 s)'",
          "(saved from the RSS feed; CVRF: 3 fetched, stopped: slow answer (34 s)):" in (collector.info_message or ""),
          str(collector.info_message))
    check("filled-in advisory: created + an invisible update only",
          events("FG-IR-26-176") == [("created", True), ("updated", False)], str(events("FG-IR-26-176")))
    check("still-pending advisory: no new event", events("FG-IR-26-170") == [("created", True)],
          str(events("FG-IR-26-170")))

    print("Fortinet: fast answers fill in all the rest in one run")
    collector, log, _ = fortinet([feed7], cvrf=lambda i: "ok" if i in ids else "missing")
    result = run_collector(collector)
    check("the 4 pending fetched, then the ID scan; success",
          cvrf_ids(log)[:4] == ids[3:] and result.status == "success"
          and not any(d.get("details_pending") for d in saved_fortinet().values()),
          f"{cvrf_ids(log)} {result.status} {collector.info_message}")

    collector, log, _ = fortinet([feed7], cvrf=lambda i: "ok")
    run_collector(collector)
    check("an unchanged feed fetches no CVRF of a saved advisory again",
          not set(cvrf_ids(log)) & set(ids), str(cvrf_ids(log)))
    revised = feed_of(*[(i, f"Mon, {d:02d} Nov 2026") for i, d in zip(ids, range(8, 1, -1))]).content.replace(
        b"A fake flaw in FortiOS and FortiProxy.</p>]]></description><pubDate>Mon, 04",
        b"A fake flaw in FortiOS and FortiProxy. Revised on 2026-11-09 00:00:00</p>]]></description><pubDate>Mon, 04")
    collector, log, _ = fortinet([httpx.Response(200, content=revised)], cvrf=lambda i: "ok")
    run_collector(collector)
    check("a revised feed item: its CVRF fetched again", cvrf_ids(log)[0] == "FG-IR-26-172", str(cvrf_ids(log)))

    print("Fortinet: re-fetch of an advisory Fortinet didn't revise (prod 10.11: FG-IR-26-182)")
    # Saved before bf71ca8 (no feed_hash) with older CVRF version lists
    # ("7.2", "7.4"); same CVRF dates now. Re-fetched once: recorded,
    # not visible. A real revision (new CurrentReleaseDate) stays visible.
    from app.db.models import AdvisoryProduct

    reset_db()
    feed154 = feed_of(("FG-IR-26-154", "Tue, 14 Jul 2026"))
    collector, log, _ = fortinet([feed154], cvrf=lambda i: "ok" if i == "FG-IR-26-154" else "missing")
    run_collector(collector)
    with SessionLocal() as db:
        a = db.scalar(select(Advisory).where(Advisory.advisory_id == "FG-IR-26-154"))
        a.source_data = None
        for link in a.product_links:
            link.affected_versions = ["7.2", "7.4"]
        db.commit()
    collector, log, _ = fortinet([feed154], cvrf=lambda i: "ok" if i == "FG-IR-26-154" else "missing")
    run_collector(collector)
    with SessionLocal() as db:
        ev = db.scalars(
            select(AdvisoryEvent).join(Advisory)
            .where(Advisory.advisory_id == "FG-IR-26-154", AdvisoryEvent.event_type == "updated")
        ).all()
        versions_now = sorted(
            v for link in db.scalars(select(AdvisoryProduct)).all() for v in link.affected_versions
        )
    check("unrevised re-fetch: CVRF fetched again", "FG-IR-26-154" in cvrf_ids(log), str(cvrf_ids(log)))
    check("unrevised re-fetch: one invisible 'updated' (products, source_data)",
          [(sorted(e.changes), e.visible_change) for e in ev] == [(["products", "source_data"], False)],
          str([(sorted(e.changes or {}), e.visible_change) for e in ev]))
    check("unrevised re-fetch: the CVRF's versions saved", "7.2" not in versions_now and versions_now,
          str(versions_now))

    revised_cvrf = cvrf_doc("FG-IR-26-154").replace(
        b"<cvrf:CurrentReleaseDate>2026-07-14", b"<cvrf:CurrentReleaseDate>2026-11-09")
    revised_feed = httpx.Response(200, content=feed154.content.replace(
        b"A fake flaw", b"Revised on 2026-11-09 00:00:00. A fake flaw"))
    real_cvrf_doc = cvrf_doc
    cvrf_doc = lambda i: revised_cvrf if i == "FG-IR-26-154" else real_cvrf_doc(i)  # noqa: E731
    collector, log, _ = fortinet([revised_feed], cvrf=lambda i: "ok" if i == "FG-IR-26-154" else "missing")
    run_collector(collector)
    cvrf_doc = real_cvrf_doc
    check("revised (new updated date): a visible 'updated'",
          events("FG-IR-26-154")[-1] == ("updated", True), str(events("FG-IR-26-154")))

    print("Fortinet: fast answers -> many fetched, up to the limit (50)")
    reset_db()
    ids60 = [f"FG-IR-26-{n}" for n in range(300, 240, -1)]
    feed60 = feed_of(*[(i, "Mon, 09 Nov 2026") for i in ids60])
    collector, log, _ = fortinet([feed60], cvrf=lambda i: ("ok", 2.0))
    result = run_collector(collector)
    pending = [i for i, d in saved_fortinet().items() if d.get("details_pending")]
    check("50 CVRFs, then none", len(cvrf_ids(log)) == 50, str(len(cvrf_ids(log))))
    check("10 left pending; note says 50 fetched, stopped at the limit",
          len(pending) == 10 and "CVRF: 50 fetched, stopped: limit of 50 reached" in (collector.info_message or ""),
          f"{len(pending)} {collector.info_message}")

    print("Fortinet: time limit (each answer 9 s, 600 s budget)")
    reset_db()
    collector, log, _ = fortinet([feed60], cvrf=lambda i: ("ok", 9.0), budget=600)
    result = run_collector(collector)
    n = len(cvrf_ids(log))
    check("stopped by the time limit, no CVRF starts without a full timeout left (~10.5 s each in 420 s)",
          35 <= n <= 42 and "stopped: time limit" in (collector.info_message or ""),
          f"{n} {collector.info_message}")
    worst = (FortinetCollector.RUN_BUDGET_SECONDS + FortinetCollector.CVRF_TIMEOUT
             + FortinetCollector.HTTP_TIMEOUT * 4 + sum(FortinetCollector.RETRY_WAITS)) / 60
    check(f"worst case under the 60-minute vendor limit ({worst:.0f} min)", worst < 55, f"{worst:.1f}")

    print("Fortinet: 429 / 403 / dropped connection stop the CVRFs at once (no retries)")
    for label, answer, reason in (
        ("429", 429, "HTTP 429"),
        ("503", 503, "HTTP 503"),
        ("403", 403, "HTTP 403"),
        ("dropped", "drop", "connection dropped (RemoteProtocolError)"),
    ):
        reset_db()
        def cvrf_answer(i, answer=answer):
            if answer == "drop":
                raise httpx.RemoteProtocolError("Server disconnected")
            return answer
        collector, log, sleeps = fortinet([feed7], cvrf=cvrf_answer)
        result = run_collector(collector)
        check(f"{label}: one CVRF request, no retry wait; all 7 pending; partial with one issue; note says why",
              cvrf_ids(log) == [ids[0]] and not [s for s in sleeps if s >= 30]
              and len(saved_fortinet()) == 7 and result.status == "partial" and len(collector.issues) == 1
              and f"stopped: {reason}" in (collector.info_message or ""),
              f"{cvrf_ids(log)} {sleeps} {result.status} {collector.issues} {collector.info_message}")

    print("Fortinet: System Health overdue (feed read with details pending vs feed down)")
    from datetime import datetime, timedelta, timezone

    from app.db.models import CollectorRun
    from app.services import system_health as sh

    def fortinet_health(now):
        with SessionLocal() as db:
            sched = sh.parse_timer("[Timer]\nOnCalendar=*-*-* 07:30:00 Europe/Rome\n")
            report = sh.build_report(db, now=now, collect_schedule=sched, backup_schedule=sched,
                                     names={"fortinet": "Fortinet"})
        return report["vendors"][0], report["problems"]

    reset_db()
    with SessionLocal() as db:  # the last real success: 3 days ago
        old = datetime.now(timezone.utc) - timedelta(days=3)
        db.add(CollectorRun(vendor="Fortinet", status="success", fetched_count=1, saved_count=1,
                            started_at=old, finished_at=old))
        db.commit()
    collector, log, _ = fortinet([feed7], cvrf=lambda i: "timeout")
    result = run_collector(collector)
    vendor, problems = fortinet_health(datetime.now(timezone.utc))
    check("feed read, details pending: partial, not overdue, note shown; last success unchanged",
          result.status == "partial" and collector.fallback_complete
          and vendor["status"] == "partial" and not vendor["overdue"]
          and (vendor["info_message"] or "").startswith("Details pending for 7")
          and abs((vendor["last_success_at"] - old).total_seconds()) < 1
          and not any(p.startswith("Fortinet") for p in problems),
          f"{vendor} {problems}")
    collector, log, _ = fortinet([httpx.Response(503)])
    try:
        run_collector(collector)
    except RuntimeError:
        pass
    vendor, problems = fortinet_health(datetime.now(timezone.utc) + timedelta(hours=1))
    check("feed down 1 h after the last feed read: failed, not overdue yet",
          vendor["status"] == "failed" and not vendor["overdue"], str(vendor))
    vendor, problems = fortinet_health(datetime.now(timezone.utc) + timedelta(hours=25))
    check("feed not read for 25 h: overdue (since the last real success)",
          vendor["overdue"] and any(p.startswith("Fortinet: no successful run since") for p in problems),
          f"{vendor} {problems}")

    print("Fortinet: empty feed = ok; the feed down = failed")
    reset_db()
    collector, log, _ = fortinet([feed_of()])
    result = run_collector(collector)
    check("empty feed: success", result.status == "success" and result.fetched_count == 0,
          f"{result.status} {collector.issues}")
    collector, log, sleeps = fortinet([httpx.Response(503)])
    raised = None
    try:
        run_collector(collector)
    except RuntimeError as exc:
        raised = str(exc)
    check("feed down after retries: failed", raised is not None and "RSS feed" in raised, str(raised))
    check("no CVRF request without the feed", cvrf_ids(log) == [], str(cvrf_ids(log)))

    # ------------------------------------------------------------------
    # Fortinet: PSIRT listing (prod 13.11: CVE-2026-126258 / FG-IR-26-272
    # never collected -- not in the feed, ID below the highest known one)
    # ------------------------------------------------------------------
    from app.collectors.fortinet import parse_psirt_listing_page
    from app.scripts.fortinet_catch_up import catch_up

    print("Fortinet: PSIRT listing parser")
    rows = parse_psirt_listing_page(listing_html([("FG-IR-26-272", "Nov 10, 2026", ["CVE-2026-126258"])]))
    check("ID, CVE, published", [(r.advisory_id, r.cves, r.published_at.date().isoformat()) for r in rows]
          == [("FG-IR-26-272", ("CVE-2026-126258",), "2026-11-10")], str(rows))

    # The real page as served on 03.12.2026 (a run that day got a page 1
    # without rows; this copy, fetched 2 h later, reads normally).
    real_page = (REPO / "tests" / "fixtures" / "fortinet" / "psirt_listing_2026-12-03.html").read_text()
    rows = parse_psirt_listing_page(real_page)
    check("saved page of 03.12.2026: 15 rows, FG-IR-26-247 first, FG-IR-26-275 last",
          len(rows) == 15 and rows[0].advisory_id == "FG-IR-26-247" and rows[-1].advisory_id == "FG-IR-26-275",
          str([r.advisory_id for r in rows]))
    first = rows[0] if rows else None
    check("its first row: CVE, published Nov 10, updated Nov 24",
          first is not None and first.cves == ("CVE-2026-126232",)
          and first.published_at.date().isoformat() == "2026-11-10"
          and first.updated_at.date().isoformat() == "2026-11-24", str(first))
    check("every row has a published date and a CVE",
          all(r.published_at and r.cves for r in rows), str(rows))

    print("Fortinet: an advisory on the listing but not in the feed (FG-IR-26-272)")
    reset_db()
    nov10 = "Tue, 10 Nov 2026"
    page1 = [("FG-IR-26-275", "Nov 10, 2026", []), ("FG-IR-26-271", "Nov 10, 2026", []),
             ("FG-IR-26-272", "Nov 10, 2026", ["CVE-2026-126258"]), ("FG-IR-26-274", "Nov 10, 2026", [])]
    collector, log, _ = fortinet([feed_of(("FG-IR-26-275", nov10), ("FG-IR-26-271", nov10))],
                                 cvrf=lambda i: "ok" if i in ("FG-IR-26-271", "FG-IR-26-272", "FG-IR-26-274",
                                                              "FG-IR-26-275") else "missing",
                                 listing={1: page1})
    result = run_collector(collector)
    check("feed items, then the listing's missing ones, then the ID scan above 275",
          cvrf_ids(log)[:4] == ["FG-IR-26-275", "FG-IR-26-271", "FG-IR-26-272", "FG-IR-26-274"]
          and cvrf_ids(log)[4] == "FG-IR-26-276", str(cvrf_ids(log)))
    check("FG-IR-26-272 and -274 saved (found via the listing), success",
          result.status == "success"
          and saved_fortinet().get("FG-IR-26-272", {}).get("found_via") == "psirt_listing"
          and "FG-IR-26-274" in saved_fortinet(), f"{result.status} {sorted(saved_fortinet())} {collector.issues}")
    check("listing page 1 read (then page 2, empty: stop)",
          [u for u in log if "/psirt?page=" in u][:1] == ["https://fortiguard.fortinet.com/psirt?page=1"])
    collector, log, _ = fortinet([feed_of(("FG-IR-26-275", nov10), ("FG-IR-26-271", nov10))],
                                 cvrf=lambda i: "missing", listing={1: page1})
    run_collector(collector)
    check("next run: saved ones not fetched again",
          not {"FG-IR-26-272", "FG-IR-26-274"} & set(cvrf_ids(log)), str(cvrf_ids(log)))

    print("Fortinet: listing pages")
    reset_db()
    full = lambda start: [(f"FG-IR-26-{n}", "Nov 10, 2026", []) for n in range(start, start - 15, -1)]
    collector, log, _ = fortinet([feed_of()], listing={p: full(300 - 15 * p) for p in range(1, 10)})
    run_collector(collector)
    check("at most LISTING_PAGES (6) pages a run",
          len([u for u in log if "/psirt?page=" in u]) == FortinetCollector.LISTING_PAGES)
    collector, log, _ = fortinet([feed_of()], listing={1: full(285), 2: OLD_ROW * 15, 3: full(200)})
    run_collector(collector)
    check("stops at a page past the window",
          [u.rsplit("=", 1)[1] for u in log if "/psirt?page=" in u] == ["1", "2"], str(log))

    print("Fortinet: listing broken or down")
    reset_db()
    collector, log, _ = fortinet([feed_of(("FG-IR-26-271", nov10))], cvrf=lambda i: "ok" if i == "FG-IR-26-271"
                                 else "missing", listing={1: []})
    result = run_collector(collector)
    check("page 1 empty: an issue (page changed?), feed item still saved",
          any("PSIRT listing page 1 lists no advisories" in i.message for i in collector.issues)
          and "FG-IR-26-271" in saved_fortinet(), str(collector.issues))
    check("its issue says what came back (no block page: HTTP status, size, no rows)",
          any("one-off bad answer? (HTTP 200" in i.message and "no div.row#fwb_id_ rows" in i.message
              for i in collector.issues), str(collector.issues))
    block_page = ("<html><head><title>Web Page Blocked!</title></head><body><h1>Web Page Blocked!</h1>"
                  "<p>The page cannot be displayed.</p></body></html>")
    collector, log, _ = fortinet([feed_of(("FG-IR-26-271", nov10))], cvrf=lambda i: "missing",
                                 listing={1: block_page})
    run_collector(collector)
    check("block page on page 1: issue names it, listing not asked again",
          any("block/captcha page (\"web page blocked\"" in i.message and "not retried" in i.message
              for i in collector.issues)
          and len([u for u in log if "/psirt?page=" in u]) == 1, f"{collector.issues} {log}")
    check("the real page with its rows taken out isn't taken for a block page",
          __import__("app.collectors.fortinet", fromlist=["x"]).describe_listing_answer(
              httpx.Response(200, text=real_page.replace('id="fwb_id_', 'id="x_')))[1] is False)
    reset_db()
    collector, log, _ = fortinet([feed_of(("FG-IR-26-271", nov10))], cvrf=lambda i: "missing", listing={1: 503})
    result = run_collector(collector)
    check("listing 503: fortiguard stops (issue, partial), no ID scan",
          result.status == "partial" and any("stopped answering" in i.message for i in collector.issues)
          and cvrf_ids(log) == ["FG-IR-26-271"], f"{result.status} {cvrf_ids(log)}")

    print("Fortinet: one-off catch-up script")
    reset_db()

    def catch_up_collector():
        c, _, _ = fortinet([feed_of(("FG-IR-26-275", nov10))],
                           cvrf=lambda i: "ok" if i in ("FG-IR-26-272", "FG-IR-26-273", "FG-IR-26-275") else "missing",
                           listing={1: page1[:1] + [("FG-IR-26-272", "Nov 10, 2026", []),
                                                    ("FG-IR-26-273", "Nov 10, 2026", [])],
                                    2: [("FG-IR-26-142", "Nov 10, 2026", [])]})
        c.listing_pages = 30
        return c
    save_advisory_records_ = __import__("app.services.advisory_persistence", fromlist=["x"]).save_advisory_records
    with SessionLocal() as db:  # FG-IR-26-275 already saved (from the feed)
        save_advisory_records_(db, [r for r in catch_up_collector().fetch() if r.advisory_id == "FG-IR-26-275"])
    catch_up(dry_run=True, collector=catch_up_collector())
    check("dry run saves nothing", sorted(saved_fortinet()) == ["FG-IR-26-275"], str(sorted(saved_fortinet())))
    code = catch_up(dry_run=False, collector=catch_up_collector())
    check("real run saves only the missing ones (272, 273; 142 has no CVRF)",
          code == 0 and sorted(saved_fortinet()) == ["FG-IR-26-272", "FG-IR-26-273", "FG-IR-26-275"],
          str(sorted(saved_fortinet())))
    check("... as new advisories (created)", events("FG-IR-26-272")[:1] == [("created", True)],
          str(events("FG-IR-26-272")))
    catch_up(dry_run=False, collector=catch_up_collector())
    check("second run: nothing to save", sorted(saved_fortinet()) == ["FG-IR-26-272", "FG-IR-26-273", "FG-IR-26-275"])

    # ------------------------------------------------------------------
    # Rubrik
    # ------------------------------------------------------------------
    rubrik.time.sleep = lambda seconds: None
    real_rubrik_get = rubrik.httpx.get

    def nvd_json(cve_id, published="2026-11-02T18:15:00.000"):
        return {"vulnerabilities": [{"cve": {
            "id": cve_id, "published": published,
            "descriptions": [{"lang": "en", "value": f"Fake NVD text for {cve_id}"}],
        }}]}

    def cveorg_json(cve_id, published="2026-11-02T17:30:00.000Z"):
        return {"cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "datePublished": published},
                "containers": {"cna": {"descriptions": [{"lang": "en", "value": f"Fake cve.org text for {cve_id}"}]}}}

    real_nvd_client = nvd.new_client

    def nvd_through(fake_get):
        """NVD requests (app.collectors.nvd) answered by fake_get too."""
        def handler(req):
            timeout = (req.extensions.get("timeout") or {}).get("read")
            url = str(req.url).split("?", 1)[0]
            return fake_get(url, params=dict(req.url.params), timeout=timeout)
        nvd.new_client = lambda: httpx.Client(transport=httpx.MockTransport(handler))

    def rubrik_run(fake_get, cve_id="CVE-2022-30984"):
        rubrik.httpx.get = fake_get
        nvd_through(fake_get)
        collector = rubrik.RubrikCollector()
        rows = [{"cve_id": cve_id, "url": None, "product_raw": "Rubrik CDM", "cvss": 7.5, "severity": "High"}]
        collector._scrape_opencve_page = lambda page: rows if page == 1 else []
        try:
            return collector, collector.fetch()
        finally:
            rubrik.httpx.get = real_rubrik_get
            nvd.new_client = real_nvd_client

    def request(url):
        return httpx.Request("GET", url)

    print("Rubrik: NVD 503 twice, then an answer (shared NVD retries)")
    timeouts: list[float] = []

    def nvd_503_twice(url, params=None, timeout=None):
        timeouts.append(timeout)
        if len(timeouts) <= 2:
            return httpx.Response(503, request=request(url))
        return httpx.Response(200, json=nvd_json(params["cveId"]), request=request(url))

    collector, records = rubrik_run(nvd_503_twice)
    check("NVD asked 3 times (30 s timeout)", timeouts == [30.0, 30.0, 30.0], str(timeouts))
    check("date from NVD, no issue, no info note",
          records[0].published_at.isoformat() == "2026-11-02T18:15:00+00:00"
          and collector.issues == [] and collector.info_message is None,
          f"{records[0].published_at} {collector.issues} {collector.info_message}")

    print("Rubrik: NVD times out -> cve.org at once")
    calls: list[str] = []

    def nvd_down(url, params=None, timeout=None):
        calls.append(url)
        if "nvd.nist.gov" in url:
            raise httpx.ReadTimeout("The read operation timed out", request=request(url))
        return httpx.Response(200, json=cveorg_json(url.rsplit("/", 1)[1]), request=request(url))

    collector, records = rubrik_run(nvd_down)
    check("NVD tried once (timeouts not retried), then cve.org once",
          [("nvd" if "nvd" in c else "cveorg") for c in calls] == ["nvd", "cveorg"], str(calls))
    check("date and description from cve.org",
          records[0].published_at.isoformat() == "2026-11-02T17:30:00+00:00"
          and records[0].description == "Fake cve.org text for CVE-2022-30984",
          f"{records[0].published_at} {records[0].description}")
    check("no issue (run ok), grey info note names the CVE",
          collector.issues == [] and "CVE-2022-30984" in (collector.info_message or ""),
          f"{collector.issues} {collector.info_message}")

    print("Rubrik: NVD and cve.org both down -> issue")

    def all_down(url, params=None, timeout=None):
        raise httpx.ReadTimeout("The read operation timed out", request=request(url))

    collector, records = rubrik_run(all_down, "CVE-2024-36068")
    check("one issue naming both sources",
          len(collector.issues) == 1 and "NVD" in collector.issues[0].message
          and "cve.org" in collector.issues[0].message, str(collector.issues))

    # ------------------------------------------------------------------
    # Ivanti
    # ------------------------------------------------------------------
    ivanti.time.sleep = lambda seconds: None
    real_ivanti_get = ivanti.httpx.get
    IVANTI_SOURCE = "3c1d8aa1-5a33-4ea4-8992-aadd6440af75"

    def ivanti_nvd(cve_id):
        return {"vulnerabilities": [{"cve": {
            "id": cve_id, "sourceIdentifier": IVANTI_SOURCE, "published": "2026-11-03T15:15:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Fake: a stack overflow in Ivanti Connect Secure"}],
            "metrics": {"cvssMetricV31": [
                {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
                {"source": IVANTI_SOURCE, "type": "Secondary", "cvssData": {"baseScore": 9.0, "baseSeverity": "CRITICAL"}},
            ]},
            "references": [{"url": "https://forums.ivanti.com/s/article/Fake-Advisory"}],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:ivanti:connect_secure:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "22.7"},
                {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
            ]}]}],
        }}]}

    def ivanti_run(fake_get, cve_id="CVE-2026-99100"):
        ivanti.httpx.get = fake_get
        nvd_through(fake_get)
        collector = ivanti.IvantiCollector(lookback_days=30)
        collector._discover_cve_ids = lambda page: [cve_id] if page == 1 else []
        collector._discover_nvd_cve_ids = lambda start, end: []
        try:
            return collector, collector.fetch()
        finally:
            ivanti.httpx.get = real_ivanti_get
            nvd.new_client = real_nvd_client

    print("Ivanti: cve.org 503, then an answer with the longer timeout")
    timeouts = []

    def cveorg_503_once(url, params=None, timeout=None):
        timeouts.append(timeout)
        if len(timeouts) == 1:
            return httpx.Response(503, request=request(url))
        return httpx.Response(200, json={
            "cveMetadata": {"state": "PUBLISHED", "datePublished": "2026-11-03T15:00:00.000Z"},
            "containers": {"cna": {
                "descriptions": [{"lang": "en", "value": "Fake cve.org text"}],
                "affected": [{"vendor": "Ivanti", "product": "Connect Secure", "defaultStatus": "affected",
                              "versions": [{"version": "22.6R2", "status": "affected"}]}],
            }}}, request=request(url))

    collector, records = ivanti_run(cveorg_503_once)
    check("timeouts 15 s, then 45 s", timeouts == [15.0, 45.0], str(timeouts))
    check("record from cve.org, no issue",
          len(records) == 1 and records[0].description == "Fake cve.org text" and collector.issues == []
          and records[0].products_complete, f"{records} {collector.issues}")

    print("Ivanti: cve.org times out twice -> NVD")
    calls = []

    def cveorg_down(url, params=None, timeout=None):
        calls.append(url)
        if "cveawg" in url:
            raise httpx.ReadTimeout("The read operation timed out", request=request(url))
        return httpx.Response(200, json=ivanti_nvd(params["cveId"]), request=request(url))

    collector, records = ivanti_run(cveorg_down)
    record = records[0] if records else None
    check("cve.org tried twice, then NVD",
          [("nvd" if "nvd" in c else "cveorg") for c in calls] == ["cveorg", "cveorg", "nvd"], str(calls))
    check("record from NVD: Ivanti's own CVSS, product line from the CPE, date",
          record is not None and record.cvss == 9.0 and record.severity == "Critical"
          and [p.name for p in record.products] == ["Connect Secure"]
          and record.products[0].affected_versions == ["< 22.7"]
          and record.published_at.isoformat() == "2026-11-03T15:15:00+00:00"
          and str(record.source_url) == "https://forums.ivanti.com/s/article/Fake-Advisory",
          str(record))
    check("saved without removing products (products_complete False)",
          record is not None and record.products_complete is False, "")
    check("no issue, grey info note names the CVE",
          collector.issues == [] and "CVE-2026-99100" in (collector.info_message or ""),
          f"{collector.issues} {collector.info_message}")

    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("All passed")
    return 0


def test_collector_retries() -> None:
    # Separate process: needs its own temporary database, and the app's
    # engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
