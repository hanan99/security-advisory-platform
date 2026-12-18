"""
Collector failures seen in the collection windows.

Trend Micro, 12.10 10:34 ("Object of type datetime is not JSON
serializable", 4 fetched, 0 saved): a CVE with no NVD data on OpenCVE yet
goes through the list-row fallback, whose source_data held the row's
list_date as a datetime; the JSON column refused it and the vendor's
whole batch was rolled back.
- the fallback's source_data is JSON-safe (list_date as ISO text)
- save_advisory_record stores any source_data with dates as text, and
  saving the same record again records no change
- a batch with such a record saves every record

Citrix, failed windows 10.10 10:30/13:30, 12.10 07:30/10:30 ("discovery
returned no results"): support.citrix.com sometimes sends its ~6 MB of
JavaScript bundles at ~15 KB/s, so the 45 s page loads never rendered.
Against a local stand-in site whose hashed bundle is slow:
- a short page timeout without the asset cache fails (the old behaviour)
- with CitrixAssetCache the load waits for the bundle, renders the
  article links and stores the bundle on disk
- a second browser gets the bundle from disk: fast, no request to the
  site; unhashed files and query URLs aren't cached
- _load_citrix_page starts no attempt after its deadline; it accepts
  the query-style article links the real list uses (?articleNumber=)
And the bulletin list's JSON (fetch_citrix_bulletin_list, now the
primary discovery; the page showed only 2 of its 37 bulletins as links),
against a mock HTTP transport:
- the request the page makes (form fields, domain header); paging
- a failed request is retried; three failures raise a clear error
- discover_citrix_bulletins falls back to the browser only then

Trend Micro, 19.10 (partial: "Error fetching OpenCVE detail page: Server
disconnected without sending a response"):
- a dropped connection / 429 / 503 on a detail page is retried; a 429's
  Retry-After is honoured; a 404 isn't retried; all attempts failing
  raises the last error

VMware, failed every window since 17.10 (Broadcom's list API answers
403: a Cloudflare challenge for every non-browser client):
- an empty advisory list is an error, not "nothing to collect"
- API blocked: the headless browser is tried; it reads the list through
  the page's own API and loads the advisory pages (local stand-in site)
- a challenge page that doesn't clear: VMwareBlockedError
- browser blocked too: the NVD fallback, recorded as an issue (never
  success); CVEs grouped per Broadcom advisory, non-VMware CVEs left out,
  advisories already saved under their VMSA ID left unchanged
- NVD requests are paged, split into 119-day ranges and retried

HPE, failed every window since 23.10 07:30 ("Timeout 60000ms exceeded
while waiting for event 'request'"): HPE's portal now gets its Coveo token
from /km/api/generateCoveoSearchToken and searches {org}.org.coveo.com,
so the wait for a platform.cloud.coveo.com request never ended. It also
re-dated old documents to 21.10.2026. Against a mock HTTP transport:
- the token comes from the token endpoint; the search URL from the
  token's organization; a token without one is refused
- token endpoint down: the browser is tried; both down: one clear error
- a library that's too small, a response without totalCount, or paging
  that stops early is an error, never an empty result; "too small" is
  under half the last successful run's count (collector_runs.source_total),
  or under 1,000 when no run has one; partial runs' counts don't count
- fetch: compendium pages (no HPESB ID) skipped without a document
  request; a re-dated old bulletin not saved yet is skipped (skipped_old);
  the same old bulletin already saved is still updated; a new one saved
- a failed search: an issue, nothing fetched, run "partial", not success

Runs against a throwaway SQLite database and a local HTTP server on
127.0.0.1, with fake data only; no outside network.

    .venv/bin/python tests/test_collector_reliability.py
"""

import json
import os
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]


def main() -> int:
    db_path = temp_dir("collector-reliability-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from sqlalchemy import func, select

    from app.collectors.trendmicro import TrendMicroCollector
    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent
    from app.db.session import SessionLocal, engine
    from app.models.advisory import AdvisoryRecord
    from app.services.advisory_persistence import save_advisory_record, save_advisory_records

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    now = datetime.now(timezone.utc)

    # ------------------------------------------------------------------
    print("Trend Micro list-row fallback")
    collector = TrendMicroCollector()
    list_date = datetime(2026, 10, 11, 9, 30, tzinfo=timezone.utc)
    candidate = {
        "cve_id": "CVE-2026-99001", "raw_products": "trendmicro apex_one",
        "raw_cvss": "7.8 HIGH", "desc_text": "Fake description", "list_date": list_date,
    }
    record = collector._record_from_list_row(candidate, now)
    try:
        json.dumps(record.source_data)
        serializable = True
    except TypeError as exc:
        serializable = False
        print("     ", exc)
    check("source_data is JSON-safe", serializable)
    check("list_date kept as ISO text", record.source_data["raw"]["list_date"] == list_date.isoformat(),
          str(record.source_data["raw"].get("list_date")))
    check("the candidate itself isn't changed", candidate["list_date"] is list_date)

    def nvd_like(cve_id: str) -> AdvisoryRecord:
        return AdvisoryRecord(
            vendor="Trend Micro", advisory_id=cve_id, title=f"Fake {cve_id}", cves=[cve_id],
            source_data={"id": cve_id}, published_at=now, updated_at=now,
            source_url=f"https://app.opencve.io/cve/{cve_id}", source_type="html", collected_at=now,
        )

    with SessionLocal() as db:
        saved = save_advisory_records(db, [nvd_like("CVE-2026-99002"), record, nvd_like("CVE-2026-99003")])
    check("a batch with the fallback record saves every record", len(saved) == 3, str(len(saved)))

    # ------------------------------------------------------------------
    print("Raw source_data with dates (any collector)")
    raw = AdvisoryRecord(
        vendor="Trend Micro", advisory_id="RAW-1", title="Raw dates", cves=["CVE-2026-99004"],
        source_data={"seen": datetime(2026, 10, 1, 8, 0, tzinfo=timezone.utc), "day": date(2026, 9, 30),
                     "nested": [{"at": datetime(2026, 9, 29, tzinfo=timezone.utc)}]},
        published_at=now, updated_at=now, source_url="https://example.com/raw-1",
        source_type="html", collected_at=now,
    )
    with SessionLocal() as db:
        save_advisory_record(db, raw)
        db.commit()
        stored = db.scalar(select(Advisory).where(Advisory.advisory_id == "RAW-1")).source_data
    check("dates stored as ISO text", stored == {
        "seen": "2026-10-01T08:00:00+00:00", "day": "2026-09-30",
        "nested": [{"at": "2026-09-29T00:00:00+00:00"}],
        # The collector-rules stamp (advisory_persistence.RULES_VERSION).
        "collector_rules": "2026-11-13"}, str(stored))
    with SessionLocal() as db:
        save_advisory_record(db, raw)
        db.commit()
        updates = db.scalar(select(func.count()).select_from(AdvisoryEvent).join(Advisory)
                            .where(Advisory.advisory_id == "RAW-1", AdvisoryEvent.event_type == "updated"))
    check("saving the same record again: no change recorded", updates == 0, str(updates))

    citrix_checks(check)
    citrix_list_api_checks(check)
    trendmicro_retry_checks(check)
    vmware_checks(check)
    hpe_checks(check)

    print()
    if failures:
        print(f"{len(failures)} failed: {failures}")
        return 1
    print("All passed")
    return 0


SLOW_SECONDS = 8
BUNDLE = "/main.0123456789abcdef.js"
LIST_HTML = f"""<!doctype html><html><head><title>Loading...</title>
<script src="{BUNDLE}"></script><script src="/plain.js"></script></head><body></body></html>"""
BUNDLE_JS = """document.addEventListener('DOMContentLoaded', () => {
  document.title = 'Security Bulletins';
  const a = document.createElement('a');
  // The query form the real list uses (12.10), which the first
  // version of the link wait missed.
  a.href = '/support-home/kbsearch/article?articleNumber=CTX700001&articleTitle=Fake';
  a.textContent = 'Fake Security Bulletin for CVE-2026-0001';
  document.body.appendChild(a);
});"""


def citrix_list_api_checks(check) -> None:
    import httpx

    import app.collectors.citrix as citrix

    print("Citrix: bulletin list JSON")

    def item(n: int) -> dict:
        return {"articleNumber": f"CTX{700000 + n}", "articleTitle": f"Fake Security Bulletin {n}",
                "externalUrl": f"https://support.citrix.com/x?articleNumber=CTX{700000 + n}"}

    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        query = json.loads(body.split('name="data"')[1].split("\r\n\r\n", 1)[1].split("\r\n--", 1)[0])
        seen.append((request.headers.get("domain"), "getTrendingArticleList" in body, query))
        offset = query["offset"]
        items = [item(n) for n in range(offset, min(offset + query["limit"], 105))]
        return httpx.Response(200, json={"status": "success", "data": items})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    bulletins = citrix.fetch_citrix_bulletin_list(client, retry_delay=0)
    check("every bulletin, across pages", len(bulletins) == 105 and len(seen) == 2, f"{len(bulletins)}, {len(seen)} requests")
    check("the page's request: domain header, dataApiName, query",
          seen[0][0] == "support.citrix.com" and seen[0][1]
          and seen[0][2] == {"offset": 0, "limit": 100, "topicCategory": 11, "trendingCategory": 20}
          and seen[1][2]["offset"] == 100, str(seen[:2]))
    check("article number, title, url", bulletins[0] == {
        "article_number": "CTX700000", "title": "Fake Security Bulletin 0",
        "url": "https://support.citrix.com/x?articleNumber=CTX700000"}, str(bulletins[0]))

    calls = []

    def flaky(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) < 3:
            return httpx.Response(503)
        return httpx.Response(200, json={"status": "success", "data": [item(1)]})

    bulletins = citrix.fetch_citrix_bulletin_list(httpx.Client(transport=httpx.MockTransport(flaky)), retry_delay=0)
    check("two failures, then success: retried", len(bulletins) == 1 and len(calls) == 3, f"{len(calls)} calls")

    def down(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    try:
        citrix.fetch_citrix_bulletin_list(httpx.Client(transport=httpx.MockTransport(down)), retry_delay=0)
        raised = ""
    except citrix.CitrixCollectorError as exc:
        raised = str(exc)
    check("three failures: a clear error", "bulletin list request failed" in raised, raised)

    original_fetch, original_browser = citrix.fetch_citrix_bulletin_list, citrix._discover_in_browser
    browser_calls = []
    try:
        citrix.fetch_citrix_bulletin_list = lambda: [item(5) | {"article_number": "CTX700005", "title": "t", "url": "u"}]
        citrix._discover_in_browser = lambda: browser_calls.append(1) or []
        found = citrix.discover_citrix_bulletins()
        check("list JSON works: no browser", len(found) == 1 and not browser_calls)

        def fail():
            raise citrix.CitrixCollectorError("down")
        citrix.fetch_citrix_bulletin_list = fail
        citrix._discover_in_browser = lambda: browser_calls.append(1) or [
            {"article_number": "CTX700009", "title": "t", "url": "u"}]
        found = citrix.discover_citrix_bulletins()
        check("list JSON fails: falls back to the browser",
              browser_calls == [1] and [f["article_number"] for f in found] == ["CTX700009"])
    finally:
        citrix.fetch_citrix_bulletin_list, citrix._discover_in_browser = original_fetch, original_browser


def citrix_checks(check) -> None:
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from playwright.sync_api import sync_playwright

    from app.collectors.citrix import CitrixAssetCache, _load_citrix_page

    bundle_requests = []

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.startswith("/list"):
                body, kind = LIST_HTML.encode(), "text/html"
            elif self.path == BUNDLE:
                bundle_requests.append(time.monotonic())
                time.sleep(SLOW_SECONDS)  # the slow CDN
                body, kind = BUNDLE_JS.encode(), "application/javascript"
            elif self.path == "/plain.js":
                body, kind = b"/* not hashed */", "application/javascript"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{server.server_port}"
    url = f"{site}/list"
    cache_dir = temp_dir("citrix-assets-")

    print("Citrix: slow bundles")
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                ok = _load_citrix_page(page, url, page_timeout_ms=1500, links_timeout_ms=1000,
                                       max_attempts=1)
                check("without the cache, a short timeout fails (as in the failed windows)", not ok)

                page = browser.new_page()
                cache = CitrixAssetCache(cache_dir, site=site, fetch_timeout_ms=30000)
                cache.install(page)
                started = time.monotonic()
                ok = _load_citrix_page(page, url, page_timeout_ms=30000, links_timeout_ms=10000,
                                       max_attempts=1)
                check("with the cache: waits for the slow bundle and renders the links",
                      ok and page.title() == "Security Bulletins")
                check("... took about the bundle's delay",
                      SLOW_SECONDS - 0.5 <= time.monotonic() - started < SLOW_SECONDS + 15,
                      f"{time.monotonic() - started:.1f}s")
                check("bundle stored on disk", (cache_dir / BUNDLE.lstrip("/")).read_text() == BUNDLE_JS)
                check("unhashed file not cached", not (cache_dir / "plain.js").exists())
            finally:
                browser.close()

            requests_before = len(bundle_requests)
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                cache = CitrixAssetCache(cache_dir, site=site)
                cache.install(page)
                started = time.monotonic()
                ok = _load_citrix_page(page, url, page_timeout_ms=30000, links_timeout_ms=10000,
                                       max_attempts=1)
                elapsed = time.monotonic() - started
                check("second browser: renders from the cached bundle, fast",
                      ok and elapsed < SLOW_SECONDS - 1, f"{elapsed:.1f}s")
                check("... without asking the site for the bundle",
                      len(bundle_requests) == requests_before and cache.hits == 1,
                      f"requests {len(bundle_requests) - requests_before}, hits {cache.hits}")
                check("query URLs aren't cached", cache._cache_path(f"{site}{BUNDLE}?v=1") is None)

                started = time.monotonic()
                ok = _load_citrix_page(page, url, deadline=time.monotonic() - 1)
                check("no attempt after the deadline", not ok and time.monotonic() - started < 1)
            finally:
                browser.close()
    finally:
        server.shutdown()


def trendmicro_retry_checks(check) -> None:
    import httpx

    from app.collectors.trendmicro import TrendMicroCollector

    print("Trend Micro: OpenCVE detail retries")
    collector = TrendMicroCollector()
    collector.detail_retry_waits = (0.0, 0.0, 0.0)
    calls = []

    def flaky(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            raise httpx.RemoteProtocolError("Server disconnected without sending a response.", request=request)
        if len(calls) == 2:
            return httpx.Response(429, headers={"Retry-After": "0"})
        if len(calls) == 3:
            return httpx.Response(503)
        return httpx.Response(200, text="ok")

    response = collector._get_detail_page(httpx.Client(transport=httpx.MockTransport(flaky)), "https://opencve.test/cve/CVE-2021-32459")
    check("dropped connection, 429, 503, then 200: retried", response.status_code == 200 and len(calls) == 4, f"{len(calls)} calls")

    calls.clear()
    response = collector._get_detail_page(httpx.Client(transport=httpx.MockTransport(lambda r: calls.append(1) or httpx.Response(404))), "https://opencve.test/cve/x")
    check("404: not retried", response.status_code == 404 and len(calls) == 1)

    import app.collectors.trendmicro as trendmicro
    original_sleep, slept = trendmicro.time.sleep, []
    trendmicro.time.sleep = slept.append
    try:
        calls.clear()
        rate_limited = iter([httpx.Response(429, headers={"Retry-After": "40"}), httpx.Response(200)])
        collector._get_detail_page(httpx.Client(transport=httpx.MockTransport(lambda r: next(rate_limited))), "https://opencve.test/cve/x")
        check("Retry-After honoured", slept == [40.0], str(slept))
    finally:
        trendmicro.time.sleep = original_sleep

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    try:
        collector._get_detail_page(httpx.Client(transport=httpx.MockTransport(down)), "https://opencve.test/cve/x")
        raised = None
    except httpx.ConnectError as exc:
        raised = exc
    check("every attempt fails: the last error is raised", raised is not None)


def _nvd_cve(cve_id: str, notification_id: str | None, description: str, score: float = 7.5) -> dict:
    refs = [{"url": "https://example.com/other"}]
    if notification_id:
        refs.append({"url": f"https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/security-advisories/0/{notification_id}"})
    return {
        "id": cve_id, "published": "2026-10-07T12:15:41.123",
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [
            {"source": "nvd@nist.gov", "cvssData": {"baseScore": 1.0, "baseSeverity": "LOW"}},
            {"source": "security@vmware.com", "cvssData": {"baseScore": score, "baseSeverity": "HIGH"}},
        ]},
        "references": refs,
    }


def vmware_checks(check) -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import httpx

    import app.collectors.vmware as vmware
    from app.db.models import Advisory, Vendor
    from app.db.session import SessionLocal

    print("VMware: Broadcom blocked")
    try:
        vmware.fetch_all_vmware_summaries(lambda page_number: {"list": [], "pageInfo": {"lastPage": 0}})
        raised = ""
    except vmware.VMwareDiscoveryError as exc:
        raised = str(exc)
    check("empty advisory list: an error", "no VMware advisories" in raised, raised)

    # NVD: grouping into Broadcom advisories
    now = datetime.now(timezone.utc)
    cves = [
        _nvd_cve("CVE-2026-90001", "90100", "VMware ESXi contains a fake flaw.", 9.3),
        _nvd_cve("CVE-2026-90002", "90100", "VMware vCenter Server contains a fake flaw.", 6.5),
        _nvd_cve("CVE-2026-90003", "90200", "VMware Workstation and Fusion contain a fake flaw."),
        _nvd_cve("CVE-2026-90004", None, "Cloud Foundry UAA fake flaw."),
        _nvd_cve("CVE-2026-90005", "90300", "Sealed Secrets fake flaw."),
    ]
    records = vmware.vmware_records_from_nvd(cves, collected_at=now)
    by_id = {record.advisory_id: record for record in records}
    check("one record per Broadcom advisory; non-VMware CVEs left out",
          sorted(by_id) == ["BROADCOM-90100", "BROADCOM-90200"], str(sorted(by_id)))
    first = by_id.get("BROADCOM-90100")
    check("CVEs, VMware's own CVSS, products, URL",
          first is not None and first.cves == ["CVE-2026-90001", "CVE-2026-90002"] and first.cvss == 9.3
          and first.severity == "Critical"
          and [p.name for p in first.products] == ["VMware ESXi", "VMware vCenter"]
          and str(first.source_url).endswith("/SecurityAdvisories/0/90100")
          and first.published_at == datetime(2026, 10, 7, 12, 15, 41, 123000, tzinfo=timezone.utc),
          str(first and first.model_dump(include={"cves", "cvss", "severity", "products", "source_url", "published_at"})))

    # NVD: paging, 119-day ranges, retries
    seen = []

    def nvd(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        seen.append(params)
        if len(seen) == 1:
            return httpx.Response(503)
        if params["startIndex"] == "0" and params["pubStartDate"].startswith("2026-01-01"):
            return httpx.Response(200, json={"totalResults": 3, "vulnerabilities": [{"cve": cves[0]}, {"cve": cves[1]}]})
        if params["startIndex"] == "2":
            return httpx.Response(200, json={"totalResults": 3, "vulnerabilities": [{"cve": cves[2]}]})
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    found = vmware.fetch_nvd_vmware_cves(
        datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 10, 19, tzinfo=timezone.utc),
        client=httpx.Client(transport=httpx.MockTransport(nvd)), interval=0, retry_waits=(0.0, 0.0))
    ranges = sorted({p["pubStartDate"][:10] for p in seen})
    check("NVD: paged, retried, VMware CNA, 119-day ranges",
          [c["id"] for c in found] == ["CVE-2026-90001", "CVE-2026-90002", "CVE-2026-90003"]
          and all(p["sourceIdentifier"] == "security@vmware.com" for p in seen)
          and ranges == ["2026-01-01", "2026-04-30", "2026-08-27"],
          f"{[c['id'] for c in found]}, {ranges}")
    try:
        vmware.fetch_nvd_vmware_cves(now - timedelta(days=2), now, client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(429))),
                                     interval=0, retry_waits=(0.0,))
        raised = ""
    except vmware.VMwareDiscoveryError as exc:
        raised = str(exc)
    check("NVD rate limited on every attempt: an error", "after 2 attempts" in raised, raised)

    # The collector's chain: API -> browser -> NVD
    with SessionLocal() as db:
        vendor = Vendor(name="VMware")
        db.add(vendor)
        db.flush()
        db.add(Advisory(vendor_id=vendor.id, advisory_id="VMSA-2026-9001", title="Fake VMSA",
                        source_url="https://example.com/vmsa", source_type="html", collected_at=now,
                        source_data={"notification_id": 90200}))
        db.commit()

    def blocked(**kwargs):
        raise vmware.VMwareDiscoveryError("Client error '403 Forbidden'")

    class BlockedBrowser:
        def __enter__(self):
            raise vmware.VMwareBlockedError("Broadcom bot protection blocked the browser too")

        def __exit__(self, *a):
            pass

    originals = (vmware.fetch_vmware_summary_page, vmware.BroadcomBrowser, vmware.fetch_nvd_vmware_cves,
                 vmware.fetch_cert_alerts)
    try:
        vmware.fetch_all_vmware_summaries.__defaults__ = (blocked,)
        vmware.BroadcomBrowser = BlockedBrowser
        # The CERT feeds answer, with no VMware alerts (see vmware_cert_checks).
        vmware.fetch_cert_alerts = lambda **kwargs: ([], [])
        vmware.fetch_nvd_vmware_cves = lambda start, end: cves
        collector = vmware.VMwareCollector(lookback_days=3)
        records = collector.fetch()
        message = collector.issues[0].message if collector.issues else ""
        check("API and browser blocked: NVD fallback, known VMSA left unchanged",
              [r.advisory_id for r in records] == ["BROADCOM-90100"], str([r.advisory_id for r in records]))
        check("advisory only from NVD recorded as an issue (run 'partial')",
              message == "NVD fallback used for 1 advisories (no CERT alert for them)."
              and len(collector.issues) == 1 and collector.fallback_complete
              and collector.info_message == "via CERT alerts (Broadcom blocked)", message)

        # The whole vendor run, as a window runs it (exit code, run status,
        # catch-up start).
        import app.scripts.collect_vendor as collect_vendor
        from sqlalchemy import select

        from app.db.models import CollectorRun
        from app.services.scheduled_collection import JOBS, catch_up_starts

        last_success = datetime(2026, 10, 16, 11, 33, tzinfo=timezone.utc)
        with SessionLocal() as db:
            db.add(CollectorRun(vendor="VMware", status="success", fetched_count=0, saved_count=0,
                                started_at=last_success, finished_at=last_success))
            db.commit()

        def run_vendor() -> tuple[int, str]:
            argv = sys.argv
            sys.argv = ["collect_vendor", "vmware", "--since", (now - timedelta(days=2)).isoformat()]
            try:
                code = collect_vendor.main()
            finally:
                sys.argv = argv
            with SessionLocal() as db:
                status = db.scalar(select(CollectorRun.status).where(CollectorRun.vendor == "VMware")
                                   .order_by(CollectorRun.id.desc()).limit(1))
            return code, status

        def last_fallback_complete() -> bool:
            with SessionLocal() as db:
                return db.scalar(select(CollectorRun.fallback_complete)
                                 .where(CollectorRun.vendor == "VMware")
                                 .order_by(CollectorRun.id.desc()).limit(1))

        vmware.fetch_nvd_vmware_cves = lambda start, end: [cves[2]]  # only the known VMSA
        code, status = run_vendor()
        check("CERT feeds read, NVD nothing new: exit 0, run 'success' (via CERT alerts)", (code, status) == (0, "success"), f"{code}, {status}")
        check("... fallback_complete stored on the run", last_fallback_complete() is True)
        with SessionLocal() as db:
            start = catch_up_starts(db, {"vmware": JOBS["vmware"]}, margin_days=3)["vmware"]
        check("catch-up still starts from the last Broadcom success, not the CERT one",
              start == last_success - timedelta(days=3), str(start))

        def nvd_down(start, end):
            raise vmware.VMwareDiscoveryError("NVD answered HTTP 500")
        vmware.fetch_nvd_vmware_cves = nvd_down
        vmware.fetch_cert_alerts = lambda **kwargs: ([], ["CCCS feed: timed out", "CSIRT-ITA feed: 403"])
        collector = vmware.VMwareCollector(lookback_days=3)
        check("CERT feeds and NVD down too: nothing returned, every issue recorded",
              collector.fetch() == [] and len(collector.issues) == 3 and not collector.fallback_complete,
              str(collector.issues))
        code, status = run_vendor()
        check("every source failed: exit 2 (failed)", code == 2 and status == "partial", f"{code}, {status}")
        check("... fallback_complete false on that run", last_fallback_complete() is False)
        from app.services.job_runs import vendor_status
        check("... shown as failed for the window", vendor_status(2, "partial") == "failed")
    finally:
        vmware.fetch_all_vmware_summaries.__defaults__ = (originals[0],)
        vmware.BroadcomBrowser, vmware.fetch_nvd_vmware_cves = originals[1], originals[2]
        vmware.fetch_cert_alerts = originals[3]

    # The browser against a local stand-in for support.broadcom.com
    summary = {"notificationId": 90400, "documentId": "VCDSA90400", "published": now.strftime("%d %B %Y"),
               "updated": now.isoformat(), "title": "VMSA-2026-9004: fake"}
    detail_html = """<html><head><title>VMSA</title></head><body>
<table><tr><td>Advisory ID:</td><td>VMSA-2026-9004</td></tr><tr><td>Synopsis:</td><td>Fake synopsis</td></tr>
<tr><td>Issue date:</td><td>2026-10-18</td></tr><tr><td>CVE(s)</td><td>CVE-2026-90401</td></tr></table>
<table><tr><th>VMware Product</th><th>Version</th><th>CVE</th><th>CVSSv3</th><th>Severity</th><th>Fixed Version</th><th>Workarounds</th></tr>
<tr><td>ESXi</td><td>8.0</td><td>CVE-2026-90401</td><td>8.1</td><td>Important</td><td>8.0U3x</td><td>None</td></tr></table></body></html>"""
    list_requests = []

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status: int, body: str, content_type: str = "text/html") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.startswith("/challenge"):
                self._send(403, "<html><head><title>Just a moment...</title></head><body></body></html>")
            elif self.path.startswith("/advisory"):
                self._send(200, detail_html)
            else:
                self._send(200, "<html><head><title>Security Advisories</title></head><body></body></html>")

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            list_requests.append(body)
            item = dict(summary, notificationUrl=f"http://127.0.0.1:{port}/advisory/90400")
            self._send(200, json.dumps({"success": True, "data": {"list": [item], "pageInfo": {"lastPage": 0}}}), "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        try:
            with vmware.BroadcomBrowser(page_url=f"{base}/challenge", list_url=f"{base}/api", challenge_wait_ms=1500, pause_ms=0):
                pass
            raised = None
        except vmware.VMwareBlockedError as exc:
            raised = exc
        check("browser: a challenge that doesn't clear is 'blocked'", raised is not None and "Just a moment" in str(raised), str(raised))

        with vmware.BroadcomBrowser(page_url=f"{base}/security-advisory", list_url=f"{base}/api", pause_ms=0) as browser:
            summaries = vmware.fetch_all_vmware_summaries(browser.fetch_summary_page)
            records = vmware.VMwareCollector(lookback_days=3)._collect(summaries, browser.fetch_html)
        check("browser: list through the page's API (VC segment), advisory page parsed",
              len(list_requests) == 1 and list_requests[0]["segment"] == "VC"
              and [r.advisory_id for r in records] == ["VMSA-2026-9004"]
              and records[0].cves == ["CVE-2026-90401"] and records[0].cvss == 8.1,
              f"{list_requests}, {[r.advisory_id for r in records]}")
    finally:
        server.shutdown()


def _fake_jwt(claims: dict) -> str:
    import base64

    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'HS256'})}.{part(claims)}.c2lnbmF0dXJl"


def _hpe_raw(doc_id: str, title: str, cves: str | None = None) -> dict:
    return {"kmdocid": doc_id, "kmdocfulltitle": title, "kmdoccveids": cves,
            "kmdoccvesecurity": ["High"], "hpescuniversaldate": 1792540800000, "kmdocversion": "2"}


def _hpe_document(release: str, updated: str, cve: str) -> str:
    return (f"<html><body><p>Release Date: {release}</p><p>Last Updated: {updated}</p>"
            f"<h2>VULNERABILITY SUMMARY</h2><p>Fake summary.</p>"
            f"<h2>SUPPORTED SOFTWARE VERSIONS</h2><p>HPE ProLiant DL380 Gen11 - Prior to v1.0</p>"
            f"<h2>BACKGROUND</h2><p>{cve}</p><p>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</p><p>9.8</p>"
            f"<h2>RESOLUTION</h2><p>Update.</p><h2>HISTORY</h2></body></html>")


def hpe_checks(check) -> None:
    import httpx

    from sqlalchemy import select

    import app.collectors.hpe as hpe
    from app.db.models import CollectorRun
    from app.db.session import SessionLocal
    from app.models.advisory import AdvisoryRecord
    from app.services.advisory_persistence import save_advisory_record
    from app.services.collector_runner import run_collector

    print("HPE token and search")
    token = _fake_jwt({"organization": "hewlettpackardtest1", "searchHub": hpe.SEARCH_HUB})
    search_url = "https://hewlettpackardtest1.org.coveo.com/rest/search/v2?organizationId=hewlettpackardtest1"
    check("search URL from the token's organization", hpe.coveo_search_url(token) == search_url,
          hpe.coveo_search_url(token))
    for bad in (_fake_jwt({"searchHub": "x"}), "not-a-jwt", _fake_jwt({"organization": "evil.example/x"})):
        try:
            hpe.coveo_search_url(bad)
            refused = False
        except ValueError:
            refused = True
        check(f"token refused: {bad[:20]}...", refused)

    def token_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/km/api/generateCoveoSearchToken":
            ok = request.url.params.get("searchHub") == hpe.SEARCH_HUB
            return httpx.Response(200 if ok else 400, json={"token": token})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(token_handler)) as client:
        access = hpe.HPECollector._fetch_search_access(client)
    check("token from the token endpoint", access == (f"Bearer {token}", search_url), str(access))

    browser_calls = []
    original_browser = hpe.HPECollector._fetch_token_browser

    def fake_browser():
        browser_calls.append(1)
        return "Bearer from-browser", search_url

    down = httpx.MockTransport(lambda request: httpx.Response(503))
    try:
        hpe.HPECollector._fetch_token_browser = staticmethod(fake_browser)
        with httpx.Client(transport=down) as client:
            access = hpe.HPECollector._fetch_search_access(client)
        check("token endpoint down: browser used", access[0] == "Bearer from-browser" and browser_calls == [1])

        def browser_down():
            raise TimeoutError('Timeout 60000ms exceeded while waiting for event "request"')

        hpe.HPECollector._fetch_token_browser = staticmethod(browser_down)
        with httpx.Client(transport=down) as client:
            try:
                hpe.HPECollector._fetch_search_access(client)
                error = ""
            except RuntimeError as exc:
                error = str(exc)
        check("both down: one error naming both", "token endpoint: " in error and "browser: Timeout" in error, error)
    finally:
        hpe.HPECollector._fetch_token_browser = original_browser

    def search_site(library: int, window: list[dict], *, drop_after: int | None = None, no_total=False):
        requests = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            requests.append(body)
            if no_total:
                return httpx.Response(200, json={"results": []})
            if "@hpescuniversaldate" not in body["aq"]:
                return httpx.Response(200, json={"totalCount": library, "results": []})
            first, count = body["firstResult"], body["numberOfResults"]
            page = window[first:first + count]
            if drop_after is not None and first >= drop_after:
                page = []
            return httpx.Response(200, json={"totalCount": len(window), "results": [{"raw": r} for r in page]})

        return handler, requests

    cutoff = datetime(2026, 10, 20, tzinfo=timezone.utc)
    window = [_hpe_raw(f"hpesbhf9{n:04d}en_us", f"HPESBHF9{n:04d} rev.1 - Fake") for n in range(250)]
    handler, requests = search_site(2700, window)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        library_size, results = hpe.HPECollector._search(client, "Bearer t", search_url, cutoff)
    check("search paged to the end (3 pages + library count)", library_size == 2700
          and len(results) == 250 and len(requests) == 4
          and requests[1]["searchHub"] == hpe.SEARCH_HUB and "cv66000018" in requests[1]["aq"]
          and "@hpescuniversaldate>=2026/10/20" in requests[1]["aq"], f"{len(results)}, {len(requests)}")

    for label, site in (
        ("library too small: error", search_site(0, [])[0]),
        ("first run: 999 bulletins is too small", search_site(999, [])[0]),
        ("no totalCount: error", search_site(2700, [], no_total=True)[0]),
        ("paging stops early: error", search_site(2700, window, drop_after=100)[0]),
    ):
        with httpx.Client(transport=httpx.MockTransport(site)) as client:
            try:
                hpe.HPECollector._search(client, "Bearer t", search_url, cutoff)
                error = None
            except ValueError as exc:
                error = exc
        check(label, error is not None)

    check("minimum: 1,000 without a previous count", hpe.min_library_size(None) == 1000)
    check("minimum: half the previous count", hpe.min_library_size(2700) == 1350
          and hpe.min_library_size(2701) == 1351, str(hpe.min_library_size(2701)))
    for size, ok in ((1349, False), (1350, True)):
        with httpx.Client(transport=httpx.MockTransport(search_site(size, [])[0])) as client:
            try:
                hpe.HPECollector._search(client, "Bearer t", search_url, cutoff, hpe.min_library_size(2700))
                passed = True
            except ValueError:
                passed = False
        check(f"previous 2,700: {size} {'accepted' if ok else 'refused'}", passed is ok)

    print("HPE fetch: re-dated old bulletins")
    known_old = AdvisoryRecord(
        vendor="HPE", advisory_id="HPESBHF90002", title="Known old", cves=["CVE-2019-90002"],
        published_at=datetime(2019, 5, 1, tzinfo=timezone.utc), source_url="https://example.com/h2",
        source_type="api", collected_at=datetime.now(timezone.utc))
    with SessionLocal() as db:
        save_advisory_record(db, known_old)
        db.commit()

    found = [
        _hpe_raw("sd00001284en_us||GUID-1.html", " Apache Struts 2 Vulnerability - (CVE-2017-9805)"),
        _hpe_raw("hpesbhf90001en_us", "HPESBHF90001 rev.4 - Old re-dated bulletin"),
        _hpe_raw("hpesbhf90002en_us", "HPESBHF90002 rev.3 - Known old bulletin"),
        _hpe_raw("hpesbhf90003en_us", "HPESBHF90003 rev.1 - New bulletin"),
    ]
    # Relative to today: the collector's window (lookback_days=3) and its
    # "old" line (OLD_BULLETIN_DAYS before the window) move with the real
    # date, so a fixed "new" date (it was 2026-10-21) turns old by itself.
    today = datetime.now(timezone.utc).date().isoformat()
    documents = {
        "hpesbhf90001en_us": _hpe_document("2019-03-01", today, "CVE-2019-90001"),
        "hpesbhf90002en_us": _hpe_document("2019-05-01", today, "CVE-2019-90002"),
        "hpesbhf90003en_us": _hpe_document(today, today, "CVE-2026-90003"),
    }
    search, _ = search_site(2700, found)
    document_requests = []

    def site(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/km/api/generateCoveoSearchToken":
            return token_handler(request)
        if request.url.path.startswith("/hpesc/public/api/document/"):
            doc_id = request.url.path.rsplit("/", 1)[-1]
            document_requests.append(doc_id)
            return httpx.Response(200, text=documents[doc_id]) if doc_id in documents else httpx.Response(404)
        return search(request)

    original_client = hpe.HPECollector._client
    try:
        hpe.HPECollector._client = staticmethod(
            lambda: httpx.Client(transport=httpx.MockTransport(site)))
        collector = hpe.HPECollector(lookback_days=3)
        records = collector.fetch()
        ids = [r.advisory_id for r in records]
        check("compendium page: no document request", not any(d.startswith("sd") for d in document_requests),
              str(document_requests))
        check("old re-dated bulletin not saved yet: skipped", collector.skipped_old == ["HPESBHF90001"]
              and "HPESBHF90001" not in ids, f"{collector.skipped_old}, {ids}")
        check("known old bulletin and new bulletin kept", ids == ["HPESBHF90002", "HPESBHF90003"], str(ids))
        check("no issues", collector.issues == [], str(collector.issues))

        # Library size from the last successful run (dev DB: none yet).
        check("no previous count: fixed minimum", hpe.HPECollector._last_library_size() is None)
        hpe.HPECollector._client = staticmethod(
            lambda: httpx.Client(transport=httpx.MockTransport(site)))
        result = run_collector(hpe.HPECollector(lookback_days=3))
        with SessionLocal() as db:
            saved_total = db.scalar(select(CollectorRun.source_total).order_by(CollectorRun.id.desc()).limit(1))
        check("successful run records the library size", result.status == "success" and saved_total == 2700,
              f"{result.status} {saved_total}")
        with SessionLocal() as db:
            db.add(CollectorRun(vendor="HPE", status="partial", source_total=9000,
                                started_at=datetime.now(timezone.utc), finished_at=datetime.now(timezone.utc)))
            db.commit()
        check("a partial run's count is ignored", hpe.HPECollector._last_library_size() == 2700,
              str(hpe.HPECollector._last_library_size()))

        shrunk, _ = search_site(1200, found)

        def shrunk_site(request: httpx.Request) -> httpx.Response:
            if "coveo.com" in request.url.host:
                return shrunk(request)
            return site(request)

        hpe.HPECollector._client = staticmethod(
            lambda: httpx.Client(transport=httpx.MockTransport(shrunk_site)))
        collector = hpe.HPECollector(lookback_days=3)
        records = collector.fetch()
        check("library down from 2,700 to 1,200: search failed, nothing returned",
              records == [] and len(collector.issues) == 1 and "only 1200 bulletins" in collector.issues[0].message
              and "at least 1350" in collector.issues[0].message,
              str(collector.issues))

        hpe.HPECollector._client = staticmethod(
            lambda: httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(503))))
        hpe.HPECollector._fetch_token_browser = staticmethod(lambda: (_ for _ in ()).throw(TimeoutError("timeout")))
        result = run_collector(hpe.HPECollector(lookback_days=3))
        check("failed search: partial, nothing fetched, not success",
              result.status == "partial" and result.fetched_count == 0 and result.issue_count == 1,
              f"{result.status} {result.fetched_count} {result.issue_count}")
    finally:
        hpe.HPECollector._client = original_client
        hpe.HPECollector._fetch_token_browser = original_browser


def test_collector_reliability() -> None:
    # Separate process: each run needs its own temporary database, and the
    # app's engine is created once, on first import.
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
