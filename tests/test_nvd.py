"""
Shared NVD access (app/collectors/nvd.py), fake HTTP, no network.

- 503 / 5xx / 429 / 403 / timeouts retried after 10, 30, 60 s; NVD's
  Retry-After when longer (capped at 120 s); a 404 not retried
- every attempt failed: raises (the collectors keep it partial with a note)
- NVD_API_KEY: sent as the "apiKey" header, never in the URL or an error
  message; pause between requests 1 s with a key, 6.5 s without; blank =
  no key
- ManageEngine: the "revised CVEs" request 503 then 200 -> no issue; 503
  every time -> the issue (partial) as before
- VMware fallback: paged NVD through the shared helper, with the key
- Ivanti NVD fallback: after an NVD outage later CVEs don't wait again

    .venv/bin/python tests/test_nvd.py
"""

import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
KEY = "fake-nvd-key-0123456789"


def main() -> int:
    os.environ["DATABASE_URL"] = f"sqlite:///{temp_dir('nvd-') / 'test.db'}"
    os.environ.pop("NVD_API_KEY", None)
    sys.path.insert(0, str(REPO))

    import httpx

    from app.collectors import ivanti, manageengine, nvd, vmware

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    slept: list[float] = []
    real_sleep = time.sleep
    time.sleep = slept.append  # every sleep in the collectors, recorded
    seen: list[httpx.Request] = []
    real_client = nvd.new_client

    def answers(*responses):
        """NVD answers these in turn (the last one repeats)."""
        queue = list(responses)

        def handler(request):
            seen.append(request)
            item = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(item, Exception):
                raise item
            return item(request) if callable(item) else item
        nvd.new_client = lambda: httpx.Client(transport=httpx.MockTransport(handler))

    ok = httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    def reset():
        slept.clear()
        seen.clear()

    try:
        print("Retries")
        reset()
        answers(httpx.Response(503), httpx.Response(503), ok)
        response = nvd.nvd_get({"cveId": "CVE-2026-1"})
        check("503, 503, 200: answered after waits 10, 30", response.status_code == 200 and slept == [10.0, 30.0],
              str(slept))
        reset()
        answers(httpx.ReadTimeout("timed out"), httpx.Response(502), httpx.Response(429), ok)
        nvd.nvd_get({"cveId": "CVE-2026-1"})
        check("timeout, 502, 429, then 200: 4 attempts", len(seen) == 4 and slept == [10.0, 30.0, 60.0], str(slept))
        reset()
        answers(httpx.Response(503, headers={"Retry-After": "90"}), httpx.Response(403, headers={"Retry-After": "500"}), ok)
        nvd.nvd_get({"cveId": "CVE-2026-1"})
        check("Retry-After 90 used, 500 capped at 120", slept == [90.0, 120.0], str(slept))
        reset()
        answers(httpx.Response(503))
        try:
            nvd.nvd_get({"cveId": "CVE-2026-1"})
            raised = None
        except httpx.HTTPStatusError as exc:
            raised = exc
        check("503 every time: raises after 4 attempts",
              raised is not None and raised.response.status_code == 503 and len(seen) == 4, str(raised))
        check("... an outage (is_outage)", raised is not None and nvd.is_outage(raised))
        reset()
        answers(httpx.Response(404))
        try:
            nvd.nvd_get({"cveId": "CVE-2026-1"})
        except httpx.HTTPStatusError as exc:
            check("404: not retried, not an outage", len(seen) == 1 and not nvd.is_outage(exc), str(len(seen)))

        print("API key")
        reset()
        answers(ok)
        nvd.nvd_get({"cveId": "CVE-2026-1"})
        check("no key: no apiKey header, 6.5 s pause",
              "apikey" not in seen[0].headers and nvd.request_gap() == 6.5, str(dict(seen[0].headers)))
        os.environ["NVD_API_KEY"] = "   "
        check("blank key = no key", nvd.api_key() is None)
        os.environ["NVD_API_KEY"] = f" {KEY}\n"
        reset()
        answers(httpx.Response(503))
        try:
            nvd.nvd_get({"cveId": "CVE-2026-1"})
        except httpx.HTTPStatusError as exc:
            message = str(exc)
        check("key sent as apiKey header on every attempt",
              all(r.headers.get("apikey") == KEY for r in seen) and len(seen) == 4, str(len(seen)))
        check("key never in the URL", all(KEY not in str(r.url) for r in seen))
        check("key never in the error message", KEY not in message, message)
        check("with a key: 1 s pause", nvd.request_gap() == 1.0)

        print("ManageEngine: revised CVEs request")

        def me_run():
            collector = manageengine.ManageEngineCollector(lookback_days=2)

            def fake_list(cutoff):
                collector._listed_items = {}
                return {}, set()
            collector._fetch_advisories = fake_list
            collector._fetch_cveorg = lambda client, cve_id: {}
            collector._fetch_sgs_records = lambda client, cutoff: []
            collector.fetch()
            return collector

        reset()
        answers(httpx.Response(503), ok)
        collector = me_run()
        check("503 then 200: no issue (was partial)", not collector.issues, str(collector.issues))
        check("... key sent", all(r.headers.get("apikey") == KEY for r in seen))
        reset()
        answers(httpx.Response(503))
        collector = me_run()
        messages = [i.message for i in collector.issues]
        check("503 every time: still the issue (partial)",
              any("Failed to list revised ManageEngine CVEs from NVD" in m and "503" in m for m in messages),
              str(messages))
        check("... no key in the issue", all(KEY not in m for m in messages))

        print("VMware fallback")
        reset()
        cve = {"id": "CVE-2026-90001"}
        answers(httpx.Response(503), httpx.Response(200, json={"totalResults": 1, "vulnerabilities": [{"cve": cve}]}))
        now = datetime.now(timezone.utc)
        found = vmware.fetch_nvd_vmware_cves(now - timedelta(days=2), now, retry_waits=(0.0, 0.0))
        check("503 then the page; key sent",
              [c["id"] for c in found] == ["CVE-2026-90001"] and seen[-1].headers.get("apikey") == KEY, str(found))

        print("Ivanti NVD fallback")
        reset()
        answers(httpx.Response(503))
        collector = ivanti.IvantiCollector(lookback_days=2)
        errors = []
        for cve_id in ("CVE-2026-1", "CVE-2026-2", "CVE-2026-3"):
            try:
                collector._record_from_nvd(cve_id)
            except Exception as exc:
                errors.append(str(exc))
        check("NVD down: retried for the first CVE only (4 requests for 3 CVEs)",
              len(seen) == 4 and len(errors) == 3 and "unavailable this run" in errors[2], f"{len(seen)} {errors}")
    finally:
        time.sleep = real_sleep
        nvd.new_client = real_client
        os.environ.pop("NVD_API_KEY", None)

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
