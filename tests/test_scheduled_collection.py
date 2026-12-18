"""
Scheduled collection (app/scripts/collect.py, collect_vendor.py,
app/services/scheduled_collection.py), without touching the network or a
real database: fake vendors, a throwaway SQLite database.

- every vendor is in exactly one lane, NVD/OpenCVE vendors all in one;
  every real collector can be built with its kind of window
- vendors in a lane never overlap; lanes do run side by side
- a failing vendor doesn't stop the others; a hanging one is killed
  (with its child processes) and counted as failed; the run exits 1
- a second run while one holds the lock skips (exit 0)
- --product-sync daily: only the first run of the (Europe/Rome) day
- catch-up start: last *successful* run minus the margin, else 2026-01-01
- collect_vendor exit codes: 0 success/partial, 1 raised,
  2 partial with nothing fetched, 3 product sync failed, 4 incomplete
- Ubuntu: a page that fails is retried at its offset; one that never
  works marks the run incomplete

    .venv/bin/python tests/test_scheduled_collection.py
"""

import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
TMP = temp_dir("collect-test-")
DB_PATH = TMP / "test.db"

# Before anything imports the engine.
os.environ["DATABASE_URL"] = f"sqlite:///{DB_PATH}"
sys.path.insert(0, str(REPO))
os.chdir(REPO)

FAILS = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global FAILS
    print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        FAILS += 1


# Fake collectors for collect_vendor, loaded as "__main__:<name>".
from app.collectors.base import BaseCollector  # noqa: E402


class FakeOk(BaseCollector):
    vendor = "Fake OK"

    def __init__(self, *, lookback_days=None):
        super().__init__()
        self.lookback_days = lookback_days

    def fetch(self):
        return []


class FakeAllFailed(FakeOk):
    vendor = "Fake All Failed"

    def fetch(self):
        self.add_issue(item_id="x", message="couldn't parse")
        return []


class FakeRaises(FakeOk):
    vendor = "Fake Raises"

    def fetch(self):
        raise RuntimeError("site down")


class FakeIncomplete(FakeOk):
    vendor = "Fake Incomplete"

    def fetch(self):
        # No issue added: with nothing fetched that would be exit 2,
        # which takes precedence (and also fails the window).
        self.incomplete = True
        return []


def check_ubuntu_paging() -> None:
    """The Ubuntu collector against a fake CVE API (1100 CVEs, real item
    shape from tests/fixtures/ubuntu/): a page that 504s a few times is
    retried at the same offset and nothing is lost; a page that never
    works marks the run incomplete."""
    import copy
    import json

    import httpx

    from app.collectors import ubuntu

    template = json.loads((REPO / "tests/fixtures/ubuntu/cve_api_item.json").read_text())
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    all_cves = []
    for i in range(1100):  # newest first, all within the last day
        cve = copy.deepcopy(template)
        cve["id"] = f"CVE-2026-{90000 + i}"
        cve["published"] = (now - timedelta(seconds=30 * i)).isoformat()
        all_cves.append(cve)

    def fake_api(failures_at_1000: int):
        calls = []

        def get(url, params=None, **kwargs):
            offset, limit = params["offset"], params["limit"]
            calls.append(offset)
            request = httpx.Request("GET", url)
            if offset == 1000 and calls.count(1000) <= failures_at_1000:
                response = httpx.Response(504, request=request)
            else:
                response = httpx.Response(
                    200, request=request,
                    json={"cves": all_cves[offset:offset + limit], "offset": offset,
                          "limit": limit, "total_results": len(all_cves)})
            return response

        return get, calls

    waits = []
    real_get, real_sleep = ubuntu.httpx.get, ubuntu.time.sleep
    ubuntu.time.sleep = waits.append
    try:
        ubuntu.httpx.get, calls = fake_api(failures_at_1000=3)
        collector = ubuntu.UbuntuCollector(lookback_days=2)
        records = collector.fetch()
        check("3 x 504 at offset 1000: all 1100 CVEs collected", len(records) == 1100, str(len(records)))
        check("  ... retried at offset 1000, then went on", calls.count(1000) == 4 and calls[-1] == 1100)
        check("  ... complete, no issues", not collector.incomplete and not collector.issues,
              str(collector.issues))
        check("  ... growing waits", waits == [5.0, 10.0, 20.0], str(waits))

        waits.clear()
        ubuntu.httpx.get, calls = fake_api(failures_at_1000=10**6)
        collector = ubuntu.UbuntuCollector(lookback_days=2)
        records = collector.fetch()
        check("offset 1000 never works: keeps the first 1000", len(records) == 1000)
        check("  ... after PAGE_ATTEMPTS tries", calls.count(1000) == ubuntu.PAGE_ATTEMPTS)
        check("  ... marked incomplete, with an issue naming the offset",
              collector.incomplete and "offset 1000" in collector.issues[0].message)
        check("  ... about 4 minutes of waiting", 200 <= sum(waits) <= 300, str(sum(waits)))
    finally:
        ubuntu.httpx.get, ubuntu.time.sleep = real_get, real_sleep


def fake_sync_fails():
    raise RuntimeError("product page moved")


def fake_command(seconds: float, exit_code: int, marker: Path, spawn_child: bool = False):
    """A vendor process: records its start/end times, sleeps, exits."""
    code = (
        "import sys, time, subprocess\n"
        f"m = open({str(marker)!r}, 'a'); m.write(f'start {{time.monotonic()}}\\n'); m.flush()\n"
        + (f"c = subprocess.Popen(['sleep', '60']); open({str(marker)!r} + '.child', 'w').write(str(c.pid))\n"
           if spawn_child else "")
        + "print('fetching'); print('WARNING: one item skipped')\n"
        f"time.sleep({seconds})\n"
        f"m.write(f'end {{time.monotonic()}}\\n')\n"
        f"sys.exit({exit_code})\n"
    )
    return [sys.executable, "-c", code]


def times(marker: Path) -> tuple[float, float | None]:
    start = end = None
    for line in marker.read_text().split("\n"):
        if line.startswith("start"):
            start = float(line.split()[1])
        elif line.startswith("end"):
            end = float(line.split()[1])
    return start, end


def main() -> int:
    from app.db.base import Base
    from app.db.models import CollectorRun
    from app.db.session import SessionLocal, engine
    from app.scripts import collect, collect_vendor
    from app.services import scheduled_collection as sc

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(DB_PATH):
        print(f"Refusing to run: engine points at {engine.url!r}")
        return 2
    Base.metadata.create_all(engine)

    print("1. Registry and lanes")
    sc.check_lanes()
    check("real lanes are valid", True)
    for bad, label in (
        ((("a", tuple(sc.JOBS)[:-1]),), "a missing vendor is refused"),
        ((("a", ("ivanti",)), ("b", tuple(s for s in sc.JOBS if s != "ivanti"))),
         "NVD/OpenCVE vendors split over two lanes is refused"),
    ):
        try:
            sc.check_lanes(bad)
            check(label, False)
        except ValueError:
            check(label, True)

    since = datetime.now(timezone.utc) - timedelta(days=2)
    built = {}
    for slug, job in sc.JOBS.items():
        try:
            built[slug] = job.build_collector(since)
        except Exception as exc:
            check(f"{slug} collector builds", False, repr(exc))
    check("every collector builds with its window", len(built) == len(sc.JOBS))
    check("lookback collectors get 2 days",
          all(c.lookback_days == 2 for s, c in built.items() if sc.JOBS[s].window == "lookback"))
    check("since collectors get the start date",
          all(c.since == since for s, c in built.items() if sc.JOBS[s].window == "since"))
    check("Trend Micro keeps its full range", built["trendmicro"].lookback_days == 365)
    check("Veeam keeps its full range", built["veeam"].lookback_days is None)
    check("vendor names are distinct",
          len({c.vendor for c in built.values()}) == len(built))
    check("product sync functions import",
          all(sc._load(j.product_sync) for j in sc.JOBS.values() if j.product_sync))
    now = datetime(2026, 10, 6, 12, tzinfo=timezone.utc)
    check("lookback rounds up", sc.lookback_days_for(now - timedelta(days=2, hours=1), now=now) == 3)
    check("lookback is at least 1", sc.lookback_days_for(now, now=now) == 1)
    check("lookback ignores a few minutes' delay",
          sc.lookback_days_for(now - timedelta(days=2, minutes=5), now=now) == 2)

    print("2. Lanes: order, isolation, timeouts")
    m = {name: TMP / f"{name}.marker" for name in ("a1", "a2", "b1", "b2", "hang")}
    lanes = (("limited", ("a1", "a2")), ("other", ("b1", "hang", "b2")))
    commands = {
        "a1": fake_command(1.0, 0, m["a1"]),
        "a2": fake_command(1.0, 0, m["a2"]),
        "b1": fake_command(0.2, 1, m["b1"]),  # fails
        "hang": fake_command(30, 0, m["hang"], spawn_child=True),
        "b2": fake_command(0.2, 0, m["b2"]),
    }
    started = time.monotonic()
    results = {r.slug: r for r in collect.run_lanes(lanes, commands, timeout=2)}
    took = time.monotonic() - started
    a1, a2 = times(m["a1"]), times(m["a2"])
    check("same lane: one after another", a1[1] is not None and a2[0] >= a1[1])
    check("lanes run side by side", times(m["b1"])[0] < a1[1])
    check("failed vendor reported", results["b1"].exit_code == 1 and not results["b1"].ok)
    check("vendor after a failure and a hang still ran", results["b2"].ok)
    check("hanging vendor killed and failed",
          results["hang"].exit_code is None and times(m["hang"])[1] is None)
    child = int(Path(str(m["hang"]) + ".child").read_text())
    time.sleep(0.3)
    try:
        os.kill(child, 0)
        alive = Path(f"/proc/{child}/stat").read_text().split()[2] != "Z"
    except ProcessLookupError:
        alive = False
    check("hanging vendor's child process killed too", not alive)
    check("timeout bounded the run", took < 10, f"{took:.1f}s")

    print("3. Whole run: exit codes, lock, daily product sync")
    state = TMP / "state"
    seen = []

    def fake_vendor_command(slug, since, product_sync, fail=()):
        seen.append((slug, product_sync))
        return fake_command(0, 1 if slug in fail else 0, TMP / f"run-{slug}.marker")

    collect.vendor_command = fake_vendor_command
    rc = collect.main(["--since-days", "2", "--vendor", "cisco", "--vendor", "ivanti",
                       "--product-sync", "daily", "--state-dir", str(state)])
    check("all ok -> exit 0", rc == 0)
    check("first run of the day syncs products", seen and all(p for _, p in seen))
    seen.clear()
    collect.main(["--since-days", "2", "--vendor", "cisco",
                  "--product-sync", "daily", "--state-dir", str(state)])
    check("second run of the day doesn't", seen == [("cisco", False)])
    (state / "product-sync.date").write_text("2000-01-01\n")
    seen.clear()
    collect.main(["--since-days", "2", "--vendor", "cisco",
                  "--product-sync", "daily", "--state-dir", str(state)])
    check("next day syncs again", seen == [("cisco", True)])

    collect.vendor_command = lambda s, d, p: fake_vendor_command(s, d, p, fail={"cisco"})
    rc = collect.main(["--since-days", "2", "--vendor", "cisco", "--vendor", "qnap",
                       "--state-dir", str(state)])
    check("one vendor failing -> exit 1", rc == 1)

    held = collect.acquire_lock(state)
    seen.clear()
    rc = collect.main(["--since-days", "2", "--vendor", "cisco", "--state-dir", str(state)])
    check("overlapping run skips with exit 0", rc == 0 and seen == [])
    held.close()

    print("4. Catch-up start dates")
    t0 = (datetime.now(timezone.utc) - timedelta(days=50)).replace(microsecond=0)  # inside the 365-day floor
    with SessionLocal() as db:
        for vendor, status, start in (
            ("Cisco", "success", t0),
            ("Cisco", "success", t0 + timedelta(days=5)),
            ("Cisco", "failed", t0 + timedelta(days=9)),  # ignored: not successful
            ("QNAP", "partial", t0),  # never succeeded
        ):
            db.add(CollectorRun(vendor=vendor, status=status, fetched_count=0, saved_count=0,
                                started_at=start, finished_at=start + timedelta(minutes=1)))
        db.commit()
        starts = sc.catch_up_starts(
            db, {s: sc.JOBS[s] for s in ("cisco", "qnap", "hpe")}, margin_days=3)
    check("last success minus margin", starts["cisco"] == t0 + timedelta(days=2), str(starts["cisco"]))
    year_ago = datetime.now(timezone.utc) - timedelta(days=365)
    near = lambda start: abs(start - year_ago) < timedelta(minutes=5)
    check("partial-only vendor from 365 days ago (rolling)", near(starts["qnap"]), str(starts["qnap"]))
    check("never-run vendor from 365 days ago (rolling)", near(starts["hpe"]), str(starts["hpe"]))

    print("5. collect_vendor exit codes")

    def run_worker(collector, product_sync=None, extra=()):
        sc.JOBS["fake"] = sc.VendorJob("fake", f"__main__:{collector}", "lookback", product_sync)
        sys.argv = ["collect_vendor", "fake", "--since", "2026-10-04", *extra]
        try:
            return collect_vendor.main()
        except Exception:
            return 1  # what the interpreter exits with on an uncaught exception
        finally:
            del sc.JOBS["fake"]

    check("success -> 0", run_worker("FakeOk") == 0)
    check("raised -> 1", run_worker("FakeRaises") == 1)
    check("partial, nothing fetched -> 2", run_worker("FakeAllFailed") == 2)
    check("product sync failed -> 3",
          run_worker("FakeOk", "__main__:fake_sync_fails", ["--product-sync"]) == 3)
    check("product sync skipped without --product-sync",
          run_worker("FakeOk", "__main__:fake_sync_fails") == 0)
    with SessionLocal() as db:
        recorded = {r.vendor: r.status for r in db.query(CollectorRun).filter(
            CollectorRun.vendor.like("Fake%"))}
    check("runs recorded in collector_runs",
          recorded == {"Fake OK": "success", "Fake Raises": "failed", "Fake All Failed": "partial"},
          str(recorded))

    print("6. Ubuntu: a failing page is retried at its offset")
    check("incomplete collector -> 4", run_worker("FakeIncomplete") == 4)
    check_ubuntu_paging()

    print()
    print("All passed" if FAILS == 0 else f"{FAILS} FAILED")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
