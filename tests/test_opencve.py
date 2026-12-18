"""
OpenCVE list pages (app/collectors/opencve.py) for Ivanti, Rubrik, Ruckus
and Trend Micro. OpenCVE switched its list from a <table> to cards on
13.11.2026; every collector found 0 rows and failed with "OpenCVE (vendor
x) listed nothing" (09:30 / 09:35 UTC).

- parser: the real card page (fixture, list part of
  app.opencve.io/cve/?vendor=rubrik on 13.11.2026) and the old table
- each collector's list step gets the rows from a card page (fake HTTP)
- products: only the collector's own vendor (the card names all)
- a page with neither layout: still an issue ("listed nothing"), never a
  silent success

No network.

    .venv/bin/python tests/test_opencve.py
"""

import os
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]
CARDS = (REPO / "tests/fixtures/opencve/rubrik_cards.html").read_text()
OLD_TABLE = """<table><tr><th>CVE</th></tr>
<tr><td><a href="/cve/CVE-2025-90001">CVE-2025-90001</a></td><td>Trendmicro</td>
<td>2Apex One,Apexone Saas</td><td>2025-06-02</td><td>7.8 High</td></tr>
<tr><td class="col-md-12">Fake description.</td></tr></table>"""


def card(cve_id: str, vendor: str, products: list[str], cvss: str = "CVSS 3.1 · 8.8 High",
         updated: str = "Nov 12, 2026") -> str:
    tags = "".join(f'<a class="opencve-project-tag" href="/cve/?vendor={vendor}&amp;product=x">{p}</a>'
                   for p in products)
    return (f'<article class="box opencve-cve-card"><a href="/cve/{cve_id}" class="opencve-cve-card-id">'
            f'{cve_id}</a><p class="opencve-cve-card-description">Fake {cve_id}.</p>'
            f'<span class="opencve-detail-badge opencve-detail-badge-cvss">{cvss}</span>'
            f'<a class="opencve-project-tag" href="/cve/?vendor=linux&amp;product=linux_kernel">Linux Kernel</a>'
            f'{tags}<footer><span class="opencve-cve-card-updated">Updated {updated}</span></footer></article>')


def main() -> int:
    os.environ["DATABASE_URL"] = f"sqlite:///{temp_dir('opencve-') / 'test.db'}"
    sys.path.insert(0, str(REPO))

    import httpx

    from app.collectors import ivanti, rubrik, ruckus, trendmicro
    from app.collectors.opencve import parse_list_page

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    print("Parser")
    rows = parse_list_page(CARDS)
    check("real card page: 4 Rubrik CVEs", [r.cve_id for r in rows] == [
        "CVE-2022-30984", "CVE-2020-9478", "CVE-2018-5761", "CVE-2024-36068"], str([r.cve_id for r in rows]))
    first = rows[0]
    check("CVSS 7.8 High, updated 2024-11-21, link",
          (first.cvss, first.severity, first.updated.date().isoformat(), first.url)
          == (7.8, "High", "2024-11-21", "https://app.opencve.io/cve/CVE-2022-30984"), str(first))
    check("products of one vendor (Rubrik: Cdm, not Linux Kernel / Unix)",
          first.products("rubrik") == ["Cdm"] and "Linux Kernel" in first.products(), str(first.products_by_vendor))
    check("description", first.description.startswith("A buffer overflow vulnerability"))
    old = parse_list_page(OLD_TABLE)
    check("old table still read", [(r.cve_id, r.cvss, r.severity, r.products_text("trendmicro"), r.description)
                                   for r in old] == [("CVE-2025-90001", 7.8, "High", "Apex One, Apexone Saas",
                                                      "Fake description.")], str(old))
    check("neither layout: no rows", parse_list_page("<html><p>Nothing here</p></html>") == [])

    def page_answers(pages: dict[str, str]):
        """A fake OpenCVE: (vendor, page) -> HTML; anything else 404."""
        def handler(request: httpx.Request) -> httpx.Response:
            key = f"{request.url.params.get('vendor')}:{request.url.params.get('page')}"
            if "/cve/CVE-" in request.url.path:
                return httpx.Response(404)
            return httpx.Response(200, text=pages[key]) if key in pages else httpx.Response(404)
        return handler

    def fake_get(handler):
        client = httpx.Client(transport=httpx.MockTransport(handler))
        return lambda url, **kw: client.get(url, **{k: v for k, v in kw.items() if k == "params"})

    print("Rubrik / Ivanti list step")
    real_rubrik, real_ivanti = rubrik.httpx.get, ivanti.httpx.get
    try:
        rubrik.httpx.get = fake_get(page_answers({"rubrik:1": CARDS}))
        got = rubrik.RubrikCollector()._scrape_opencve_page(1)
        check("Rubrik: 4 rows, own products only",
              len(got) == 4 and got[0]["product_raw"] == "Cdm" and got[0]["cvss"] == 7.8, str(got[:1]))
        check("Rubrik: past the last page -> []", rubrik.RubrikCollector()._scrape_opencve_page(2) == [])
        rubrik.httpx.get = fake_get(page_answers({"rubrik:1": "<html><p>new layout</p></html>"}))
        collector = rubrik.RubrikCollector(lookback_days=2)
        collector.fetch()
        check("Rubrik: unreadable page 1 is still an issue",
              any("OpenCVE (vendor rubrik) listed nothing" in i.message for i in collector.issues),
              str(collector.issues))
        ivanti.httpx.get = fake_get(page_answers({"ivanti:1": card("CVE-2026-90101", "ivanti", ["Connect Secure"])}))
        check("Ivanti: IDs from the cards",
              ivanti.IvantiCollector()._discover_cve_ids(1) == ["CVE-2026-90101"])
    finally:
        rubrik.httpx.get, ivanti.httpx.get = real_rubrik, real_ivanti

    print("Trend Micro / Ruckus list step")
    trendmicro.time.sleep = lambda s: None
    tm = trendmicro.TrendMicroCollector(lookback_days=30)
    client = httpx.Client(transport=httpx.MockTransport(page_answers(
        {"trendmicro:1": card("CVE-2026-90201", "trendmicro", ["Apex One"])})))
    got = tm._discover_candidates(client)
    check("Trend Micro: candidate with products, CVSS, description, date",
          [(c["cve_id"], c["raw_products"], c["raw_cvss"], c["desc_text"], c["list_date"].date().isoformat())
           for c in got] == [("CVE-2026-90201", "Apex One", "8.8 High", "Fake CVE-2026-90201.", "2026-11-12")],
          str(got))
    tm = trendmicro.TrendMicroCollector(lookback_days=30)
    tm._discover_candidates(httpx.Client(transport=httpx.MockTransport(
        page_answers({"trendmicro:1": "<html></html>"}))))
    check("Trend Micro: unreadable page 1 is an issue",
          any("OpenCVE (vendor trendmicro) listed nothing" in i.message for i in tm.issues), str(tm.issues))

    from datetime import datetime, timezone
    rk = ruckus.RuckusCollector(since=datetime(2026, 1, 1, tzinfo=timezone.utc))
    rk._get = lambda client, url, params=None, interval=0: client.get(url, params=params)
    pages = {
        "ruckuswireless:1": card("CVE-2026-90301", "ruckuswireless", ["Smartzone"]),
        "ruckus:1": card("CVE-2026-90302", "ruckus", ["Unleashed"], updated="Jan 02, 2025"),
        "commscope:1": card("CVE-2026-90303", "commscope", ["Ruckus Iot Controller"])
        + card("CVE-2026-90304", "commscope", ["Arris Modem"]),
    }
    got = {c["cve_id"]: c for c in rk._discover_opencve_candidates(
        httpx.Client(transport=httpx.MockTransport(page_answers(pages))))}
    check("Ruckus: in-window CVEs of the three tags; CommScope non-RUCKUS left out; old one skipped",
          sorted(got) == ["CVE-2026-90301", "CVE-2026-90303"], str(sorted(got)))
    check("Ruckus: products of the tag, CVSS text", got.get("CVE-2026-90301", {}).get("raw_products") == "Smartzone"
          and got["CVE-2026-90301"]["raw_cvss"] == "8.8 High", str(got.get("CVE-2026-90301")))
    rk = ruckus.RuckusCollector(since=datetime(2026, 1, 1, tzinfo=timezone.utc))
    rk._get = lambda client, url, params=None, interval=0: client.get(url, params=params)
    rk._discover_opencve_candidates(httpx.Client(transport=httpx.MockTransport(
        page_answers({f"{v}:1": "<html></html>" for v in ruckus.OPENCVE_VENDORS}))))
    check("Ruckus: all tags unreadable is an issue",
          any("listed nothing" in i.message for i in rk.issues), str(rk.issues))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
