"""
QNAP: products from the detail page's product table.

QSA-26-21 (13.11.2026, OpenSSH "SSHhole", QNAP rating "Not Affected") was
saved partial with "No affected QNAP product found": the page has no
"Affected products" line, only a "Product | Severity" table where every
row says "Not affected".
- that table gives the products, status not_affected, versions in
  not_affected_versions (fixture: the real page, trimmed)
- "Affected product | Status | Fixed version" tables (QSA-26-18/-19):
  "Resolved" rows are affected; unknown names kept (as since QSA-26-19)
- the "Affected products" line still wins when the page has one
- a page with neither (and no CVE attachments) is still an issue
- QNAP's "Not Affected" rating: stored as the vendor's word "Not affected"
  and shown "QNAP: Not affected"; the severity stays the band of the score
  (one rule); with CVSS N/A it's "None", never "Not affected"; the
  severity-rule recompute keeps the word
- "Notes Station 3 3.9.14 and earlier and earlier" -> "3.9.14 and earlier"

No network: fake HTTP.

    .venv/bin/python tests/test_qnap_product_table.py
"""

import sys
from pathlib import Path

import httpx
from bs4 import BeautifulSoup

REPO = Path(__file__).resolve().parents[1]
QSA_26_21 = (REPO / "tests/fixtures/qnap/qsa-26-21.html").read_text()

RESOLVED_TABLE = """<html><body><div>Release date : October 22, 2026
CVE identifier : CVE-2026-90001 Severity Critical</div>
<table><tr><td>Affected product</td><td>Status</td><td>Fixed version</td></tr>
<tr><td>QTS 5.2.11 and earlier</td><td>Resolved</td><td>QTS 5.2.11.3661 build 20261023</td></tr>
<tr><td>QNE (ADRA) 1.0.7 and earlier</td><td>Resolved</td><td>QNE (ADRA) 1.0.7.q327</td></tr>
</table></body></html>"""

WITH_LINE = """<html><body><div>Release date : October 22, 2026
Affected products : QuTS hero h5.3.x
Severity Critical</div>
<table><tr><td>Product</td><td>Severity</td></tr>
<tr><td>QTS 5.2.x</td><td>Not affected</td></tr></table></body></html>"""

NOTHING = """<html><body><div>Release date : October 22, 2026
Severity Critical</div><p>Nothing about products.</p></body></html>"""


def main() -> int:
    sys.path.insert(0, str(REPO))
    from types import SimpleNamespace

    from app.api.advisories import _vendor_severity
    from app.collectors.cvss import apply_severity_rule
    from app.collectors.qnap import QnapCollector, parse_affected_products, parse_product_table
    from app.scripts.severity_rule_recompute import stored_vendor_word
    from app.services.advisory_tracking import effective_severity

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def table(html: str):
        return [(p.name, p.status, p.affected_versions, p.not_affected_versions)
                for p in parse_product_table(BeautifulSoup(html, "html.parser"))]

    print("Parser")
    got = table(QSA_26_21)
    check("QSA-26-21: every product not affected, versions kept", got == [
        ("QTS", "not_affected", [], ["6.1.0", "5.2.11"]),
        ("QuTS Hero", "not_affected", [], ["h6.1.0", "h6.0.x", "h5.3.x", "h5.2.11"]),
        ("QuTS Cloud", "not_affected", [], ["c5.2.9"]),
    ], str(got))
    got = table(RESOLVED_TABLE)
    check("Resolved rows affected; unknown name kept", got == [
        ("QTS", "affected", ["5.2.11 and earlier"], []),
        ("QNE (ADRA)", "affected", ["1.0.7 and earlier"], []),
    ], str(got))
    got = table("<table><tr><td>Product</td><td>Severity</td></tr>"
                "<tr><td>QTS 5.2.x</td><td>Not affected</td></tr>"
                "<tr><td>QTS 5.1.x</td><td>High</td></tr>"
                "<tr><td>QuMagie 2.9</td><td>Under investigation</td></tr></table>")
    check("one affected row makes the product affected; investigation kept",
          got == [("QTS", "affected", ["5.1.x"], ["5.2.x"]),
                  ("QuMagie", "under_investigation", ["2.9"], [])], str(got))
    got = [(p.name, p.affected_versions) for p in parse_affected_products(
        "QTS 5.2.11 and earlier, Notes Station 3 3.9.14 and earlier and earlier, Notes Station 3.1.2")]
    check("Notes Station 3: the 3 is the name; doubled 'and earlier' once",
          got == [("QTS", ["5.2.11 and earlier"]), ("Notes Station 3", ["3.9.14 and earlier", "3.1.2"])], str(got))
    got = table("<table><tr><td>Affected Product</td><td>Fixed Version</td></tr>"
                "<tr><td>QTS 5.2.x</td><td>QTS 5.2.8</td></tr></table>")
    check("other tables (Affected Product | Fixed Version) ignored", got == [], str(got))

    print("Collector")

    def build(page: str, severity: str = "Not Affected"):
        def handler(request: httpx.Request) -> httpx.Response:
            if "/security-advisory/" in request.url.path:
                return httpx.Response(200, text=page)
            return httpx.Response(404)
        collector = QnapCollector()
        collector._fallbacks = []
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            record = collector._build_record(client, {
                "bulletin_id": "QSA-26-21", "cve_list": "CVE-2026-123158",
                "severity": severity, "publication_date": "2026-11-13",
                "last_update_date": "2026-11-13", "title": "SSHhole",
            })
        return record, [issue.message for issue in collector.issues]

    record, issues = build(QSA_26_21)
    check("QSA-26-21 saved with its products, no issue",
          [p.name for p in record.products] == ["QTS", "QuTS Hero", "QuTS Cloud"] and not issues,
          f"{[p.name for p in record.products]} {issues}")

    print("QNAP's \"Not Affected\" rating")

    def cvss_record(record, score):
        return record.model_copy(update={"cvss": score})

    record, _ = build(QSA_26_21)
    ruled = apply_severity_rule(cvss_record(record, 8.1))
    check("stored as the vendor's word; severity = band of the score",
          record.source_data["vendor_severity"] == "Not affected" and ruled.severity == "High",
          f"{record.source_data} {ruled.severity}")
    check("no score: no severity (not 'Not affected')",
          apply_severity_rule(cvss_record(record, None)).severity is None)
    critical, _ = build(QSA_26_21, "Critical")
    check("other ratings unchanged (Critical stays the word)",
          critical.source_data["vendor_severity"] == "Critical", str(critical.source_data))

    def advisory(word, cvss_na=False):
        return SimpleNamespace(vendor=SimpleNamespace(name="QNAP"), severity="High", cvss=8.1,
                               source_data={"vendor_severity": word},
                               tracking=SimpleNamespace(manual_severity=None, cvss_na=cvss_na,
                                                        cvss_override=None))
    check("shown 'QNAP: Not affected'", _vendor_severity(advisory("Not affected")) == "QNAP: Not affected")
    check("CVSS N/A: severity None, not the word",
          effective_severity(advisory("Not affected", cvss_na=True)) == "None")
    check("CVSS N/A with a real word still uses it",
          effective_severity(advisory("Critical", cvss_na=True)) == "Critical")
    check("severity-rule recompute keeps the word",
          stored_vendor_word("QNAP", {"vendor_severity": "Not affected"}, "High") == "Not affected")

    print("Collector, again")
    record, issues = build(WITH_LINE)
    check("the Affected products line still wins over the table",
          [(p.name, p.status) for p in record.products] == [("QuTS Hero", "affected")], str(record.products))
    record, issues = build(NOTHING)
    check("no line, no table, no attachment: still an issue",
          record.products == [] and issues == ["No affected QNAP product found"], str(issues))

    print(f"\n{'All passed' if not failures else f'{len(failures)} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
