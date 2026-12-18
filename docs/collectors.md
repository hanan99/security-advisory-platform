# Collectors

How each of the 16 active collectors gets its data, what it stores, how it scores, how much of
the source it reads, and how it fails. Written from the code (`app/collectors/`) on 2026-11-12,
with a live spot check against the vendors' own pages. Ubuntu (`ubuntu.py`) is not collected
since 2026-10-23 and is left out. Updated the same day for the reliability fixes (problems 1, 3,
8, 9 and 10 below) and the data fixes (problems 2, 4, 5 and 7): fixed.

Related: windows and catch-up in [architecture.md](architecture.md#how-collection-works),
VMware while Broadcom blocks it and
fixing a broken collector in [vendors-and-products.md](vendors-and-products.md).

## Common rules

**Windows.** Each scheduled window (07:30, 10:30, 13:30 Italian time) runs
`app.scripts.collect --since-days 2`. Each vendor is told its window in one of three ways
(`app/services/scheduled_collection.py`):

| Kind | Vendors | What the collector gets |
|---|---|---|
| `lookback` | Cisco, Citrix, Commvault, Fortinet, HPE, Ivanti, ManageEngine, Nutanix, Palo Alto, QNAP, Rubrik, VMware | `lookback_days` = whole days back to the start (2) |
| `since` | Microsoft, Ruckus | a start date-time (now − 2 days) |
| `full` | Trend Micro, Veeam (both the last 365 days, rolling) | nothing; its own default range |

A catch-up (`--catch-up --margin-days 3`) starts each vendor at its last `success` run minus 3
days, or 365 days back if it never succeeded (and never further back). A VMware success via CERT
alerts doesn't count. Without a window, every collector defaults to the last 365 days, rolling
(`base.default_window_start`), so nothing shrinks on 1 January.

**In the window.** Most collectors keep an item when its published **or** updated date is in the
window. Ivanti and ManageEngine: published (released), or the CNA revised the CVE record in the
window (`providerMetadata.dateUpdated`, not the record's own date, which moves with any CISA
edit). Trend Micro: published date only, per bulletin (a bulletin is in when any of its CVEs
is). Rubrik and Trend Micro's "updated" date is always the published date.

**What is new or updated.** Collectors don't decide this. `app/services/advisory_persistence.py`
looks up (vendor, advisory ID) and compares the saved advisory with the new record:
- no saved advisory: a `created` event;
- any field changed: an `updated` event. It is visible ("Updated") unless only `source_data`
  changed, the save fills in details pending (Fortinet), or the vendor didn't revise it
  (Fortinet `quiet_unless_revised`).

**Run status** (`app/services/collector_runner.py`, `app/scripts/collect_vendor.py`):

| Status | When | Exit code |
|---|---|---|
| failed | `fetch()` or saving raised | 1 |
| partial | the collector recorded an issue, or has details pending (Fortinet) | 0; **2** if nothing was fetched (unless `fallback_complete`); **4** if `incomplete` |
| success | no issue | 0 |

**No results is never success** for a source that always lists something (a vendor's whole
archive, OpenCVE's list for a vendor): `BaseCollector.require_items(count, source)` records an
issue ("… listed nothing (it never should)") when such a list comes back empty. Used by Cisco,
Commvault, Nutanix, Palo Alto, QNAP, Ruckus (bulletin list; OpenCVE when all three vendor tags
are empty), Veeam and the OpenCVE lists of Ivanti, Rubrik and Trend Micro. HPE (library-size
check), Citrix (empty discovery), VMware (empty Broadcom list, empty CERT feed), ManageEngine
(empty list) and Fortinet (feed failure raises) had their own checks already. Nothing filtered
out by the window is still `success`.

**OpenCVE list pages** (Ivanti, Rubrik, Ruckus, Trend Micro): one parser,
`app/collectors/opencve.py` `parse_list_page`. OpenCVE replaced its list `<table>` with cards
(`article.opencve-cve-card`: ID, description, CVSS badge "CVSS 3.1 · 7.8 High", vendor and
product tags, "Updated …") on 13.11.2026; every collector found 0 rows and failed with
"OpenCVE (vendor x) listed nothing" (09:30 / 09:35 UTC) -- the check did its job. The parser reads
the cards and still the old table. Products are taken per vendor tag (a card names every vendor's
products, e.g. Linux Kernel on a Rubrik CVE). Paging (20 per page, 404 past the end) and the CVE
detail pages (embedded NVD / cve.org JSON) didn't change. If OpenCVE changes again the empty-list
issue shows it; the fallback would be NVD by CNA (`sourceIdentifier`, as Ivanti / ManageEngine
already do), which doesn't cover CVEs other CNAs assign (Rubrik, Trend Micro via ZDI).

Lists that **can** be empty (no check): Microsoft's MSRC
query (only CVEs released or revised in the window), Ivanti's NVD query (CVEs published in the
window), HPE's search (last-updated in the window; guarded by the library size instead).

**Incomplete.** Cisco and Palo Alto set `incomplete` when paging stops before the window's end
(a page failing after its retries, Cisco's listing ending before its `totalCount`, Palo Alto's
60-page cap): exit 4, and the catch-up treats the window as not read.

**Retries.** `app/collectors/http_retry.py` (`get_with_retry`: 429 with Retry-After, 5xx,
dropped connections, timeouts). `BaseCollector.http_get` wraps it with waits of 5 / 15 / 45 s
(Retry-After up to 120 s when longer) and raises on the final error; used by Cisco, Citrix
(articles), Commvault, Nutanix (PDFs), Palo Alto and Veeam. Microsoft and Ruckus call it from
their own paced `_get` (10 / 20 / 40 / 80 s, Retry-After up to 300 s). Fortinet uses it
directly. Ivanti, ManageEngine, QNAP, Rubrik, Trend Micro, HPE and VMware keep their own loops
for their other sources (see each vendor below).

**NVD.** Every NVD API request (ManageEngine, Ivanti, Rubrik, VMware fallback) goes through
`app/collectors/nvd.py` (`nvd_get`, on `get_with_retry`): 403 / 429 (NVD's rate limiting), 5xx
(NVD's frequent 503 "Service Unavailable"), dropped connections and timeouts are retried after 10 /
30 / 60 s, or NVD's Retry-After up to 120 s when longer. If every attempt fails the caller's
handling is unchanged (issue → partial, or a fallback with a grey note). Optional API key:
`NVD_API_KEY` in the collectors' environment (production: `<config-dir>/collector.env`),
sent as NVD's `apiKey` header (never in a URL, so never in an error or a log); with it the pause
between NVD requests is 1 s instead of 6.5 s (NVD: 50 instead of 5 requests per 30 s). Trend
Micro and Ruckus don't call the NVD API (NVD's JSON embedded in OpenCVE pages).

**Grey notes.** `BaseCollector.add_note` adds to `info_message` (shown grey on System Health, not
a problem): used for a fallback that worked (QNAP: score from cve.org; Citrix: cve.org didn't
answer, Citrix's own severity still used; Ivanti / Rubrik: NVD or cve.org instead).
Ivanti's NVD fallback and Rubrik's NVD dates stop asking NVD for the rest of the run after an
outage (retries used up), so a down NVD costs the retries once, not per CVE.

**Severity rule** (one for every vendor, since 2026-11-13; problem 6). Advisory and per-CVE
severity = the CVSS band of the score we store (0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High,
9.0–10 Critical); no score or 0.0 → the vendor's word if any, else empty. Applied in one place,
`save_advisory_record` (`cvss.apply_severity_rule`). The vendor's own word is kept in
`source_data.vendor_severity` (Cisco SIR, Citrix, Commvault, HPE page risk / index, ManageEngine,
Nutanix, QNAP, Veeam, VMware "Advisory Severity"; Microsoft keeps `msrc_severity`) and shown next
to ours on the advisory page ("Cisco: Critical"); with CVSS N/A it is the severity. Analysts'
manual severity / CVSS override still win. The "Severity rule" column below is the word each
collector reads (the fallback without a score). Palo Alto (its page's CVSS-BT score) and HPE
(its page's scores) already stored the score their page shows: the band changes nothing there.
Existing advisories: `run_as_service.sh severity-rule [--dry-run] [--undo]`.

**Severity words.** Stored as Critical / High / Medium / Low / None. The "CVSS band" means 9.0+
Critical, 7.0+ High, 4.0+ Medium, >0 Low, 0.0 None. Per CVE this is enforced for every collector
(`CVEImpact` validator, `app/collectors/cvss.py` `normalize_severity`): "Important" → High,
"Moderate" → Medium, "Informational" → None, other casing mapped; an unknown word ("Being
Analyzed") → the CVE's score band, else empty.

**CVSS version.** `app/collectors/cvss.py`: `best_cveorg_cvss` (cve.org metrics) and
`best_nvd_cvss` (NVD metrics) take the newest version found in **any** score entry, v4.0 > v3.1
> v3.0 > v2.0; within one version the first entry. Used by Ivanti, ManageEngine, QNAP, Ruckus,
Trend Micro and Citrix's cve.org fallback.

**Rule changes aren't "Updated".** `app/services/advisory_persistence.py` stamps
`source_data.collector_rules` (`RULES_VERSION`, 2026-11-12) on every save of Ivanti,
ManageEngine, QNAP, Ruckus, Trend Micro, VMware, Rubrik and Citrix. The first save of an
existing advisory without the stamp is recorded but not a visible "Updated", unless the vendor's
updated date moved later (a real revision). After that, the normal rules. Per-CVE severities of
advisories not collected again: one-off `run_as_service.sh cve-severity [--dry-run] [--undo]`
(`app/scripts/cve_severity_normalize.py`; no events; old values kept in
`source_data.cve_severity_before` for `--undo`).

## Summary

| Vendor | Source | CVSS used | Severity rule | Window | Retries / fallback | Status rules | Issues |
|---|---|---|---|---|---|---|---|
| Cisco | listing JSON API + CSAF per advisory | v3.x base per CVE (CSAF `cvss_v3`); advisory = max | Cisco's SIR (listing) | lookback, listing stops at cutoff | shared retries (5/15/45 s, Retry-After) for listing pages and CSAF | CSAF failure → issue, listing record kept; listing stops early → `incomplete`; empty listing → issue | no fixed versions |
| Citrix | bulletin list JSON (browser fallback) + article API; cve.org | first "Base Score:" in the CVE table row (v4 or v3, as Citrix lists it); else cve.org newest version across entries (CNA, then ADP) | Citrix's "Severity" text, else band of max; per CVE the band of its score | lookback, but **every** listed bulletin's article fetched each run | list 3 tries; articles shared retries; cve.org none (failure → grey note) | empty discovery → issue | ~all bulletins re-read per run |
| Commvault | advisory index HTML + detail page | "CVSS Score:" on the page (version not checked) | Commvault's "Severity", else band | lookback on issued/updated (date only) | shared retries | index failure or empty index → issue | date-only |
| Fortinet | RSS feed (always) + PSIRT listing (6 pages) + CVRF per advisory (paced, budgeted) + ID scan | CVRF `BaseScoreV3`/`BaseScore` (v3.1 base), max; feed "CVSS v3 Score" | band of max score (Fortinet's own rating not read) | lookback on published/updated | feed: 30/60/120 s with Retry-After; CVRF: none, first slow/failed answer stops fortiguard for the run | feed failure → failed; pending details → partial | dates at 00:00 UTC; the feed leaves some advisories out (listing covers them) |
| HPE | Coveo search (token via HTTP, browser fallback) + document API + risk panel (`/cve/summary`) | every score line per CVE (BACKGROUND table and References list), newest version (v4.0 > v3.x); advisory = max | the page's overall risk (highest severity in its "CVSS Severity from NVD" panel), else band of max, else the search index's rating; per CVE the band of its score | lookback on last-updated; old re-dated bulletins skipped | documents 3 tries (0/3/6 s); risk panel shared retries (failure → grey note, band used); search none | library < half of last → failed search (issue, 0 fetched → exit 2) | panel empty on some bulletins (band used) |
| Ivanti | OpenCVE (30 pages) + NVD (Ivanti CNA) for IDs; cve.org for every field; NVD if cve.org fails | cve.org CNA, newest version across all entries (v4→v3.1→v3.0→v2) | CNA baseSeverity, else band | lookback on published **or CNA revision** | cve.org 1 retry (5 s, 45 s timeout), then NVD (shared NVD retries) | OpenCVE/NVD list failure or empty OpenCVE list → issue | cve.org for every listed CVE each run |
| ManageEngine | advisory list API via headless browser; NVD (ME CNA) discovery, published and last-modified; cve.org; SGS readme | cve.org CNA, newest version across all entries | ManageEngine's rating, else CNA's, else band | lookback on released **or CNA revision** | cve.org 3 tries (0/2/4 s); NVD shared retries (10/30/60 s, Retry-After) | empty list → issue, run stops | published = ME release date |
| Microsoft | MSRC SUG API (vulnerability + affectedProduct) | MSRC `baseScore` (v3.1 base) | band; MSRC rating only without a score (kept and shown) | since, on release **or** revision date | shared retries (429/5xx/timeouts/dropped, 10·2ⁿ s, Retry-After), 1 s gap | list failure → issue, 0 fetched (exit 2); product batch failure → issue | — |
| Nutanix | portal list (headless browser) + PDF per advisory | PDF "CVSS: x.x (Level)" (version not checked), one score for all CVEs | portal severity column | lookback on portal "Last Updated" | PDFs shared retries | portal failure or empty portal → issue; PDF failure → issue, row saved from the portal | first page of the portal only |
| Palo Alto | listing table (all pages) + JSON record per advisory | v4.0 `threatScore` (CVSS-BT, as the page) → v4 base → v3.1 / v3.0; table badge fallback | from the same score (threatSeverity / baseSeverity), else badge, else band | lookback on published/updated | shared retries | page failure → issue + `incomplete`; empty table → issue; JSON failure → issue (badge used) | all ~24 listing pages each run |
| QNAP | list API (all advisories in one call) + detail page + attached CVE JSON / cve.org | attached CNA record, else cve.org CNA, else ADP; newest version across entries; advisory = max | QNAP's rating, else band | lookback on last-update date | detail and JSON 3 tries (0/2/4 s) | list failure or empty list → issue; detail page failure → issue; CVE record → cve.org: grey note | date only |
| Rubrik | OpenCVE (up to 10 pages) + OpenCVE detail + NVD (cve.org fallback) | OpenCVE list column (OpenCVE's choice of version/source) | OpenCVE's word, normalized to the five words | lookback; updated = published | NVD shared retries (timeout → cve.org at once); cve.org fallback | OpenCVE failure or empty list → issue | no Rubrik advisories in dev; updates never seen |
| Ruckus | bulletin list + pages; OpenCVE (3 vendor names) + embedded NVD / cve.org | NVD newest version across all entries (V40→V31→V30→V2; first entry of it); bulletin = max | NVD baseSeverity of that entry; "not affected" bulletins → None | since; bulletins on release/edit, CVEs on cve.org published/updated | shared retries (429/5xx/timeouts/dropped, 10·2ⁿ s, Retry-After), 1–2 s gaps | list failure or empty list → issue; OpenCVE failures or all tags empty → issue | bulletin CVEs only from title/description (rest needs login); no versions |
| Trend Micro | OpenCVE list (~29 pages) + every CVE's detail page (embedded NVD record) + each in-window bulletin's own page | NVD newest version across all entries | that entry's baseSeverity | full: 365 days on **published only**, per bulletin | detail pages 4 retries (5/15/30/60 s) with Retry-After; 0.3 s gap; bulletin page shared retries | per-CVE failures → issue; bulletin page failure → issue; empty list or a list page answering other than 200/404 → issue | NVD's score, not Trend Micro's |
| Veeam | KB articles API (type=security) + every article page | "CVSS … Score:" within 300 chars after each "Severity:" (v4.0 or v3.1, as listed) | Veeam's "Severity" (ours: the band) | full: last 365 days | shared retries | list failure or empty list → issue; article failure → issue | every article re-read per run |
| VMware | Broadcom list API → headless browser → CERT feeds (CCCS, CSIRT Italia) + NVD | Broadcom matrix "CVSSv3" per CVE (else range max); NVD: VMware CNA v3.1→v4.0→v3.0, else NVD | **band of max score** (Advisory Severity only without a score) | lookback on published/updated | browser fallback; CERT 1 retry (10 s); NVD shared retries (10/30/60 s) | CERT complete → success via fallback | — |

## Per vendor

### Cisco (`cisco.py`)

1. **Source**: `publicationService.x` (the JSON behind Cisco's publication listing, types 1,3),
   100 per page, newest activity first; then each advisory's CSAF document
   (`contentjson/CiscoSecurityAdvisory/<id>/csaf/<id>.json`). No fallback source: if the CSAF
   fails, the listing-only record is saved with `products_complete=False` (existing product
   links stay).
2. **Fields**: ID = Cisco `identifier`; title and summary from the listing, replaced by the CSAF
   summary; published = `firstPublished`, updated = `lastPublished` (ISO with zone, UTC; naive →
   UTC); CVEs from the CSAF vulnerabilities (listing CVEs if the CSAF has none); products =
   CSAF `known_affected` grouped per product line with versions; **no fixed versions**; link =
   listing URL. Publications without a CVE are skipped.
3. **Score**: per CVE the CSAF `cvss_v3.baseScore` (Cisco publishes v3.1); advisory = highest.
   Vendor's word (vendor_severity; ours: the band) = Cisco's Security Impact Rating from the listing (Informational → None), per CVE the
   CSAF `baseSeverity`. It can differ from the band of the max score (6 of 187 in dev).
4. **Window**: listing pages until the first item whose last activity is before the cutoff
   (sorted `-day_sir`); in range = published or updated. Requests: 1–2 listing pages + 1 CSAF
   per advisory in the window. No pause between CSAF requests.
5. **Reliability**: 30 s timeout; shared retries (`http_get`: 429 with Retry-After, 5xx,
   timeouts, dropped connections; 5 / 15 / 45 s) for listing pages and CSAF; an empty listing body
   is asked for once more. A listing failure after some pages, or a listing that ends before
   `totalCount` without reaching the cutoff, is an issue and sets `incomplete` (the advisories
   already read are kept). An empty first page is an issue. A CSAF failure is an issue; the
   listing record is kept.
6. **Weak spots**: the early stop relies on Cisco's sort order matching `lastPublished`; no fixed
   versions; Cisco's SIR can differ from the band of the max CVSS (shown as "Cisco: Critical").

### Citrix (`citrix.py`)

1. **Source**: discovery from the "Security Bulletin" list JSON
   (`api-csm.citrix.com/wlkn-reports/cau/ext_data_push/pull`, up to 10 pages of 100); only if
   that fails, a headless browser on support.citrix.com (list and search pages, bundle cache, long
   timeouts). Then, for each discovered bulletin (up to 500), the article API
   (`api-csm.citrix.com/.../articleNumber=`). Missing CVE scores come from cve.org.
2. **Fields**: ID = CTX number; title = article title; description = introduction; published =
   first-published date (UTC); updated = `updatedTime` (UTC) or `updateddatetime` (UTC−7), never
   before published; CVEs from the CVE table and text; products from the CVE table / affected
   section, grouped per product line with affected versions; fixed versions in
   `remediation_by_product` (source_data) and product remediation; link = KB article URL.
3. **Score**: per CVE the first "Base Score: x.x" in its CVE-table row: whatever version Citrix
   lists first, usually v4.0. Without one: cve.org CNA (v4.0 → v3.1 → v3.0), else CISA ADP.
   Advisory = max. Vendor's word (vendor_severity; ours: the band) = Citrix's "Severity:" / "Severity of Bulletin:" word, else band of
   the max. Per CVE: the band of its own score (since 2026-11-12; before, always empty).
4. **Window**: lookback, but the cutoff is applied **after** fetching each article, so every
   listed bulletin's article is fetched every run (avg 52 s in dev, hundreds of requests per
   window), plus cve.org per unscored CVE (cached per run).
5. **Reliability**: 30 s timeouts; the list JSON 3 attempts; articles shared retries
   (`http_get`); cve.org one attempt: a failure (anything but 200 / 404) leaves the CVE without
   a score, isn't cached, and is listed in a grey note ("No CVSS for (cve.org didn't answer):
   …"); Citrix's own severity still rates the advisory. Empty discovery is an issue ("treat as
   failed"), never 0-success. A failed article is an issue.
6. **Weak spots**: request volume (all bulletins every window, no pause).

### Commvault (`commvault.py`)

1. **Source**: the index table at documentation.commvault.com/securityadvisories/, then each
   advisory's page. No fallback.
2. **Fields**: ID = `CV_YYYY_MM_N`; title from `<h1>`; summary and resolution from the page;
   issued / updated as **dates only** (stored 00:00 UTC); CVEs from the index and page;
   products from the page's product rows with the resolution as remediation (fixed versions as
   text); link = advisory page.
3. **Score**: first "CVSS Score:" / "CVSS:" number on the page (version not checked). Severity =
   Commvault's "Severity:" word, else band. Same score and severity for every CVE.
4. **Window**: lookback on max(issued, updated); only candidates are fetched (1 + N requests).
5. **Reliability**: 30 s timeout, shared retries (`http_get`) for the index and each page, no
   pause. Index failure, a page without a table, or an index with no advisory rows → issue,
   nothing fetched (exit 2).
6. **Weak spots**: date-only dates; 3 of 20 dev
   advisories have no severity, 4 no CVSS, 3 no products.

### Fortinet (`fortinet.py`)

1. **Source** (class docstring has the full design): (1) the RSS feed
   `fortiguard.fortinet.com/rss/ir.xml` (served from filestore, ~50 newest items), read first;
   (2) the CVRF document per advisory (`/psirt/cvrf/<FG-IR-…>`), paced 1–2 s, at most 50 per run,
   new/pending first, then saved advisories whose feed item changed; (3) the PSIRT listing
   (`/psirt?page=N`, plain GET, newest published first, 15 per page, `LISTING_PAGES` = 6 a run,
   fewer once past the window): in-window advisories neither saved nor in the feed get their
   CVRF (`source_data.found_via = psirt_listing`); (4) an ID scan after the highest known ID
   while CVRFs can be fetched. A feed item without its CVRF is saved from the feed and marked
   "details pending". **The feed leaves advisories out**: of the 2026-11-10 release (~52,
   listing pages 1–4) FG-IR-26-270, -272, -273, -274 were never in it, and their IDs are below
   the highest one the feed lists (275), which the ID scan never reaches: CVE-2026-126258
   (FG-IR-26-272) was missed so until 13.11. About 20 FG-IR-26 advisories were never in the feed
   (176–179, 181, 182, 185, 193, 219, 222, 226, 238, 240, 242, 243, 245, 248, 270, 272–274, 276;
   142 published late with an old ID). Missed ones: `run_as_service.sh fortinet-catch-up
   [--dry-run]` (the listing back 365 days, saves only the missing).
2. **Fields**: ID = FG-IR; title; description; published = CVRF `InitialReleaseDate`, updated =
   `CurrentReleaseDate` (from the feed: pubDate and "Revised on"); CVEs; products with affected
   and not-affected versions (no remediation text); link = PSIRT page.
3. **Score**: CVRF `BaseScoreV3` / `BaseScore` per vulnerability (Fortinet's CVSS v3.1 base);
   advisory = max; feed fallback "CVSS v3 Score: x". Severity = **band of the max score**;
   Fortinet's own severity word isn't read (it matched in the spot check).
4. **Window**: lookback on published or updated; at most 1 feed + 6 listing pages + 50 CVRF + 2
   PSIRT requests per run, all fortiguard requests stop 40 min after the start.
5. **Reliability**: feed: 30 s timeout, retries after 30 / 60 / 120 s (Retry-After up to 300 s);
   a feed failure fails the run. CVRF: 180 s timeout, no retry; the first slow (>10 s) or failed
   answer stops fortiguard for the run; a listing page counts the same. A page 1 without rows
   is an issue that says what came back (`describe_listing_answer`: HTTP status, size, title,
   redirect): a block/captcha page ("Web Page Blocked!", "captcha", …) is named as such, never
   worked around; otherwise "page changed or a one-off bad answer?". Not retried; the ID scan
   still runs. Listed advisories whose CVRF wasn't fetched: grey note, next run.
   Details pending → partial with a grey note;
   `fallback_complete` keeps it off "overdue".
6. **Weak spots**: dates have no time (00:00 UTC); the listing's WAF blocks headless browsers
   (plain GETs answered, 11.2026); a listed advisory revised later (listing "updated" date) isn't
   re-fetched unless its feed item changes; Fortinet's own severity isn't checked.
7. **Reading a run's note**: the run's "fetched" (System Health, `collector_runs.fetched_count`)
   counts advisories the collector returned (in the window, new, pending or revised); "CVRF: N
   fetched" counts CVRF documents requested, misses included. A quiet run is "0 fetched, CVRF:
   5 fetched": nothing new in the feed or listing, then the ID scan tries the 5 IDs after the
   highest known one (`ID_SCAN_MISS_LIMIT`), all empty placeholders.
8. **03.12.2026, "PSIRT listing page 1 lists no advisories (page changed?)"** (06:30 run only;
   every run before and after read it): the page had not changed. Fetched once at 08:38 (HTTP
   200, no redirect, 172 KB, CDN cache `max-age=1800`): the same layout, 15 rows, read by the
   parser (`tests/fixtures/fortinet/psirt_listing_2026-12-03.html`). What the 06:30 run got
   wasn't recorded; the issue now records it (point 5).

### HPE (`hpe.py`)

1. **Source**: the HPE Security Bulletin Library's Coveo search. Token from
   `support.hpe.com/km/api/generateCoveoSearchToken` (plain GET), headless-browser fallback for
   the token; then each bulletin's document (`/hpesc/public/api/document/<docId>`).
2. **Fields**: ID = HPESB… (stable across revisions); title without ID/revision; summary;
   published = "Release Date", updated = "Last Updated" (dates, 00:00 UTC; never before
   published); CVEs from search and document; products per model/package with "prior to"
   versions, remediation = the resolution section (fixed versions as text); link = public doc
   URL. Bulletins without CVE, customer notices and the compendium are skipped.
3. **Score** (fixed 2026-11-13): every score line HPE lists per CVE — the BACKGROUND table
   (CVE / vector / score, usually v3.1) and the References list of newer bulletins
   ("CVE-2025-0027 - 5.9 CVSS:4.0/…", v4.0 and/or v3.x); per CVE the newest version (v4.0 over
   v3.1, even when lower); advisory = max. All scores kept in source_data (`cvss_scores`).
   Vendor's word (vendor_severity; ours: the band) = the page's overall risk: the highest severity in its "CVSS Severity from NVD"
   panel (`/hpesc/public/api/document/<docId>/cve/summary`, plain JSON); panel empty or not
   readable → band of the max (not read → grey note); no score → the search index's rating
   (`kmdoccvesecurity`, kept as `index_severity`). Per CVE: the band of its own score. Before,
   the first table row (v3.1) and the index's rating were used: HPESBHF05181 4.4 "High" where
   the page shows 5.9 (v4.0) and Medium. Existing advisories: `run_as_service.sh hpe-severity`
   (reads every page again; no events; `--undo`). An analyst's manual severity / CVSS override
   still wins.
4. **Window**: lookback on the last-updated date in the search query; a not-yet-saved bulletin
   whose release date is more than 30 days before the window is skipped (HPE re-dates old
   bulletins). Requests: token + 1 count + pages of 100 + 1 document per result.
5. **Reliability**: 40 s timeout; documents 3 attempts (3 s, 6 s); search not retried. A library
   smaller than half the last run's (`source_total`) or a search that stops early is a failed
   search: issue, nothing returned → partial with 0 → exit 2. Never 0-success.
6. **Weak spots**: date-only; the risk panel is empty on some bulletins (HPESBHF05170), which
   then get the band of their highest score; one more request per bulletin.

### Ivanti (`ivanti.py`)

1. **Source**: CVE IDs from OpenCVE (`vendor=ivanti`, up to 30 pages) and NVD (CVEs Ivanti
   assigned, `sourceIdentifier`, 120-day slices); every field from cve.org's CVE record. If
   cve.org fails twice: NVD's entry for the CVE (marked `nvd_fallback`, products incomplete).
2. **Fields**: one advisory per CVE (ID = CVE); title = first 100 characters of the description;
   published = `datePublished`, updated = the CNA's `providerMetadata.dateUpdated` (UTC);
   products from `affected` grouped per product line with versions; remediation = first
   solution/workaround; link = the Ivanti reference in the record, else cve.org. CVEs only
   other vendors are named in are dropped.
3. **Score**: CNA metrics, the newest version across all entries (v4.0 → v3.1 → v3.0 → v2.0,
   `cvss.py`); severity = CNA `baseSeverity`, else band.
4. **Window**: lookback on published, or on the CNA's own revision date
   (`providerMetadata.dateUpdated`): a CVE revised later (score added, products) is collected
   again, also one published years ago (it then appears as new if never saved). Requests: up to 30 OpenCVE pages + NVD + 1 cve.org per **listed** CVE
   (all years) every run, no pause (avg 126 s in dev).
5. **Reliability**: cve.org 15 s timeout, one retry after 5 s (45 s) on 429/5xx/transport; NVD
   through `nvd.py` (see [Common rules](#common-rules)), 90 s timeout. OpenCVE or NVD list failure → issue (partial); both failing → partial
   with 0 (exit 2). An empty first OpenCVE page → issue (OpenCVE lists every Ivanti CVE ever);
   an empty NVD answer is normal (only the window's CVEs).
6. **Weak spots**: cve.org load (hundreds of requests per window).

### ManageEngine (`manageengine.py`)

1. **Source**: securitycontact.manageengine.com `/publiccve` (called from a headless browser on the
   advisory page; plain HTTP gets an empty body); NVD (ManageEngine as CNA) for CVEs not yet on
   the list; cve.org per CVE for the score; the Endpoint Central Secure Gateway Server readme CSV.
2. **Fields**: one advisory per CVE; title = ManageEngine's advisory name + products; description
   = list summary, else CNA; published = "Released on" (`Fixed`, a date); updated = latest of
   release, `Added_Time` and the CNA's dateUpdated; products with the fixed version
   (`fixed_version`, per product when given); link = ManageEngine's CVE page, else cve.org.
3. **Score**: cve.org CNA, the newest version across all entries (`cvss.py`; the vector of that
   version kept). Vendor's word (vendor_severity; ours: the band) = ManageEngine's rating ("Being Analyzed" ignored), else the CNA's,
   else band.
4. **Window**: lookback on the release date, or on a CNA revision: NVD's list of ManageEngine CVEs
   **last modified** in the window gives the candidates (listed CVEs released earlier, and CVEs
   not on the list), each kept only if its CNA `dateUpdated` (part of `updated`) is in the
   window. NVD/SGS CVEs: cve.org published or the CNA's revision date (not the record's, which
   moves with CISA edits). The whole list is read each run (a few hundred entries, one browser),
   plus cve.org per candidate, NVD (one more query per run).
5. **Reliability**: cve.org 3 attempts (2 s, 4 s); empty or failed list → issue, run stops (no NVD
   records without the list). NVD through `nvd.py` (10 / 30 / 60 s retries, Retry-After; before
   13.11 a single 503 on the "revised CVEs" query made the run partial); NVD still failing after
   the retries, or SGS failures → issue (partial).
6. **Weak spots**: published is ManageEngine's release date, which can be before the CVE's
   publication (CVE-2026-86708: 08.09 vs 23.09; by design). Revision candidates rely on NVD's
   last-modified date following the CNA's (NVD re-imports CNA changes within hours).

### Microsoft (`microsoft.py`)

1. **Source**: `api.msrc.microsoft.com/sug/v2.0` `/vulnerability` (OData filter: released or
   revised since, Microsoft as CNA, not Mariner) and `/affectedProduct` in batches of 40 CVEs.
2. **Fields**: one advisory per CVE; title; description; published = `releaseDate`; updated =
   latest revision date not more than a day ahead (future revisions kept in source_data);
   products = product builds merged per product + the CVE's "Tag" component, with KB and fixed
   build as remediation; link = Update Guide page.
3. **Score**: MSRC `baseScore` (CVSS v3.1 base). Severity = band of the score; MSRC's rating
   ("Important") only without a score or with 0.0; MSRC's rating is kept and shown next to ours.
4. **Window**: since (release or revision). 500 per page, 1 s between requests (avg 263 s per run
   in dev).
5. **Reliability**: 90 s timeout; shared retries on 429 / 5xx / timeouts / dropped connections
   (4, waits 10 / 20 / 40 / 80 s or Retry-After up to 300 s), 1 s gap between requests. A list
   failure after them is an issue (0 fetched, exit 2); a product batch failure is an issue, the
   CVEs are saved without products. An empty list is normal (nothing released or revised in the
   window).
6. **Weak spots**: none found beyond the common ones.

### Nutanix (`nutanix.py`)

1. **Source**: the portal list (portal.nutanix.com, headless Chromium, the rows rendered after
   `networkidle`), then each advisory's PDF (pdfplumber).
2. **Fields**: ID = `Nutanix-NNNN`; title = first 100 characters of the portal description;
   description = PDF summary; published = PDF "Published:", updated = PDF "Last Updated:"
   (dates); CVEs only from the portal description cell; products from the PDF's table with
   "Fix version" as remediation (portal text as fallback); link = PDF.
3. **Score**: PDF "CVSS…: x.x (Level)" (version not checked); one score for all the advisory's
   CVEs. Vendor's word (vendor_severity; ours: the band) = portal severity column.
4. **Window**: lookback on the portal's "Last Updated"; only in-window PDFs are fetched. No paging:
   only what the first rendered portal page shows.
5. **Reliability**: every failure is an issue: the portal not loading (30 s), a portal with no
   advisory rows ("Nutanix portal listed nothing"), a row that can't be parsed, a PDF that can't
   be fetched (shared retries, 30 s timeout) or read: that advisory is saved from the portal row
   (CVEs, severity, Last Updated) without the PDF's published date, CVSS and products, and the
   next run fills them in.
6. **Weak spots**: CVEs only from the portal text; no paging.

### Palo Alto Networks (`paloalto.py`)

1. **Source**: the advisory table at security.paloaltonetworks.com/?page=N (all pages), then each
   in-window advisory's JSON record (`/json/<ID>`); PAN-SA bulletins' CVEs from their page.
2. **Fields**: ID = CVE or PAN-SA; title; description from the JSON; published / updated from the
   table (dates); CVEs; products = table product rows merged per product with affected and
   unaffected versions (unaffected ≈ fixed); link = advisory page.
3. **Score** (changed 2026-11-12): the score the page shows: v4.0 `threatScore` /
   `threatSeverity` (CVSS-BT), else v4.0 base, else v3.1 / v3.0; base kept in
   `source_data.cvss_base` and shown as "Base x". Table badge (same CVSS-BT) as fallback.
4. **Window**: lookback on published or updated; reads every table page (~24) each run, then one
   JSON per in-window advisory. No pause.
5. **Reliability**: 30 s timeout, shared retries (`http_get`) for listing pages, JSON records and
   PAN-SA pages. A listing page failing after them is an issue and sets `incomplete` (an old
   advisory updated in the window can be on any later page); so does reaching the 60-page cap.
   An empty first page is an issue. A JSON failure is an issue ("JSON record not read …"): the
   table badge (the same CVSS-BT) is used, without description or base score, until the next run.
6. **Weak spots**: all listing pages per run.

### QNAP (`qnap.py`)

1. **Source**: `/api/v1/security-advisory/get-list` (every advisory in one response), each
   detail page (affected products, attached CVE JSON records), cve.org for CVEs without an
   attachment.
2. **Fields**: ID = `QNAP-QSA-…`; title; summary; published / last update (dates); CVEs = list ∪
   attachments; products per product line with the versions named in "Affected products";
   without that line, the "Product | Severity/Status" table (QSA-26-21: every row "Not affected"
   → products with status not_affected; "Resolved" / a severity word → affected); then the
   attachments' products; nothing at all → issue. Unknown names kept. link = detail page.
3. **Score**: per CVE the attached CNA record's newest version across all entries (v4.0 → v3.1 →
   v3.0 → v2.0, `cvss.py`), else cve.org CNA, else ADP; advisory = max. Vendor's word (vendor_severity; ours: the band) = QNAP's rating ("Not Affected" kept as "Not affected", `cvss.NOT_AFFECTED`, never a severity), else band; per CVE the
   band of its own score. QNAP's rating differs from the band on 16 of 27 in dev.
4. **Window**: lookback on last-update date; 1 list request + detail + JSON per in-window
   advisory.
5. **Reliability**: 40 s timeout; detail/JSON 3 attempts (2 s, 4 s). List failure or an empty
   list → issue. A detail page failing → issue ("Detail page not read …"; saved from the list,
   scores from cve.org). QNAP's attached CVE record failing while cve.org answers → grey note
   ("CVSS from cve.org …"); both failing → issue ("No CVSS …"). A 404 is "nothing there", not a
   failure.
6. **Weak spots**: date-only dates.

### Rubrik (`rubrik.py`)

1. **Source**: OpenCVE `vendor=rubrik` (up to 10 pages) and each CVE's OpenCVE detail page; NVD
   for the published date (cve.org if NVD fails).
2. **Fields**: one advisory per CVE; title / description from OpenCVE (NVD/cve.org fallback);
   published from NVD/cve.org; **updated = published**; products from the OpenCVE product column
   with OpenCVE's versions and remediation (the list's products: only Rubrik's tag); link =
   OpenCVE, else cve.org.
3. **Score**: the OpenCVE list's CVSS (card badge "CVSS 3.1 · 7.8 High"; OpenCVE's own choice of
   version and source).
   Severity = the word next to it, normalized to the five words (`CVEImpact`).
4. **Window**: lookback on published (updated = published). Every listed CVE gets an OpenCVE
   detail + NVD request each run (6.5 s gap, 1 s with an API key) before the window filter.
5. **Reliability**: OpenCVE 10–15 s timeouts, no retry; NVD through `nvd.py` (30 s timeout; a
   timeout goes to cve.org at once, as NVD never answers some CVEs) and a cve.org fallback. OpenCVE failure or an empty first page → issue.
6. **Weak spots**: updates never seen; dev has **no Rubrik advisories**
   although Rubrik ran (up to 4 fetched); see the VMware note below.

### Ruckus (`ruckus.py`)

1. **Source**: the public bulletin list (`/security_bulletins?page=N`, up to 50 pages) and each
   bulletin page; OpenCVE (`ruckuswireless`, `ruckus`, `commscope`) for CVEs no bulletin names,
   each CVE's OpenCVE page with its embedded NVD and cve.org records.
2. **Fields**: bulletins keyed by ID (e.g. `20260313`), CVE-only advisories by CVE; bulletin
   CVEs only those its title/description name (the full text needs a login); release / edit
   dates; products = product lines only (**no versions**); CVE records: cve.org published /
   updated.
3. **Score**: NVD metrics, the newest version across all entries (V40 → V31 → V30 → V2,
   `cvss.py`), the first entry of that version (NVD's primary or a secondary CNA such as
   VulnCheck, as NVD lists them); bulletin = max. Severity = that entry's
   baseSeverity; "not affected" bulletins: None.
4. **Window**: since: bulletins released/edited, CVEs published/updated since the start.
   1 s gap (Ruckus), 2 s (OpenCVE).
5. **Reliability**: 30 s timeout; shared retries on 429 / 5xx / timeouts / dropped connections
   (4, waits 10 / 20 / 40 / 80 s or Retry-After up to 300 s) after the per-host gap. List failure
   or an empty bulletin list → issue; OpenCVE failures → issue, and all three vendor tags empty
   on their first page → issue (one tag alone may be empty).
6. **Weak spots**: bulletin CVE lists incomplete by design; no versions; within one version NVD's
   order decides between primary and secondary scores.

### Trend Micro (`trendmicro.py`)

1. **Source**: OpenCVE `vendor=trendmicro` (~29 pages) for discovery, every CVE's OpenCVE page
   for its embedded NVD record. No Trend Micro source.
2. **Fields**: records grouped per Trend Micro bulletin (the KA/solution ID in the NVD
   references, else the CVE); title from products + ID; description = NVD descriptions joined;
   published = NVD published (earliest of the group); **updated = published**; products from
   CPEs (no versions); link = the trendmicro.com reference.
3. **Score**: NVD, the newest version across all entries (`cvss.py`); bulletin = max. Severity =
   that entry's baseSeverity.
4. **Window**: full, 365 days on **published only**, per bulletin: a bulletin is collected when
   any of its CVEs is in the window, with **every** CVE it lists: those NVD maps to it and those
   its own page (success.trendmicro.com) lists, whatever their publish date (KA-0022458: 13, of
   which 5 from 2025 whose NVD references name their first bulletin). Its dates stay those of its
   in-window CVEs. Every listed CVE's detail page every run (0.3 s gap; avg 172 s) + one page per
   in-window bulletin.
5. **Reliability**: 30 s timeout; detail pages 4 retries (5/15/30/60 s, Retry-After up to 120 s).
   Failures → issues. An empty first list page, or a list page answering anything but 200 (404
   only ends the list after page 1), is an issue; it used to stop silently. A bulletin page that
   can't be read → issue (saved with the CVEs NVD maps to it).
6. **Weak spots**: NVD's score, not Trend Micro's; updates never seen; a CVE named on a bulletin
   page only in passing is listed too.

### Veeam (`veeam.py`)

1. **Source**: `www.veeam.com/services/kb-articles?type=security` (50 per page), then every
   article page.
2. **Fields**: one advisory per CVE (ID = CVE; merged across articles naming it); title =
   article title; published / updated = the page's JSON-LD `datePublished` / `dateModified`
   (with zone; listing date as fallback; updated never before published); products = the API's
   product/version list as affected versions; link = KB article.
3. **Score**: per CVE the first "CVSS … Score:" within 300 characters after its "Severity:"
   label: v4.0 or v3.1, as Veeam lists it. Severity = the band of that score (Veeam's
   "Severity:" word kept as vendor_severity).
4. **Window**: full = the last 365 days (rolling), on published or updated. Every
   security article page is fetched every run, no pause.
5. **Reliability**: 20 s timeouts, shared retries (`http_get`) for the list and the articles.
   List failure or an empty list → issue (0 fetched, exit 2); article failure → issue.
6. **Weak spots**: all articles re-read per window; a CVE whose block has no "Severity:" label is
   dropped silently.

### VMware (`vmware.py`, `vmware_cert.py`)

1. **Source**: Broadcom's advisory list API (segment VC) and detail pages; if blocked, the same
   from a headless browser; if that is blocked too, CERT alerts (CCCS Atom, CSIRT Italia RSS)
   and NVD (VMware CNA CVEs). Details: [vendors-and-products.md](vendors-and-products.md#vmware-while-broadcom-blocks-it).
2. **Fields**: ID = VMSA-YYYY-NNNN (or `BROADCOM-<notificationId>` until known); title; synopsis;
   published (date) / updated; CVEs from metadata, list and response matrix; products per
   product line with versions and fixed versions (remediation) from the response matrix; link =
   Broadcom notification.
3. **Score**: per CVE the matrix "CVSSv3" cell (one score per CVE, or one for all); advisory =
   max, else max of "CVSSv3 Range". NVD path: VMware's CNA v3.1 → v4.0 → v3.0, else NVD's.
   Severity = **band of the max score**; Broadcom's "Advisory Severity" only without a score.
   Per CVE the matrix "Severity" text, normalized ("Important" → High, "Moderate" → Medium).
4. **Window**: lookback on published or updated; whole Broadcom list (pages of 100); CERT feeds
   hold ~8–10 days.
5. **Reliability**: Broadcom → browser → CERT/NVD; CERT 1 retry after 10 s; NVD 10/30/60 s
   retries, 6.5 s gap. An empty Broadcom list is an error. CERT complete → success
   (`via_fallback`), NVD-only → partial.
6. **Weak spots**: advisory severity is the band while Cisco, HPE,
   QNAP, Citrix and others use the vendor's word. On 12.11.2026 Broadcom answered plain HTTP
   again (both detail pages read).

## Live spot check (2026-11-12)

Two recent advisories per vendor (one Ruckus bulletin + one Ruckus CVE), the vendor's own data
read live (about 35 requests, 1.2 s apart, nothing saved) and compared with the **dev**
database. Dev was last collected between 29.09 and 30.10 (Palo Alto: 12.11), so a vendor
revision after that shows as "stale", not a collector bug. Ivanti and ManageEngine are compared
with cve.org (their collectors' source; Ivanti's own pages need a browser). Only fields the
vendor source gives are listed; everything else matched.

| Vendor | Advisory | Field | Vendor page | Ours | Match? |
|---|---|---|---|---|---|
| Cisco | cisco-sa-sdwan-webauth-xr8beuuU | CVSS, dates, CVEs | 9.8; 30.09 / 02.10; 1 CVE | same | ✓ |
| Cisco | cisco-sa-ftd-tls1.3-dos-dLxwFWgF | CVSS, dates, CVEs | 8.6; 16.09 / 16.09; 1 CVE | same | ✓ |
| Citrix | CTX697191 | CVSS, dates, CVEs | 9.5; 08.10 / 09.10; 1 CVE | same | ✓ |
| Citrix | CTX697174 | CVSS, dates, CVEs | 8.7; 04.10 / 12.10; 1 CVE | same | ✓ |
| Commvault | CV_2026_08_5 | CVSS, severity, dates, CVEs | 8.7 High; 08.09 / 08.09 | same | ✓ |
| Commvault | CV_2026_08_7 | CVSS, severity, dates, CVEs | 8.7 High; 08.09 / 08.09 | same | ✓ |
| Fortinet | FG-IR-26-175 | CVSS, severity, published, CVEs | 9.8 Critical; 01.10 | same | ✓ |
| Fortinet | FG-IR-26-175 | updated | 07.10 | 05.10 | ✗ stale (revised after dev's last run) |
| Fortinet | FG-IR-26-167 | CVSS, severity, published, CVEs | 6.7 Medium; 08.09 | same | ✓ |
| HPE | HPESBHF05170 | CVSS, dates, 6 CVEs | 9.8; 13.10 / 13.10 | same (severity "High": HPE's rating; Critical since 13.11: panel empty → band) | ✓ |
| HPE | HPESBNS05148 | CVSS, dates, 45 CVEs | 9.8; 12.10 / 15.10 | same | ✓ |
| Ivanti | CVE-2026-12647 | CVSS, severity, dates | 9.9 Critical (CNA v3.1); 08.09 | same | ✓ |
| Ivanti | CVE-2026-12646 | CVSS, severity, dates | 9.9 Critical; 08.09 | same | ✓ |
| ManageEngine | CVE-2026-12265 | CVSS, severity, published | 8.8 High; 28.09 | same | ✓ |
| ManageEngine | CVE-2026-12265 | updated | 10.11 (cve.org) | 28.09 | ✗ revision missed (published-only window) |
| ManageEngine | CVE-2026-86708 | CVSS, severity, updated | 10.0 Critical; 23.09 | same | ✓ |
| ManageEngine | CVE-2026-86708 | published | 23.09 (cve.org) | 08.09 (ME "Released on") | ✗ by design |
| Microsoft | CVE-2026-96940 | CVSS, dates | 8.8; 02.10 | same | ✓ |
| Microsoft | CVE-2026-96940 | severity | MSRC "Important" | High (band) | ✗ by design (MSRC shown next to it) |
| Microsoft | CVE-2026-70125 | CVSS | 7.8 | 8.8 | ✗ stale (MSRC rescored 30.10) |
| Microsoft | CVE-2026-70125 | updated | 30.10 | 30.09 | ✗ stale |
| Nutanix | Nutanix-0055 | CVSS, published | 7.8; 28.08 | same | ✓ |
| Nutanix | Nutanix-0055 | updated | 04.11 | 28.08 | ✗ stale |
| Nutanix | Nutanix-0055 | products | 5 (no MSP) | 6 (+ MSP) | ✗ stale (PDF revised 04.11) |
| Nutanix | Nutanix-0056 | CVSS, published, products | 7.8; 28.08; 9 products | same | ✓ |
| Nutanix | Nutanix-0056 | updated | 04.11 | 02.10 | ✗ stale |
| Palo Alto | CVE-2026-0324 | CVSS, severity, dates | 5.9 Medium; 11.11 | same | ✓ |
| Palo Alto | CVE-2026-0323 | CVSS, severity, dates | 1.1 Low; 11.11 | same | ✓ |
| QNAP | QSA-26-19 | severity, published, CVEs | Critical; 22.10; 2 CVEs | same | ✓ |
| QNAP | QSA-26-19 | updated | 02.11 | 30.10 | ✗ stale |
| QNAP | QSA-26-18 | severity, dates, CVEs | Critical; 22.10 / 30.10 | same | ✓ |
| Ruckus | 20260313 (bulletin) | release date | 13.03.2026 | 13.03 | ✓ |
| Ruckus | CVE-2021-4474 | CVSS, dates | NVD only VulnCheck (secondary): v4.0 6.9; cve.org 26.03 / 15.07 | 6.9 Medium; same dates | ✓ |
| Trend Micro | KA-0023430 | CVEs | 8 | 8 | ✓ |
| Trend Micro | KA-0022458 | CVEs | 13 | 8 (missing CVE-2025-54948, -54987, -71414 …) | ✗ older CVEs dropped |
| Veeam | CVE-2026-58070 (KB4902) | CVSS, severity, published | v4.0 6.8 Medium; 25.08 | same | ✓ |
| Veeam | CVE-2026-58070 | updated | 05.10 | 21.09 | ✗ stale |
| Veeam | CVE-2026-65641 (KB4905) | CVSS, severity, published | v4.0 9.3 Critical; 25.08 | same | ✓ |
| Veeam | CVE-2026-65641 | updated | 24.08 (modified before publication) | 25.08 | ✗ by design (never before published) |
| VMware | VMSA-2026-0007 | severity, CVEs, CVSS | Critical; 2 CVEs; range 8.1–9.3 | Critical; same; 9.3 | ✓ |
| VMware | VMSA-2026-0006 | severity, CVEs, CVSS | Critical; 5 CVEs; range 2.7–9.8 | Critical; same; 9.8 | ✓ |
| Rubrik | — | — | no Rubrik advisories in dev | — | n/a |

Real mismatches: ManageEngine's missed revision and Trend Micro's dropped CVEs. Everything else
is dev being older than the vendor's last revision, or a documented rule.

Dev-data notes (not collector code): dev still has the Ubuntu data (removed in production), and 5
CVE-keyed **VMware** advisories (CVE-2026-59346, -59347, -106121..-106123, saved 19.10) with the
Rubrik collector's `source_data` shape (`opencve_url`, `cveorg_url`). Two of them duplicate
VMSA-2026-0007's CVEs, and dev has no Rubrik advisories. Saving is keyed by vendor, so this
looks like a manual dev run with another vendor name. Check production with a count of VMware
advisories whose ID starts with `CVE-`.

## Problems by priority

1. **Fixed (2026-11-12).** ~~Nutanix swallows every error~~: portal, row and PDF failures and an
   empty portal are issues now.
2. **Fixed (2026-11-12).** ~~Ivanti and ManageEngine only collect a CVE in its publish/release
   window~~: a CNA revision in the window collects it again (ManageEngine via NVD's
   last-modified list).
3. **Fixed (2026-11-12).** ~~Empty source = success~~: `require_items` makes an empty
   never-empty list an issue (Commvault, QNAP, Nutanix, Ivanti / Rubrik / Trend Micro / Ruckus
   OpenCVE, plus Cisco, Palo Alto, Ruckus bulletins, Veeam). Lists that can be empty: Microsoft,
   Ivanti's NVD query, HPE's search (see [Common rules](#common-rules)).
4. **Fixed (2026-11-12).** ~~Trend Micro bulletins lose older CVEs~~: a bulletin in the window
   keeps every CVE NVD maps to it and every CVE its own page lists (KA-0022458: 13 of 13).
5. **Fixed (2026-11-12).** ~~Per-CVE severity not normalized~~: the five words for every
   collector; Citrix CVEs get their score's band. Existing rows: `run_as_service.sh cve-severity`
   (dev 12.11: 41 CVE links, 12 VMware words, 29 empty Citrix ones).
6. **Fixed (2026-11-13).** ~~Inconsistent advisory severity rule~~: one rule for every vendor,
   the band of the stored score (else the vendor's word); the vendor's word kept and shown next to
   ours ("Cisco: Critical"). See [Common rules](#common-rules). Existing advisories:
   `run_as_service.sh severity-rule` (dev 13.11: 59 of 7,857 advisories change, 13 CVE links;
   Palo Alto and Microsoft none).
7. **Fixed (2026-11-12).** ~~CVSS version picked per metrics entry~~: `cvss.py` picks the
   newest version across all entries (Ivanti, ManageEngine, QNAP, Ruckus, Trend Micro, Citrix's
   cve.org).
8. **Fixed (2026-11-12).** ~~Missing retries~~: Palo Alto, Commvault, Nutanix, Veeam, Citrix
   articles, Cisco, Microsoft and Ruckus use `get_with_retry`. Still on their own loops: Ivanti,
   ManageEngine, QNAP, Rubrik, Trend Micro, HPE, VMware, Citrix list and cve.org. Since 13.11
   every NVD API request (ManageEngine, Ivanti, Rubrik, VMware) uses it through `nvd.py`, with an
   optional `NVD_API_KEY`.
9. **Fixed (2026-11-12).** ~~Listing failures mid-way aren't "incomplete"~~: Cisco and Palo Alto
   set `incomplete` when paging stops early.
10. **Fixed (2026-11-12).** ~~Silent fallbacks~~: Palo Alto JSON failure and QNAP detail page →
    issue; QNAP CVE record → cve.org and Citrix cve.org failures → grey note.
11. **Request volume**: Citrix reads every bulletin, Veeam every article, Trend Micro every CVE
    page, Ivanti a cve.org record per listed CVE, Palo Alto every listing page, three times a
    day. Fix: filter on the list's own dates before fetching details; pause between requests.
12. **Fixed (2026-11-13).** ~~Year boundary~~: every default window (Veeam's "full", a
    collector without a window, Ruckus / Microsoft without `since`, the catch-up without a
    success) is the last 365 days, rolling (`base.default_window_start`).
13. **Date-only dates** (Commvault, Fortinet, HPE, Nutanix, Palo Alto, QNAP, Veeam fallback)
    stored as 00:00 UTC, so "today" can be off by a day in Italian time. Fix: note it in the
    UI or store the vendor's local midnight; low priority.
14. **Missing fields by source**: no fixed versions (Cisco, Ruckus, Trend Micro), no versions
    (Ruckus, Trend Micro), Ruckus bulletin CVEs only from public text. Fix: document as known
    limits; Cisco's CSAF has `fixed` product status that could be read.
15. **Fixed (2026-11-13).** ~~HPE score and severity not the page's~~: the first table row
    (v3.1) and the search index's rating were stored (HPESBHF05181: 4.4 High; the page: v4.0 5.9,
    overall risk Medium). Now every score line, newest version per CVE, severity from the
    page's risk panel (see [HPE](#hpe-hpepy)); existing advisories via
    `run_as_service.sh hpe-severity`.
16. **Fixed (2026-11-13).** ~~Fortinet advisories the RSS feed leaves out~~ (CVE-2026-126258,
    FG-IR-26-272, never collected): the feed omits some advisories and the ID scan only looks
    above the highest known ID. The collector now reads the PSIRT listing (6 pages) every run;
    missed ones: `run_as_service.sh fortinet-catch-up`. See [Fortinet](#fortinet-fortinetpy).
17. **Fixed (2026-11-13).** ~~OpenCVE list layout changed~~: cards instead of a table; Ivanti,
    Rubrik, Ruckus and Trend Micro failed every window from 13.11 morning. Shared parser for both
    layouts (see [Common rules](#common-rules)).
18. **Fixed (2026-11-13).** ~~QSA-26-21 "No affected QNAP product found"~~ (partial, 13.11): a
    "Not Affected" advisory (OpenSSH "SSHhole") with no "Affected products" line, only a
    "Product | Severity" table of "Not affected" rows. The table is now read (status
    not_affected). The last 20 advisories checked: no other one affected. QNAP's "Not Affected"
    rating is stored as the vendor's word "Not affected" and shown "QNAP: Not affected"; the
    severity stays the band of the score (High, 8.1); with CVSS N/A it's None, never the word.
    Also fixed: "Notes Station 3 3.9.14" no longer gives the version "3 3.9.14" (QSA-26-18).
    See [QNAP](#qnap-qnappy).
