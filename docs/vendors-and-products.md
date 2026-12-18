# Vendors and products

## The 16 vendors

| Slug | Name stored (`collector.vendor`) | Window | Lane | Daily list sync | Monthly sync source |
|---|---|---|---|---|---|
| `cisco` | Cisco | lookback | sites-a | ✓ | — |
| `citrix` | CITRIX | lookback | sites-a | ✓ | live list |
| `commvault` | Commvault | lookback | sites-b | ✓ | advisories |
| `fortinet` | Fortinet | lookback | sites-a | ✓ | live list |
| `hpe` | HPE | lookback | sites-b | ✓ | — |
| `ivanti` | Ivanti | lookback | nvd-opencve | ✓ | — |
| `manageengine` | ManageEngine | lookback | nvd-opencve | ✓ | live list |
| `microsoft` | Microsoft | since | sites-a | — | — |
| `nutanix` | Nutanix | lookback | sites-b | ✓ | advisories |
| `paloalto` | Palo Alto Networks | lookback | sites-a | — | live list |
| `qnap` | QNAP | lookback | sites-b | ✓ | advisories (page re-read) |
| `rubrik` | Rubrik | lookback | nvd-opencve | — | advisories (cve.org) |
| `ruckus` | Ruckus | since | nvd-opencve | ✓ | — |
| `trendmicro` | Trend Micro | full | nvd-opencve | ✓ | — |
| `veeam` | Veeam | full | sites-b | ✓ | live list |
| `vmware` | VMware | lookback | sites-a | ✓ | advisories |

Sources, scores, windows and known weak spots per vendor: [collectors.md](collectors.md).
Windows and lanes: [architecture.md](architecture.md#how-collection-works).

## VMware while Broadcom blocks it

Since 17.10.2026 support.broadcom.com blocks automated access (API and headless browser). Each
window then reads, in this order (`app/collectors/vmware.py`, `app/collectors/vmware_cert.py`):

1. **CERT alerts**: the Canadian Centre for Cyber Security (Atom feed, English, gives the VMSA
   ID) and CSIRT Italia (RSS, Italian, usually the same day, no VMSA ID). Only alerts whose title
   names VMware/Broadcom and whose page names a VMware product line; each new or changed alert's
   page is read once. A new Broadcom advisory becomes a VMware advisory with the alert's title,
   CVEs, products and versions, dates and Broadcom link, under its VMSA ID — or
   `BROADCOM-<notificationId>` until an alert or Broadcom gives the VMSA ID, when it is
   **renamed in place** (same advisory: history, review status and client links stay; the
   rename shows in its change history). The advisory page says "From CERT alert (…); details
   pending" until NVD adds the CVSS.
2. **NVD** (VMware CNA CVEs): adds CVSS and descriptions to the same advisory (one per Broadcom
   notificationId), never a second one.

An advisory saved from Broadcom itself is never changed by either; Broadcom's record, when it
comes, replaces the CERT/NVD data of the same advisory. An empty or unreadable feed, a feed that
doesn't reach back to the window start (a long catch-up: the feeds hold ~8–10 days), or a VMware
alert page without CVEs or a Broadcom link is an issue. A dropped connection, timeout or server
error on a feed or alert page is retried once after 10 s first (not a 403 or 404).

Run status while Broadcom is blocked (System Health):

- **ok** (green): both CERT feeds read without problems for the whole window, with or without
  VMware alerts. Grey note "via CERT alerts (Broadcom blocked)"; an NVD failure is added to the
  note, not a problem (NVD only adds details).
- **partial** (amber): an advisory new or changed this run came only from NVD (no CERT alert):
  "NVD fallback used for N advisories"; or a CERT feed failed and NVD covered the window (the feed
  problem). A long catch-up is partial too: the feeds don't reach back that far.
- **failed** (red): every source failed (both feeds and NVD).

The catch-up start ignores the CERT successes (`collector_runs.via_fallback`): it is still the last
full Broadcom success, so once Broadcom works again the catch-up fills in the missing details.

## Removed vendors

**Ubuntu** (removed 2026-10-23): no longer collected (not in `JOBS` / `LANES`, the vendor
lists or System Health), and its data deleted once with `ubuntu-remove`. The collector
(`app/collectors/ubuntu.py`, `app/scripts/ubuntu/`) stays in the repo unused; to collect it again,
see the note at the top of `app/services/scheduled_collection.py`.

`ubuntu-remove` (`app/scripts/ubuntu_remove.py`) deletes, in one transaction: Ubuntu's
advisories with everything attached (product links and overrides, CVE links, events, tracking,
notes, assignments, patch schedules and their notes, recorded times), its products and their
monitoring, the clients' links to Ubuntu and the vendor. A CVE goes only if no other vendor's
advisory links it, with its client statuses and recorded times; shared CVEs and their client
statuses stay. `workflow_history` keeps its rows (its triggers add a "deleted" row as `system`
for each piece of work deleted). One audit entry as `system`: "Ubuntu removed: N advisories
deleted". Counts only, per table. Take a backup first; it refuses to run while Ubuntu is still
collected.

```bash
sudo systemctl start <backup-service>       # backup first; wait until it ends
# then, as the app user with the production environment (the deployment scripts do this):
python -m app.scripts.ubuntu_remove --dry-run
python -m app.scripts.ubuntu_remove             # type yes
```

## Adding a new vendor

Everything a vendor needs, in order. Use an existing collector of the same kind as the model
(JSON API: `veeam.py`, `qnap.py`; HTML pages: `paloalto.py`; headless browser: `nutanix.py`,
`hpe.py`; NVD/OpenCVE: `rubrik.py`, `ivanti.py`).

### 1. The collector class — `app/collectors/<vendor>.py`

```python
from app.collectors.base import BaseCollector
from app.models.advisory import AdvisoryRecord, CVEImpact, ProductImpact

class ExampleCollector(BaseCollector):
    vendor = "Example"                       # stored as vendors.name; must never change

    def __init__(self, *, lookback_days: int = 2) -> None:   # or since=..., or nothing ("full")
        super().__init__()
        self.lookback_days = lookback_days

    def fetch(self) -> list[AdvisoryRecord]:
        ...
```

Rules:

- Return one `AdvisoryRecord` per vendor advisory (`vendor`, a **stable** `advisory_id`,
  `title`, `description`, `cves`, `cve_details` with per-CVE CVSS, `products` as
  `ProductImpact` with affected / not-affected versions, remediation and status, `cvss` = the
  highest CVE score, `severity`, `published_at` / `updated_at` as **timezone-aware UTC**,
  `source_url`, `source_type`, `source_data` = the raw data, `collected_at`).
- Map the vendor's severity to Critical / High / Medium / Low / None ("informational" → None);
  without one, derive it from CVSS.
- One bad item must not stop the rest: catch it and `self.add_issue(item_id=..., message=...)`.
  The run is then "partial" and everything else is saved.
- If you can't read the whole window (paging stopped early), set `self.incomplete = True`
  (exit code 4): the catch-up covers it again.
- Respect rate limits: pause between requests (NVD ~5 per 30 s), retry 429 / 5xx with growing
  waits, set HTTP timeouts. If you use NVD or OpenCVE, mark the job `rate_limited=True`.
- Product names: decide the vendor's **product lines** (as Citrix, Nutanix, QNAP, Ivanti do) so
  versions and variants don't each become a product. The name is matched **exactly** when saving.
- Keep the vendor's official product list in the module (snapshot) with a
  `fetch_product_list()` that reads it live and falls back to the snapshot.

### 2. Register it — `app/services/scheduled_collection.py`

- Add a `VendorJob(slug, "app.collectors.<vendor>:<Class>", window, product_sync, rate_limited)`
  to `JOBS`. Window: `"since"` (takes `since=`), `"lookback"` (takes `lookback_days=`) or
  `"full"` (always its own range; only if a narrow window would change record contents).
- Put the slug in exactly one of `LANES`: every `rate_limited` vendor in `nvd-opencve`; a
  headless-browser vendor in a lane without another browser vendor. `check_lanes()` refuses a
  wrong layout.

### 3. Scripts — `app/scripts/<vendor>/`

- `add_<vendor>_products.py` with `sync_<vendor>_products() -> int`: adds the official list's
  missing products (case-insensitive), nothing removed, monitoring off. Reference it as the
  job's `product_sync` (`"app.scripts.<vendor>.add_<vendor>_products:sync_<vendor>_products"`);
  it runs in the first window of each day.
- `run_<vendor>.py` (optional): runs the collector once and prints a summary; copy
  `app/scripts/cisco/run_cisco.py`.

### 4. The monthly product sync (optional)

- If the vendor publishes a product list: a function in `app/services/vendor_product_lists.py`
  and an entry in `LIVE_LISTS` (key = slug).
- If its advisories name products the collector drops: an extractor in
  `app/services/advisory_product_names.py` reading `advisory.source_data` (pause 1 s between
  any web requests) and an entry in `EXTRACTORS`.
- If its products are also sold under other names: `VENDOR_ALIASES` in
  `app/services/product_names.py` (lower case).

### 5. Dashboard

- `dashboard/dashboard/constants.py`, `VENDORS`: `{"name": shown name, "slug": URL slug,
  "api_vendor": the collector's vendor name}`. This adds it to the vendor pages, filters and
  product links.
- `dashboard/dashboard/states/system_health.py`, `VENDOR_SITES`: collector slug → the vendor's
  public advisories page (the link on System Health).

### 6. Tests

- Parser tests on saved pages / JSON in `tests/fixtures/<vendor>/` (no network in tests).
- `tests/test_scheduled_collection.py` checks the registry and lanes; run it.
- `tests/test_product_sync.py` if you added a live list or extractor.

### 7. Deploy and first collection

Install the release with the deployment scripts; the next window collects the last 2 days.
To read further back once (from 2026-01-01, as the vendor has never succeeded):

```bash
sudo systemd-run --wait --pipe -p DynamicUser=yes -p User=<collector-user> \
    -p StateDirectory=<collector-state> \
    -p EnvironmentFile=<config-dir>/collector.env \
    -p WorkingDirectory=<install-dir>/current \
    --setenv=HOME=<data-dir>/collect \
    --setenv=PLAYWRIGHT_BROWSERS_PATH=<install-dir>/playwright \
    <install-dir>/current/.venv/bin/python -m app.scripts.collect \
        --catch-up --vendor <slug> --product-sync always --vendor-timeout 0
```

Then: System Health shows the vendor; Products → the vendor's products; turn monitoring on for
the ones the team uses. The collector role needs no change (same tables).

## How product names are matched and added

Products are per vendor (`products`, unique name per vendor). They come from four places:

| Source | When | Matching | Marked |
|---|---|---|---|
| **Collector** (advisory products) | every window | exact name | — |
| **Daily list sync** (`add_<vendor>_products.py`) | first window of the day | case-insensitive | — |
| **Monthly product sync** (`app/services/product_sync.py`) | 1st of the month | near-duplicate rule (below) | `added_automatically_at`, `added_by_job_run_id`, `added_from` (`vendor_list` / `advisory`), `added_from_advisory_id`; Recent Changes entry by `system` |
| **Analyst** ("Add product" on an advisory page) | by hand | picked from the vendor's products | override row, audited |

All start with **monitoring off**.

### The monthly sync's rules (`app/services/product_names.py`)

1. **Clean** a found name: spacing, a trailing version ("5.2.x", "version 3", "and later").
2. **Junk** is refused: empty, too long (more than 120 characters or 10 words), only a version or
   range, a generic word (`GENERIC`: "all products", "firmware", "server", …), a sentence, "and N
   more", or just the vendor's own name (or an alias).
3. **Near-duplicates** are the same product: `match_key()` ignores case, spacing, punctuation
   around words, "(…)" parts, ™ / ®, and the vendor's name or alias in front. So "FortiOS",
   "Fortios" and "Fortinet FortiOS" are one product; "Cloud Native AOS (CN-AOS)" matches
   "Cloud Native AOS". A name that is only the vendor's name is kept as is.
4. A found name that matches an existing product adds nothing (the existing name wins). A new
   one is added once; the advisories that named it are linked (`added_by_product_sync`), and
   those links survive later collections of the advisory.
5. Each vendor is saved in its own transaction; one failing vendor doesn't undo the others.
   `--dry-run` reads and counts only.

### Analyst corrections (overrides)

On an advisory page CVE users can correct the vendor's product data **for that advisory**:
change status / versions / remediation, **hide** a product the vendor listed wrongly, **add**
one the vendor missed, or **revert** to the vendor's data. Stored in
`advisory_product_overrides`; the vendor's data stays underneath. The corrected list
("effective products") is what counts everywhere: monitoring filters, Today's CVEs, the
Products filter, the collector's detection summary. Corrections never create an advisory event.

### Merge and reject

There is **no merge or reject button** in the app. What to do instead:

- **Two products that are really one** (a near-duplicate the rule didn't catch): monitor the one
  you keep. To stop the monthly sync adding such variants, extend the rule in
  `app/services/product_names.py` (`match_key`, `VENDOR_ALIASES`) and add a case to
  `tests/test_product_sync.py`. For a collector-created duplicate, fix the collector's product
  line mapping. Moving existing advisory links from one product to the other is a database
  change (a migration or a reviewed one-off script, with a preview and a backup).
- **A name that isn't a product** (junk the filter missed): leave monitoring off (it then
  affects nothing), hide it on the advisories where it matters, and add the word / pattern to
  `GENERIC` or `is_junk()` so it isn't added again. Deleting a product row is a database change
  as above (its advisory links and any monitoring row go with it).

### Fixing wrong products

| Problem | Fix |
|---|---|
| Wrong product on one advisory | Advisory page → **Hide** (or **Edit**). |
| Missing product on one advisory | Advisory page → **Add product**. |
| The collector names products wrongly for every advisory | Fix its product line mapping in `app/collectors/<vendor>.py`; existing advisories are corrected at their next collection (the collector drops links it no longer lists). |
| The monthly sync added junk / a duplicate | Monitoring off; then "Merge and reject" above. |

## Fixing a broken collector

1. **Spot it**: System Health shows the vendor **failed** (red) or overdue (no successful run in
   24 hours), with the error. Partial (amber) is usually a few items; look if it repeats. A
   partial run whose fallback source read the whole window (VMware's NVD fallback while Broadcom
   blocks it) counts as data for the overdue check, so it stays amber. VMware via CERT alerts is
   ok (green, with a grey note); the catch-up start stays the last full Broadcom success.
2. **Read the log** of the latest windows (each line starts with the vendor's slug):

   ```bash
   journalctl -u <collector-service> --since today -p warning --no-pager
   journalctl -u <collector-service> --since today --no-pager | grep -i '<slug>'
   ```

   Exit meanings: 1 failed, 2 nothing fetched, 3 product list sync failed, 4 incomplete,
   "timed out, killed" after 60 minutes.
3. **Reproduce in dev** (in a development checkout, with the dev database's environment
   loaded; writes to the dev database only):

   ```bash
   .venv/bin/python -m app.scripts.collect_vendor <slug> --since 2026-10-01
   ```

   Browser-based vendors need Playwright's Chromium for your user
   (`.venv/bin/python -m playwright install chromium` in the main checkout).
4. **Compare with the vendor's site** (System Health links to it): layout or API changed, page
   blocked (WAF), very slow, rate limited (429), timeouts, a new date format, a raw field that
   can't be stored.
5. **Fix**, add a test with a saved copy of the new page in `tests/fixtures/<vendor>/`, run the
   vendor's tests and `tests/test_collector_reliability.py`.
6. **Deploy** (install only; the next window uses the new code) and check the next window on
   System Health. If the vendor missed days, run the catch-up for it (command in step 7 above,
   without `--product-sync always` if not needed): it starts from its last successful run minus
   3 days.
