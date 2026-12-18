# Glossary

Terms used in the app, the code and these docs. Code names are in `backticks`.

| Term | Meaning |
|---|---|
| **Advisory** | One security bulletin from a vendor (e.g. a Cisco advisory, a Fortinet `FG-IR-…`, a Microsoft CVE). Table `advisories`; key = vendor + the vendor's own id (`advisory_id`). Some vendors publish one advisory per CVE (Microsoft, Veeam, Palo Alto, Ivanti, Rubrik, Trend Micro). |
| **Advisory status** (workflow status) | The analysts' decision about an advisory: **New**, **Reviewing**, **Applicable**, **Not applicable**, **Completed**. Table `advisory_tracking`; an advisory without a row is New. See [user-guide.md](user-guide.md#statuses). |
| **Affected** (client) | A client marked as affected by one CVE of an advisory (`client_cve_tracking.is_affected`, per client + advisory + CVE: the same CVE in another advisory has its own status). Only an affected client has a client status. |
| **Affected products** | The products an advisory names, with affected / fixed versions and remediation (`advisory_products`, written by the collectors), corrected by analysts' **overrides**. |
| **Analysis time** | Reports: a fixed 2 hours (`REPORT_ANALYSIS_MINUTES`) per client + advisory with at least one CVE Affected (Reviewing, Scheduled or Updated); Not affected and Not checked never count. |
| **Applicable** | Advisory status: it concerns at least one client; work is under way. Becomes **Completed** by itself when every affected client is Updated for every CVE. |
| **Assignment** | Who works on a client item, per **stage** (`client_assignments`). |
| **Audit log** | Every change made in the app (who, when, what), table `audit_logs`, shown on **Recent Changes**. Client values are never stored in it (only ids and safe fields). |
| **Backup** | The nightly `pg_dump` with a restore test (the backup service), 7 kept. |
| **Blind index** | An HMAC of the contract number (`contract_number_bidx`), so duplicates can be found without storing the number in clear. |
| **Catch-up** | A one-off collection where each vendor starts from its last successful run minus 3 days (the catch-up service). Used after an outage. |
| **Client** | A customer whose systems are checked against advisories. Its sensitive fields are encrypted. |
| **Client item** (item) | One advisory + one client. Its status is the least advanced client status over the advisory's CVEs. Shown on the Workflow page, My Workspace and the Review Queue's "By client" view. |
| **Client status** | Per client and CVE: **Reviewing**, **Scheduled**, **Updated** (plus "Not affected" / "Not checked" for an item). See [user-guide.md](user-guide.md#statuses). |
| **Collector** | The code that reads one vendor's advisories (`app/collectors/<vendor>.py`, a `BaseCollector`) and returns `AdvisoryRecord`s. |
| **Collector role** | The limited PostgreSQL login the collectors use (`security_monitor_collector`): advisory tables only, no client, user or audit data. |
| **Collector run** | One vendor's run in a window, table `collector_runs` (status success / partial / failed, counts, error). |
| **CSAF / CVRF** | Machine-readable advisory formats (Cisco uses CSAF, Fortinet CVRF). |
| **CVE** | A public vulnerability id (`CVE-2026-12345`). Table `cves`; linked to advisories by `advisory_cves`. One CVE can be in several advisories. |
| **cve.org / NVD / OpenCVE** | Public CVE databases some collectors read. NVD and OpenCVE are **rate limited**: the vendors that use them run in one lane, one after another. |
| **CVSS** | The 0–10 severity score of a CVE. An advisory's CVSS is the highest of its CVEs. |
| **CVSS override** | An analyst's own CVSS for an advisory (advisory page), shown instead of the vendor's; the severity follows it. |
| **CVE user / Delivery user / Control room user** | The three **roles**. CVE users can change everything; Delivery users are read-only; Control room users (control room managers) are read-only and can never be assigned work. |
| **Detected** | When *our* system first saw an advisory or a change of it (`advisory_events.detected_at`), not the vendor's date. |
| **Dev worktree** | A second checkout where changes are made and tested against the dev database. |
| **Dry run** | A run that reads and counts but saves nothing (`--dry-run`). |
| **Effective products** | The vendor's affected products with the analysts' overrides applied: the one product list everything counts on. |
| **Event** | A record that an advisory was **created** or **updated** (`advisory_events`, with the changed fields). |
| **Incomplete** | A collector that couldn't read its whole window (exit code 4). What it read is saved; the run counts as partial. |
| **Job run** | One run of an automatic job (window, catch-up, backup, product sync), table `job_runs`, for System Health. |
| **Lane** | A group of vendors in a window that run one after another. The three lanes run side by side (`LANES` in `app/services/scheduled_collection.py`). |
| **Lockout** | After 7 wrong passwords in a row an account is locked for 15 minutes. |
| **Lookback** | How many days back a collector reads (`lookback_days`). |
| **Monitored product** (monitoring ON) | A product the team cares about (`monitored_products.enabled`). Drives "Monitoring products", Today's CVEs, the Last 7 days card and the Priority queue filter. |
| **Not applicable** | Advisory status: concerns no client. No client work is shown for it. |
| **Override** | An analyst's correction of an advisory's product (`advisory_product_overrides`): change status / versions / remediation, hide a product, or add one. The vendor's data stays underneath. |
| **Partial** | A run that saved what it could but had issues; the next window tries again. |
| **Patch Calendar** | A trial feature (planned patch dates per item), off by default. |
| **Product** | A vendor's product (`products`), e.g. "FortiOS". Added by collectors, the daily product-list sync and the monthly product sync. |
| **Product sync (daily)** | In the first window of the day, each vendor's `add_*_products` script adds missing products from its official list. |
| **Product sync (monthly)** | The product-sync timer, 1st of the month: new product names from vendor lists and last month's advisories, added with monitoring off. |
| **Release** | One installed, read-only copy of a commit in `<install-dir>/releases/<time>-<commit>`; `current` points at the live one. |
| **Remediation time** | One time per client + advisory, entered when its CVEs become Updated (never for an Analysis only client). Reports: that time plus the advisory work time (vendor based: per advisory; client based: split equally between the clients with remediation Affected for the advisory); always 0 for Analysis only clients. |
| **Analysis only** | A client whose contract type is Analisi: no remediation time is asked or counted; analysis (2 h per client + advisory with an Affected CVE) counts as for every client. |
| **Remediation** | What fixes it (versions, KB, workaround), per product. On a client–vendor link, "Remediation" also means the client has a remediation contract for that vendor. |
| **Role** | `cve`, `delivery` or `control_room` (`users.role`); enforced by the API. |
| **Saved search** | A named set of Advisories filters, personal to its owner. |
| **Session** | A login (cookie `security_monitor_session`, 12 hours). Stored hashed in `user_sessions`. |
| **Severity** | Critical (≥ 9.0), High (≥ 7.0), Medium (≥ 4.0), Low (> 0): the band of the stored CVSS, for every vendor; without a score the vendor's rating, else empty. The vendor's own rating is shown next to it ("Cisco: Critical"). |
| **source_data** | The vendor's raw data of an advisory, kept as JSON for reference. A change only there isn't a "real" (visible) change. |
| **Stage** | The part of a client item someone is assigned to: **Review** (check the client; while Not checked / Reviewing) or **Scheduled** (install the update; stored as `update`; while Scheduled). |
| **System user** | The name `system` in the audit log for automatic changes (auto-completion, monthly product sync, role changes from the command line). |
| **Today's CVEs** | Advisories for monitored products that our system created or visibly updated today (Europe/Rome). |
| **Visible change** | An update that changed something people see (title, description, CVSS, severity, dates, CVEs, products). Only these count in Today's CVEs. |
| **Window** (update window) | A scheduled collection of all vendors: 07:30, 10:30, 13:30 Italian time, each reading the last 2 days. |
