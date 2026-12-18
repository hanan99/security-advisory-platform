# Architecture

## Components

| Component | What it is | Where it runs |
|---|---|---|
| **FastAPI API** (`app/`) | All data and rules: advisories, workflow, clients, users, login, audit log. JSON under `/api/...`, plus the login page `/login`. | The API service, as the app user, `127.0.0.1:8080`, 2 uvicorn workers, code from `<install-dir>/current`. |
| **Reflex dashboard** (`dashboard/`) | The web pages. A static frontend (React, built by `reflex export`) plus a Python backend that keeps each browser's page state over a WebSocket and calls the API for every read and write. | Frontend: static files in `<web-dir>`, served by nginx. Backend: the dashboard service, as the app user, `127.0.0.1:8082`, path `/_rx`, running from a copy owned by the app user in `<data-dir>/dashboard`. |
| **PostgreSQL** | Database `security_monitor`. Two logins: the app's (table owner, in `<config-dir>/backend.env`) and the limited collector role `security_monitor_collector` (in `<config-dir>/collector.env`). | Local server, port 5432. |
| **nginx** | The only public entry point (port 80). Checks the login for every page, API call and WebSocket before passing it on; set up by the nginx configuration in the deployment scripts. | Port 80. |
| **Collectors** (`app/collectors/`) | One class per vendor; reads the vendor's site / API and returns normalized advisories. | The collector service (timer) and the catch-up service (by hand): a throwaway systemd user (the collector user), collector role. |
| **Monthly product sync** | Finds new product names, adds them with monitoring off. | The product-sync service (timer), same user and role as the collectors. |
| **Backup** | Nightly `pg_dump` + restore test + rotation (7 kept). | The backup service (timer), as the app user, to `<backup-dir>`. |

### systemd units and timers

The deployment scripts install these as systemd units.

| Unit | Type | When |
|---|---|---|
| API service | always running | — |
| Dashboard service | always running | after the API |
| Collector timer → collector service | oneshot | 07:30, 10:30, 13:30 Europe/Rome |
| Catch-up service | oneshot | only by hand |
| Product-sync timer → product-sync service | oneshot | 1st of the month, 01:00 Europe/Rome |
| Backup timer → backup service | oneshot | 02:30 UTC (+ up to 10 min) |

All timers have `Persistent=true`: a run missed because the machine was off happens at the
next boot.

### Users and files on the server

| Path | Owner / mode | Contents |
|---|---|---|
| `<install-dir>/releases/<time>-<commit>/` | root, read-only | one installed release each (code + two virtualenvs) |
| `<install-dir>/current` | symlink | the live release |
| `<install-dir>/bun/1.4.0/` | root, read-only | the pinned bun used to build the frontend |
| `<install-dir>/playwright/` | root | Chromium for the Playwright collectors |
| `<config-dir>/` | root 0700 | `backend.env`, `reflex.env`, `collector.env` (0600), `keys/` (client-data keys) |
| `<data-dir>/dashboard` | app user 0700 | the Reflex backend's working copy |
| `<data-dir>/collect` (systemd StateDirectory) | collector user | lock files and product-sync state |
| `<web-dir>` | root, world-readable | the live frontend; older builds as `client.bak.<time>` |
| `<backup-dir>/` | app user 0700 | nightly database dumps (client data included) |
| `<data-dir>/frontend-cache` | build user | frontend build cache |

## How a request flows

```
Browser
  │  http://<server>/advisories        (page)
  │  ws  http://<server>/_rx/...       (page state)
  ▼
nginx :80 ──auth_request──► /_auth_check ──► API GET /api/auth/check (session cookie)
  │                                            200 → allowed     401 → not logged in
  │
  ├─ /login, POST /api/auth/login, POST /api/auth/logout ──► API :8080   (open, no check)
  ├─ /api/...      (checked) ──► API :8080
  ├─ /_rx/...      (checked) ──► Reflex backend :8082 ──► API :8080 (with the user's cookie)
  ├─ /assets/...   static files, no check (code and styles only)
  └─ /...          (checked) static page from <web-dir>
                   401 → 302 redirect to /login
```

1. **Login.** `/login` is an HTML page served by the API (`app/api/auth.py`). The form posts to
   `/api/auth/login`; on success the API creates a session (random token, stored hashed in
   `user_sessions`, 12 hours) and sets the cookie `security_monitor_session` (HttpOnly,
   SameSite=Lax), then redirects to `/`. Wrong passwords count toward the lockout.
2. **Every later request** passes nginx's `auth_request`: nginx asks the API's
   `/api/auth/check` with the browser's cookies. No valid session → 401 → a page request is
   redirected to `/login`.
3. **Pages**: nginx serves the static page; the page opens a WebSocket to `/_rx/` (also checked).
   The Reflex backend runs the page's event handlers (`dashboard/dashboard/states/`), which call
   the API at `SECURITY_MONITOR_API_URL` (default `http://127.0.0.1:8080`) and forward **only**
   the session cookie (`dashboard/dashboard/utils.py`, `api_client`).
4. **The API checks again**: every data route depends on `get_current_user` (401 without a
   valid session), and an app-wide guard (`enforce_write_permission`) refuses any
   POST/PUT/PATCH/DELETE the user's role doesn't allow (403, "Your account is read-only.").
   So the role is enforced on the server whatever the browser sends.
5. Client fields are decrypted only inside the API, with keys only the API service can read.

The API's interactive docs (`/docs`, `/redoc`, `/openapi.json`) are switched off.

## How collection works

### Windows

The collector timer starts the collector service at each window. It runs

```
python -m app.scripts.collect --since-days 2 --product-sync daily
```

as the throwaway collector user with the collector role. Every window collects **every
vendor** for the last 2 days, so a missed or failed window is covered by the next one.

`app/scripts/collect.py`:

1. Takes the lock `collect.lock` in the state directory. If another run (window or catch-up)
   holds it, this run is **skipped** (logged), never overlapped.
2. Records a `job_runs` row (`collection-window`, "running") for System Health.
3. Runs the vendors in **lanes** (`LANES` in `app/services/scheduled_collection.py`):

   | Lane | Vendors (in order) |
   |---|---|
   | `nvd-opencve` | ivanti, ruckus, rubrik, trendmicro, manageengine |
   | `sites-a` | microsoft, cisco, fortinet, citrix, vmware, paloalto |
   | `sites-b` | hpe, nutanix, qnap, veeam, commvault |

   Lanes run side by side; vendors in a lane one after another. All vendors that use NVD or
   OpenCVE (rate limited) are in the first lane, so they never run at the same time
   (`check_lanes` enforces it). The browser-based vendors (Citrix, HPE, ManageEngine, Nutanix)
   are spread so each lane runs at most one browser.
4. Each vendor runs in **its own process**: `python -m app.scripts.collect_vendor <slug> --since
   <UTC time> [--product-sync] --job-run-id <id>`. A vendor that crashes or hangs can't stop the
   others; after `--vendor-timeout` (60 minutes) its whole process group (browser included) is
   killed.
5. The vendor's collector is built for the window (`VendorJob.build_collector`):
   - `since`: the collector takes a start date (Microsoft, Ruckus);
   - `lookback`: a number of days, rounded up (most vendors);
   - `full`: always its own full range (Trend Micro, Veeam: a narrower window would change
     what a record contains).
6. `collector.fetch()` returns `AdvisoryRecord`s (`app/models/advisory.py`); problems with
   single items are recorded as **issues** and the rest goes on.
7. `save_advisory_records` saves the whole batch in **one transaction** (all or nothing for
   that vendor) and detects changes (below).
8. A `collector_runs` row records the vendor's result: `success`, `partial` (issues; what could
   be saved is saved) or `failed`, with counts and the issues text.
9. In the first run of the Europe/Rome day (`--product-sync daily`, the 07:30 window), the
   vendor's **daily product list sync** (`app/scripts/<vendor>/add_<vendor>_products.py`) adds
   missing products from the vendor's official list.
10. Exit codes of `collect_vendor`: 0 ok/partial, 1 failed, 2 partial with nothing fetched,
    3 product list sync failed, 4 incomplete (window not read to its end). The window logs
    `collection run finished` with each vendor's result, finishes its `job_runs` row (ok /
    partial / failed) and exits 1 if any vendor failed (the unit then shows as failed).

The unit's `TimeoutStartSec=170min` is a backstop for the whole window. A full window takes
about 10 minutes.

### Catch-up

The catch-up service (by hand only) runs
`app.scripts.collect --catch-up --margin-days 3 --product-sync always --vendor-timeout 0`:
each vendor starts from the start of its **last successful run minus 3 days** (or 2026-01-01
if it never succeeded), with no time limit. It shares the windows' lock. An "incomplete" run is
recorded as partial, so the next catch-up covers it again.

### Change detection and events

For every incoming record, `app/services/advisory_persistence.py`:

1. Finds the vendor (creates it if new) and the advisory by vendor + `advisory_id`.
2. Compares a snapshot of the stored advisory with the incoming one: title, description, CVSS,
   severity, published / updated dates (as UTC), CVEs with their scores, products with versions,
   remediation and status, and `source_data` (the raw vendor data).
3. Writes the advisory, its CVEs (`cves`, `advisory_cves`) and products (`products`,
   `advisory_products`). Links the vendor no longer lists are removed, except links added by the
   monthly product sync, and except Cisco records whose product details failed to load (then the
   existing links stay).
4. Writes an **event** (`advisory_events`):
   - new advisory → `created`;
   - existing and something changed → `updated`, with the changed fields (`old` / `new`) and
     `visible_change` = true unless **only** `source_data` changed;
   - nothing changed → no event.

   `detected_at` is when our system saw it. **Today's CVEs** and **Last 7 days** count only
   `created` and visible `updated` events of advisories for monitored products. The advisory
   page's Change history shows every event.

A record without an "updated" date gets its published date as updated date. Values JSON can't
hold (dates) in `source_data` are stored as text, so one odd raw field can't fail a batch.

Analyst corrections (product overrides, CVSS override, statuses) are not vendor changes: they
never create an event and never change the advisory's dates.

### Automatic advisory completion

An **Applicable** advisory with at least one affected client becomes **Completed** by itself
when every affected client is **Updated** for every CVE; it goes back to Applicable when a new
affected client appears or a client leaves Updated (`app/services/advisory_completion.py`).
These changes are audited as made by `system`. They run inside the API (on client changes),
never in the collector, which can't read client tables.

## Diagram

```
                ┌──────────────────────────── server ─────────────────────────────┐
                │                                                                 │
 Browser ──80──►│ nginx ──auth_request──► API :8080 (FastAPI, app user)           │
                │   │                       ▲   │  keys: LoadCredential (root-only)│
                │   ├─ static pages         │   ▼                                 │
                │   │  <web-dir>            │  PostgreSQL security_monitor        │
                │   └─ /_rx ► Reflex :8082 ─┘   ▲      ▲            ▲             │
                │            (app user)         │      │            │             │
                │                               │      │            │             │
                │  collect.timer (3×/day) ──► collect.py ──► 3 lanes ──► 17 vendor │
                │  catch-up (by hand)        (collector user, collector role)     │
                │                                     │                           │
                │  product-sync.timer (monthly) ──────┘          internet: vendor │
                │                                                sites, NVD,      │
                │  backup.timer (nightly, app user) ──► <backup-dir>              │
                └─────────────────────────────────────────────────────────────────┘
```

## Time zones

Everything is stored in UTC. The dashboard shows Italian time (Europe/Rome). "Today", "last 7
days", "last 30 days" and "overdue" are Europe/Rome days. Vendor times are converted to UTC when
collected (e.g. Citrix's times are UTC−7).

Dates are stored and sent to the API as ISO (`yyyy-mm-dd`). The dashboard shows them as
`dd-mm-yyyy` (`dd-mm-yyyy HH:MM`) for every user, never in the browser's locale:
`DATE_FORMAT` / `DATETIME_FORMAT` and the label helpers in `dashboard/dashboard/utils.py`, and one
date field, `components/date_field.py` (React side `dashboard/assets/date_field.js`), instead of the
browser's native date input (which follows the browser's language).
