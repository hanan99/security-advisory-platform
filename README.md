# Security Advisory Monitor

An internal web app for a managed-services security team. It collects security advisories from
16 vendors three times a day, shows which ones concern the products the team monitors, and
tracks the remediation work on each client: who checks it, who installs the update, and when
it's done.

**Stack:** Python · FastAPI (API) · Reflex (dashboard) · PostgreSQL · SQLAlchemy + Alembic ·
Playwright (browser-based collectors) · nginx + systemd (deployment)

> This repository is a public copy published for portfolio and demonstration purposes.
> All rights reserved; see [LICENSE](LICENSE).

## What it does

- **Automatic collection** from Cisco, Citrix, Commvault, Fortinet, HPE, Ivanti, ManageEngine,
  Microsoft, Nutanix, Palo Alto Networks, QNAP, Rubrik, Ruckus, Trend Micro, Veeam and VMware.
  It also falls back to NVD and OpenCVE where a vendor's own source is thin. Collection runs in
  three daily windows, with a catch-up after outages and change detection that marks advisories
  as new or updated and lists the changed fields.
- **Relevance:** it matches advisories against the monitored product list. A monthly product
  sync finds new product names and adds them with monitoring off.
- **Workflow:** analysts review each advisory, mark which clients are affected (per CVE), and
  then assign, schedule and close the work. A review queue, workflow board, personal workspace
  and patch calendar support this.
- **Reporting:** client- or vendor-based reports over any date range, with tables and charts,
  exported to PDF and Excel.
- **Operations:** an audit log ("Recent Changes"), a System Health page for the automatic jobs,
  and personal saved searches.

## Architecture

```mermaid
flowchart LR
    browser([Browser]) --> nginx[nginx<br/>login check on every route]
    nginx -->|/api| api[FastAPI API]
    nginx -->|/_rx WebSocket| reflex[Reflex dashboard backend]
    nginx -->|pages| static[Static dashboard frontend]
    reflex -->|calls with user's session| api
    api --> db[(PostgreSQL)]
    timer[[systemd timers<br/>3 windows a day]] --> collect[Collection runner]
    collect -->|one process per vendor,<br/>3 parallel lanes| collectors[Vendor collectors]
    collectors --> sources[(Vendor sites and APIs,<br/>NVD, OpenCVE)]
    collectors -->|limited DB role| db
```

## Engineering highlights

- **Fault-isolated collection:** each vendor runs in its own process with a timeout. Vendors are
  split into three parallel lanes, so rate-limited NVD/OpenCVE users never overlap and each lane
  runs at most one headless browser. A lock stops collection runs from overlapping.
- **Self-healing schedule:** every window re-reads the last two days, and a catch-up mode
  resumes each vendor from its last successful run. One failed run loses no data.
- **Change detection outside the collectors:** a single persistence layer compares each record
  with the stored advisory and records created/updated events with the changed fields.
- **Resilient HTTP:** a shared retry helper with backoff honours `Retry-After`, and collectors
  fall back to NVD or OpenCVE when a vendor source is down or incomplete.
- **Defence in depth:** authentication at nginx and again in the API, roles enforced on the
  server, field-level encryption with blind indexes for client data, and a limited database
  role for collectors.
- **Evolving schema:** 57 Alembic migrations, including data backfills and an
  encrypt-then-drop-plaintext migration.
- **Offline tests:** vendor parsers are tested against recorded fixtures and fake HTTP.

## Security design

- Login on every route, enforced by nginx (`auth_request`) and again by the API.
- Role-based access (CVE analyst / Delivery / Control room) enforced on the server: write
  requests from read-only roles are refused whatever the browser sends.
- Account lockout after repeated failed logins. Session tokens are stored hashed.
- Client data is encrypted at the field level in the database (encryption key plus a separate
  blind-index key). Audit entries never store client values.
- Collectors run as a dedicated system user with a limited database role, each vendor
  in its own process with a timeout.

## Repository layout

```
app/
  api/          FastAPI routers (advisories, clients, workflow, reports, auth, ...)
  collectors/   one collector per vendor, plus shared NVD / OpenCVE / CVSS / retry helpers
  services/     business logic (persistence, relevance, workflow, reports, crypto, ...)
  db/           SQLAlchemy models, session, encrypted column types
  scripts/      CLI entry points: collection, per-vendor runs, user admin, maintenance
alembic/        database migrations
dashboard/      Reflex web UI (pages, components, states) and the in-app guide
docs/           architecture, collectors, user guide, vendors and products, glossary
tests/          standalone test scripts with recorded vendor fixtures (no network)
```

## Running it locally

Requirements: Python 3, and PostgreSQL for anything beyond a quick look. Without
`DATABASE_URL`, the app uses a local SQLite file.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

export DATABASE_URL=postgresql+psycopg://user:password@localhost/security_monitor
export CLIENT_DATA_KEY_DIR=/path/to/keys   # client-data encryption keys (only needed for client data)
export NVD_API_KEY=...                     # optional, speeds up NVD requests

.venv/bin/alembic upgrade head
.venv/bin/python -m app.scripts.create_user          # interactive
.venv/bin/uvicorn app.main:app --port 8080
```

Dashboard, in a second environment:

```bash
cd dashboard
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/reflex run
```

Collection by hand:

```bash
.venv/bin/python -m app.scripts.collect --since-days 2            # all vendors
.venv/bin/python -m app.scripts.collect --since-days 2 --vendor fortinet
.venv/bin/python -m app.scripts.collect --catch-up                # from each vendor's last success
```

The Playwright-based collectors (Citrix, HPE, ManageEngine, Nutanix) also need a Chromium
install (`playwright install chromium`).

## Tests

Each test is a standalone script that uses recorded fixtures and fake HTTP, with no network
access:

```bash
.venv/bin/python tests/test_nvd.py
```
## My role

I designed and built this platform and ran it in production: requirements,
data model, vendor collectors, workflow, reporting, security, testing,
deployment and day-to-day operations.


## Documentation

Start at [docs/README.md](docs/README.md). The most useful pages are:

- [architecture.md](docs/architecture.md): components, request flow, how collection works
- [collectors.md](docs/collectors.md): sources, fallbacks, CVSS and severity rules per vendor
- [vendors-and-products.md](docs/vendors-and-products.md): adding a vendor, product matching
- [user-guide.md](docs/user-guide.md) and the
  [in-app guide](dashboard/docs/in-app-guide.md): every page and status
- [glossary.md](docs/glossary.md)

## License

All rights reserved. The code is shown for portfolio purposes only; see [LICENSE](LICENSE).
