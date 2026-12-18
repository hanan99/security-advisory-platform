# Security Advisory Monitor

An internal web app that collects security advisories from 16 vendors three times a day,
shows which ones concern the products the team monitors, and tracks the work on each client:
who checks it, who installs the update, and when it's done.

## Who uses it

- **CVE analysts** (role **CVE**): review new advisories, decide whether they apply, mark
  which clients are affected, assign and follow the work, correct product data. They can change
  everything in the app.
- **Delivery** staff (role **Delivery**): see everything, change nothing (read-only).
- **Control room** managers (role **Control room**): see everything, change nothing, and are
  never assigned work.
- **The administrator** (shell access to the server): installs releases, creates users,
  changes roles and schedules, checks the automatic jobs.

## Main features

- **Automatic collection** from Cisco, Citrix, Commvault, Fortinet, HPE, Ivanti, ManageEngine,
  Microsoft, Nutanix, Palo Alto Networks, QNAP, Rubrik, Ruckus, Trend Micro, Veeam and VMware: windows at 07:30, 10:30 and 13:30 Italian time, a catch-up after outages, change
  detection ("new" / "updated", with the changed fields).
- **Dashboard**: advisories of the last 30 days, client items in review / scheduled, applicable
  advisories, monitored products, Today's CVEs, the last 7 days, work in progress, Reports.
- **Advisories** list with filters (vendor, product, severity, CVSS, status, dates, detected
  today / last N days, monitoring products only) and personal saved searches.
- **Reports**: client or vendor based, any date range, chosen factors (counts, statuses, times,
  speed, people, per month, detail), tables and pie / bar charts, PDF and Excel export.
- **Advisory page**: workflow status, CVSS override, affected products with analyst corrections,
  potentially affected clients with per-CVE status and assignments, notes, change history.
- **Review Queue** (by advisory / by client), **Workflow** (all client items and who is on
  them), **My Workspace** (my items), **Calendar** (planned patches, trial, off by default).
- **Products** and **Vendors**: which products are monitored; new products found by the monthly
  product sync. **Clients**: contracts, contacts, managed vendors, related CVEs.
- **Recent Changes** (the audit log), **System Health** (are the automatic jobs working?),
  **Settings** (password, log out), light / dark mode on every page.
- **Security**: login on every route, account lockout, roles enforced on the server, client data
  encrypted in the database, a limited database login for the collectors, read-only code in
  `/opt`, nightly backups with a restore test.

## Documentation map

| Document | What's in it |
|---|---|
| [architecture.md](architecture.md) | Components, how a request flows, how collection works, diagram. |
| [user-guide.md](user-guide.md) | For analysts: every page, every status and what it means. |
| [../dashboard/docs/in-app-guide.md](../dashboard/docs/in-app-guide.md) | The Guide shown in the app (sidebar "Guide", /guide): the daily workflow step by step, every page, statuses, FAQ. Edit it there; it needs a dashboard deploy (frontend too). |
| [collectors.md](collectors.md) | Per vendor: sources and fallbacks, fields, CVSS and severity rules, windows, reliability, spot check, known problems. |
| [vendors-and-products.md](vendors-and-products.md) | Adding a vendor, how product names are matched and added, fixing a collector. |
| [glossary.md](glossary.md) | Terms: advisory, CVE, item, stage, window, catch-up, override, ... |

## Quick facts

- Components: the FastAPI API (port 8080), the Reflex dashboard backend (port 8082), nginx
  (port 80, the only public entry point) and PostgreSQL.
- Each release is installed read-only; secrets and client-data keys are readable only by root
  and the services that need them.
- systemd timers run collection (three windows a day), the nightly backup and the monthly
  product sync.
- Times: stored in UTC, shown in Italian time (Europe/Rome).
