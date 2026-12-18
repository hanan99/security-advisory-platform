# User guide (analysts)

The dashboard is at `http://<server>/`. Every page needs a login. Times are Italian time.

## Logging in, roles and the sidebar

- Log in with your **full name** (as the administrator created it) and your password. After 7
  wrong passwords in a row the account is locked for 15 minutes; the message is the same as for a
  wrong password. A session lasts 12 hours.
- **Roles**: **CVE** users can change everything. **Delivery** users see everything but can't
  change anything: edit buttons are hidden or disabled, and the server refuses any change with
  "Your account is read-only." The sidebar shows a Delivery badge next to their name.
  **Control room** users (control room managers) are read-only in the same way (Control room
  badge) and are never assigned anything: they aren't in the assignee lists and have no
  My Workspace.
- **Sidebar**: Dashboard, Advisories, Vendors, Clients, Products, Review Queue, Workflow,
  My Workspace (blue badge: items waiting for you), Calendar (only while the trial is on),
  Recent Changes, System Health (red badge: number of problems), Settings, Guide (the in-app
  guide, `dashboard/docs/in-app-guide.md`; the "?" next to a page's title opens its section).
- **Light / dark mode**: the sun / moon button at the top of the sidebar (and on the login
  page). Until you use it, your system setting decides; your choice is remembered in this browser.
- Lists keep their filters, sorting and page in the URL: a reload, a copied link or **Back**
  opens the list exactly as it was. Detail pages have a "Back to …" link that returns to the
  list you came from.
- Edit forms warn before you leave with unsaved changes ("Stay" / "Leave without saving").
- Dates are always shown and typed as **dd-mm-yyyy** (with a time: dd-mm-yyyy HH:MM), whatever
  your browser's language. Date fields take `21-10-2026` (also `21/10/2026`, `21.10.2026`,
  `21102026`) or a pick from the calendar (weeks start on Monday); text that isn't a date shows
  a message, isn't applied as a filter and can't be saved.

## Statuses

### Advisory status (one per advisory)

| Status | Meaning | Set by |
|---|---|---|
| **New** | Collected, nobody has looked at it yet. | default |
| **Reviewing** | An analyst is checking whether it concerns any client. Every client that has the vendor shows up as a client item to check. | analyst |
| **Applicable** | It concerns at least one client; client work is under way. | analyst |
| **Not applicable** | It concerns no client. No client work is shown for it. | analyst |
| **Completed** | Every affected client is Updated for every CVE. | automatic (also by hand) |

An Applicable advisory with at least one affected client becomes **Completed by itself** when the
last affected client is Updated for every CVE, and goes **back to Applicable** if a new affected
client appears or a client leaves Updated. These changes show in Recent Changes as made by
`system`. With no affected clients an advisory never completes by itself.

### Client status (per client and CVE)

Only a client marked **affected** for a CVE has a status:

| Status | Meaning |
|---|---|
| **Reviewing** | Being checked (the start status when you mark a client affected). |
| **Scheduled** | The update is planned. |
| **Updated** | The update is installed. |

**All CVEs of the advisory together**: setting one CVE of an advisory to Reviewing, Scheduled or
Updated for a client sets every other CVE of that advisory for that client to the same status at
once (advisory page, client page, Workflow, My Workspace, Calendar). CVEs marked **Not affected**
(by hand or automatic) stay Not affected; all the others (Not checked, Reviewing, Scheduled,
Updated) take the new status, a Not checked one becoming Affected. Another advisory with the same
CVE keeps its own status. Ticking **Affected** alone (no status chosen) changes only that CVE.
Scheduled opens the scheduling dialog once (one date for all of them); Updated opens the time popup
once (one remediation time; the Delivery and Analysis only rules below apply). Recent Changes shows
one line for the change (with how many CVEs); the permanent workflow history records each CVE's
change. An item change (Workflow, My Workspace, Calendar) on an advisory whose CVEs are all Not
affected for the client is refused. **The same procedure everywhere**: every place goes through the
same code (`app/services/item_status.py`; the dashboard's `states/status_change.py`), so the same
change gives the same result from any page: the same scheduling dialog, the same time popup
(starting at 0h 0m, with the Done on field), the same rules, the same Recent Changes line and
history, and the note popup for every CVE the change marks Affected. There is no separate "Mark as
updated?" confirmation any more: the time popup is the confirmation (Cancel changes nothing). The
bulk "Mark all Affected / Not affected" uses the same per-CVE code as the ticks (one Recent Changes
line for the whole action).

Setting **Updated** opens the **Remediation time** popup (every place: advisory page, client
page, Workflow, My Workspace, Calendar): **one** time for the client on that advisory, whatever
the number of CVEs (the popup names the CVEs becoming Updated). Setting another CVE of the same
client + advisory Updated later asks again, filled in with the time so far, and replaces it (still
one time). **Analysis only clients** (contract type **Analisi** on the client page) have no
remediation time at all: setting them Updated asks for no time but shows a small **"Mark as
Updated?"** confirmation (the same on every page; Cancel changes nothing), the server refuses a time
sent anyway,
and Reports always count remediation 0 for them (a time stored earlier stays in the database but
isn't shown or counted). Every other contract type (Analisi+Remediation, PatchingManagement, Nessun
contratto, Non rinnovato, or none) keeps remediation. The client's current contract type counts,
also for past reports. **Assigned to Delivery**: when the person
on the item's Scheduled stage is a Delivery user, the time is optional: the popup still opens and
says "Assigned to Delivery: time optional", Save works with the field empty or 0 (no time saved,
remediation 0 in Reports), and a time entered is saved as usual. The server enforces the same rule
on every Updated path; with a CVE user on the Scheduled stage, or nobody, the time is still
required. Delivery users themselves still can't change statuses. Under the time, **Done on** (optional):
when the update was really done, if it wasn't now (e.g. work done last week and recorded today):
a date, today or earlier (never later), and optionally a time slot (the Calendar's slots, Lunch
break included, or Whole day). Left empty, nothing changes: the moment you save counts. One date
per client + advisory (all its CVEs); CVEs set Updated at different times: the last Done on entered
counts. Not offered when the item has a planned date (Calendar trial): the planned date stays the
date of the update. Change or remove it with the time-spent pencil on the advisory page (empty it
and save; for an Analysis only client the pencil shows only the Done on, no time field — as the
time popup isn't shown when it's set Updated, only the confirmation, that is where its Done on is
entered). It's removed by
itself when the item has no Updated CVE left or gets a planned date.
Every change is in the permanent workflow history (when it was recorded and the Done on date) and
in Recent Changes (dates only).

**Times recorded per CVE before 2026-11-19** were added up into the one remediation time per
client + advisory (migration e6b2d9f4a8c1; nothing lost, report totals the same). The workflow
history keeps the old per-CVE rows; new changes are recorded per client + advisory ("Remediation
time" in Recent Changes).

### Item status (one advisory + one client)

The Workflow page, My Workspace and the Review Queue's "By client" view show one row per
advisory and client. Its status is the **least advanced** status over the advisory's CVEs
(Reviewing < Scheduled < Updated), so "Updated" means Updated for every CVE. Also:

- **Not checked**: nothing recorded yet for this client and advisory.
- **Not affected**: every recorded CVE is marked not affected.
- **Open** = Not checked, Reviewing or Scheduled.

### Stages and assignments

Each item has two stages, each with its own assignee:

- **Review** (checking the client): the current stage while the item is Not checked or Reviewing.
- **Scheduled** (installing the update): the current stage while the item is Scheduled.
- Done (Updated / Not affected): no current stage.

Anyone with the CVE role can assign anyone (themselves included), reassign or unassign. Only
clients that have the advisory's vendor can be assigned. The dropdown shows who assigned it and
when ("by …, 12.10").

## Dashboard (`/`)

| Card | What it counts | Click opens |
|---|---|---|
| **Advisories (last 30 days)** | Advisories published **or** updated in the last 30 Europe/Rome days (today included). | Advisories with the "Last 30 days" preset |
| **In review** | Client items whose status is Reviewing. | Workflow, status Reviewing |
| **Scheduled** | Client items whose status is Scheduled. | Workflow, status Scheduled |
| **Applicable** | Advisories with status Applicable (waiting for client updates). | — |
| **Monitoring Products** | Products with monitoring on. | Products, "Monitoring" |
| **Patches this week** | Trial only: planned patches this week. | Calendar, week view |
| **Today's CVEs** | Advisories for monitored products that our system **created or visibly updated today** (vendor raw-data-only changes don't count). Newest 3, with New/Updated, detected time, status, CVEs, CVSS. | Advisories, "Detected today" + "Monitoring products only" |
| **Last 7 days** | The same rule over the last 7 days, today included. | Advisories, "Detected in the last 7 days" + monitoring only |
| **Work in progress** | Open items someone is assigned to on the current stage, all employees, newest assignments first (scrolls). | Workflow, "All employees (assigned)", Open |
| **Reports** | Two big buttons: **Client based report** and **Vendor based report**. | Reports, with that base chosen |

## Advisories (`/advisories`)

Every collected advisory, 20 per page.

- **Search**: advisory ID, title or CVE id (part of it is enough).
- **Vendors**: tick one or several (a checklist).
- **Severity**, **Min CVSS**, **Status** (advisory status), **Product** (part of a product name;
  uses the corrected product list).
- **Published** from–to and **Updated** from–to. With both ranges set, an advisory matches if it
  was published **or** updated in them. **Last 7 days** / **Last 30 days** set both ranges.
- **Sort by** published or updated date, newest or oldest first.
- **Monitoring products only**: only advisories that concern a product with monitoring on (and
  not marked not-affected).
- Filter chips you get from dashboard links: **Detected today**, **Detected in the last N
  days**, **Priority queue** (monitoring products, CVSS ≥ 7.0). Remove them with their ×.
- **Save current search**: a name for the current filters. **Saved searches** (next to it) lists
  yours: click one to open it, the bin deletes it. Saved searches are **personal**: nobody else
  sees yours.
- **Clear filters** resets everything.

## Advisory page (`/advisories/<id>`)

- **View on vendor site** (top): the vendor's own page.
- **Header**: vendor, advisory id, title, CVSS and severity, published / updated / detected
  dates, source type.
- **Workflow**: the advisory status (see [Statuses](#statuses)).
- **CVSS override**: type your own score and save; it replaces the vendor's everywhere (severity
  follows it) and shows who set it and when. **Clear** goes back to the vendor's.
  **N/A (no score)** shows "CVSS N/A": not counted as CVSS >= 7, last in CVSS sorts.
- **Manual severity** (Critical / High / Medium / Low / None): always wins over the vendor's
  rating and the CVSS severity; collector runs never change it. **Clear** goes back.
- **CVEs** of the advisory.
- **Description**: collapses to 6 lines, "Show more" opens it.
- **Affected Products** (from the vendor, with your corrections). Each product shows status,
  affected versions, not affected / fixed versions and remediation, and a **Monitoring** badge
  if monitored. CVE users can:
  - **Edit** a product: your values replace the vendor's (the vendor's stay underneath; an
    "edited" mark shows them on hover);
  - **Hide** a product the vendor listed wrongly (listed under "Hidden by analysts (N)");
  - **Revert to vendor data** (drops your correction);
  - **Add product**: search the vendor's products, set status / versions / remediation.
  Corrections never count as vendor updates (no event, dates unchanged) and are in Recent Changes.
- **Potentially affected clients**: every client that has this vendor, one row per CVE, with the
  client's status in this advisory (a CVE also in another advisory has its own status there):
  - Analysis / Remediation: the client's contract for this vendor;
  - **Affected**: tick when the CVE affects the client (it starts as Reviewing); untick for
    not affected;
  - **Status**: Reviewing / Scheduled / Updated, set on all the client's CVEs of this advisory
    at once (not the Not affected ones; see Client status). Setting **Updated** opens the time
    popup (its Cancel changes nothing), as everywhere else;
  - **Review** and **Scheduled**: who is on each stage (per client, the same on all its CVE rows);
  - trial only: the planned date with "Change" / "Cancel schedule".
- **Analyst Notes**: add, edit, delete your notes (the author is always the logged-in user).
- **Change history**: every time our system detected a change: when, Created / Updated, and the
  changed fields (old → new). Changes of the vendor's raw data only are marked "Not counted"
  (they don't appear in Today's CVEs).

## Review Queue (`/review-queue`)

Advisories still in the workflow: **New**, **Reviewing** or **Applicable**. Two views:

- **By advisory**: tabs New / Reviewing / Applicable, one row per advisory (vendor, CVEs, CVSS,
  severity, published, updated). Click a row to open the advisory.
- **By client**: one row per affected client and advisory, with the client status (the least
  advanced over the advisory's CVEs) and the **Review** / **Scheduled** assignees, which you can
  change right there. Extra filters: **client** and **client status** (Still open = Reviewing or
  Scheduled; Reviewing; Scheduled; Updated; All).

Both views share the filters: vendor, severity, min CVSS, monitoring products only, published /
updated ranges with the Last 7 / 30 days presets.

## Workflow (`/workflow`)

Who is working on which client for which advisory: every client item that is in play — someone
is assigned, it has a client status, or its advisory is Reviewing / Applicable (then every client
with the vendor). Items of **Not applicable** advisories and **Not affected** items are not listed.

- **Employee**: All employees; All employees (assigned) — someone is on the current stage (the
  dashboard's Work in progress); My current items — I'm on the current stage; Assigned to me
  (any stage); Unassigned — nobody on the current stage; or one person.
- **Status**: Open (not done) (default), All statuses, or one status. Also **Client**, **Vendor**.
- **Group by employee**.
- Columns: advisory, CVEs, client, client status, Review and Scheduled assignees (the person on
  the current stage is highlighted), last change.

## My Workspace (`/workspace`)

Your items: you're assigned to their **current stage** (Review while Not checked or Reviewing,
Scheduled while Scheduled). The sidebar badge shows how many.

- Change an item's **status** right in the list: it's set for **all** the advisory's CVEs for
  that client but the Not affected ones (a Not checked CVE becomes affected). **Updated** opens
  the time popup, as everywhere else.
- Filters: client, client status, stage (Both stages / Review / Scheduled).
- **Show done**: also the items where your stage is finished (Done: Review once it's past
  Reviewing; Done: Scheduled once it's Updated), newest first. Not affected items aren't shown.

## Reports (`/reports`)

Every role (CVE, Delivery, Control room) can build and export reports; reports only read data.
The dashboard's **Reports** block opens this page with the base already chosen.

1. **Base**: **Client based** (one, several or all clients) or **Vendor based** (one, several or
   all vendors). The page opens with every client (or vendor) ticked; untick the ones you don't
   want. **All** ticks every box (with a search typed, only the ones shown), clicking it again
   unticks them; **None** unticks them. The count shows above the list, e.g. "26 of 27 selected".
   The report uses exactly the ticked ones; with nothing ticked, Run report and the exports are
   off ("Select at least one"). The result and the PDF / Excel header say "All clients" / "All
   vendors" when every one is ticked, otherwise the chosen names (A-Z; more than 10: the first 10
   and "+N more").
2. **Date range** (dd-mm-yyyy): Last 30 days, This month, Last month, This quarter, This year or
   Custom (typing a date makes it Custom). **Filter on**:
   - **Advisory published date**: advisories published in the range (the collected date when the
     vendor gives none), with all their work, whenever it was done.
   - **Date of the work**: client + advisory pairs with work in the range (status changes, times,
     assignments, planned dates, notes), whatever the advisory's date. Time factors then count
     only work in the range: analysis by the first decision, remediation by when the time was
     recorded, published → Updated by when it became Updated.
   Default: work date for client based, published date for vendor based. Reports read the
   permanent workflow history and the report dates, never Recent Changes (kept 7 days).
3. **Factors** (checkboxes):
   - Client based, per client: advisories and CVEs that concerned the client (its vendors'
     advisories) per vendor; per severity; Critical / High still open; client status counts (Not
     checked, Affected, Not affected, Not affected automatic, Reviewing, Scheduled, Updated); open
     vs done items; planned dates and overdue (Calendar trial only); unassigned open items;
     remediation, analysis and total time; average published → first decision, published →
     Updated, Scheduled → Updated (days); who worked on it (current Review / Scheduled people,
     status changes, items handled, analysis and remediation time per person, see below); per month; detail list (each advisory + CVE with severity,
     CVSS, status, dates, time).
   - Vendor based, per vendor: advisories and CVEs; per severity; workflow status counts (New,
     Reviewing, Applicable, Not applicable, Completed); manual severity / CVSS; Critical / High
     still open; clients that have the vendor; affected clients, not affected clients, updated
     clients (three separate checkboxes, each adds only its own column and its bars in the Clients
     per vendor chart; that chart shows all three when none is ticked);
     remediation, analysis and total time (the advisory work time is part of remediation; there is
     no separate factor for it any more); averages; who worked on it; per month;
     detail list (each advisory with its counts; its remediation includes its advisory work time).
4. **Charts**: pie charts for shares (advisories per vendor, severity, statuses), bar charts for
   comparisons (per client / per vendor, time, per month). Tick the ones you want: a new report starts
   with Advisories per vendor, Time per client and Remediation (hours) per vendor ticked (client
   based) or Advisories per vendor and Remediation (hours) per vendor (vendor based). There is no chart
   that only counts advisories and CVEs per client or per vendor: those numbers are in the summary
   table (Advisories, CVEs). Per-vendor charts, both bases (client based: the chosen clients'
   vendors), on screen, in the PDF and as real Excel charts:
   - **Remediation (hours) per vendor**: bar chart, one bar per vendor (remediation as below).
   - **Total CVEs reported per vendor**: pie chart, each slice labelled with the vendor and its
     percentage (e.g. "Fortinet 29%"). Reported = the CVEs in the report (affecting the chosen
     clients / vendors in the date range, after the status filters).
   - **CVE trend**: per vendor one small bar per month of the date range (one colour per month, a
     legend with the month names) plus a line with each vendor's total. A CVE counts in one month:
     with Advisory published date its advisory's published month; with Date of the work the month
     of its first work in the range (a decision, Updated, a time recorded), else the advisory's
     first work in the range. Colours repeat after 12 months; the legend names every month.
   Pies leave out vendors with 0 (they stay in the tables). Count axes use whole numbers.
5. **Filter by status** (both bases; nothing ticked in a group = all statuses):
   - **Advisory status**: New, Reviewing, Applicable, Not applicable, Completed: only advisories
     whose current workflow status is ticked.
   - **Client status** (per client CVE): Not checked, Reviewing, Scheduled, Updated, Not affected
     (by hand or automatic): only the client CVEs with a ticked status.
   Both groups work together. Everything follows them: tables, charts, times (Analysis needs an
   Affected CVE left; Remediation counts only the kept CVEs' time), the detail list, PDF and
   Excel. The filter is shown on the result and printed in the PDF / Excel header next to the
   date range. **Default**: Advisory status **Completed** and Client status **Updated** are ticked
   when the form opens (Reports page, the dashboard buttons, the client page's Report section).
   You can change them; **Clear** unticks all (= every status), **Reset to default** ticks
   Completed + Updated again.
6. **Run report**: the tables (they scroll sideways; the detail list shows its first 500 rows) and
   the charts. **Export PDF** (title, base, choices, date range, factors, generation date and
   user, tables and charts; detail list up to 5,000 rows) or **Export Excel** (a Report sheet,
   one sheet per table with numbers as numbers, times in hours, and real Excel charts). Files are
   built on request and never kept on the server. Reports write nothing at all: neither running
   one nor exporting it is recorded (nothing in Recent Changes).
7. **Columns** (above the summary table and the detail list): a checkbox for every column the
   report has, in the table's order, with **Select all** / **Select none**. The first column
   (client or vendor) is always shown. Unticking hides the column at once, without running the
   report again; **Export PDF** / **Export Excel** then hold only the ticked columns, in the same
   order. Default: every column ticked. The choice is kept in this browser for the next report of
   the same base (client based and vendor based each have their own); a column that a later report
   adds (another factor) starts ticked. **Reset to default** ticks every column of that table again
   and forgets the choice.
8. **Vendor filter** (client based detail list): click the **Vendor** column header for a dropdown
   with every vendor in the list, each with a checkbox, and **Select all** / **Unselect all**. All
   are ticked for each new report. Unticking a vendor hides its rows at once, without running the
   report again; the header shows a small filter icon while some vendors are hidden. **Export PDF**
   / **Export Excel** then hold only the ticked vendors' rows in the detail list (with a "Vendors
   shown" note). Only the detail list is filtered: summary tables and charts stay as they are.
   Hiding the Vendor column (Columns) sets the filter aside. On screen the detail list shows its
   first 500 rows before the filter; the exports filter all rows.

**Times**: **Remediation** = the one remediation time per client + advisory (entered when its CVEs
become Updated) + the **advisory work** time (the pencil on the advisory page), which is always
remediation. **Analysis only** clients (contract type Analisi): remediation always 0, and no share
of the advisory work. Vendor based: each advisory's work time is added to its vendor's
remediation. Client based: it isn't tied to a client, so it is split equally between the clients
with remediation that were Affected for that advisory (all clients that have the vendor, not only
the chosen ones: 3h on an advisory with 3 affected clients = 1h each; Analysis only clients left
out); if no such client was Affected it isn't counted in client reports (vendor reports still
count it). With Date of the work it counts when it was entered (client based, that client +
advisory is then in the report). With a client status filter, an item's time counts when one of
its kept CVEs is Updated. The client detail list shows the item's time on its first CVE row only
(a column sum stays the total). **Analysis** = a
fixed 2 hours (setting `REPORT_ANALYSIS_MINUTES`) per client + advisory (never per CVE) with at
least one CVE Affected (Reviewing, Scheduled or Updated), for every contract type, Analysis only
included; Not affected (by hand or automatic) and Not checked never count. **Total** = remediation + analysis. **Done on**: a client + advisory with a Done on date was updated
then: Published → Updated, per month and the detail list's Updated date use it, and with **Date
of the work** its update, its times and the Done on count on that date (not on the day they were
entered). **Who worked on it**: time is credited to the assigned person, not to whoever clicked:
remediation time to the person on the Scheduled stage of that client + advisory when it was set
Updated, analysis time to the person on the Review stage at the first decision (both from the
permanent workflow history); nobody assigned then: the stage's current assignee; none either: the
user who recorded it (analysis: who made the first decision); the advisory work time (or a
client's share of it) to the person who entered it. **Items handled** = the items
credited to the person. Status changes stay with who really made them. The table's note says so,
on screen and in the PDF / Excel. Client counts per vendor: affected = at least one CVE affected;
updated = all its affected CVEs Updated; not affected = none affected and at least one marked Not
affected.

## Calendar (`/calendar`) — trial

Only while the Patch Calendar trial is switched on (otherwise the link is hidden and the page
says "Not found"). Planned patches by month, week or day: client, advisory and its CVEs, when, and
who it's for. Week and day are a time grid like Outlook's: hours 08:00–18:00 on the left, each
slot's entry at its real time and height (one block per slot; the 12:30–14:00 Lunch break is 1.5
hours tall), "whole day" entries in a row above the hours. Entries at the same time sit side by
side with equal widths; more than 4: the first 3 and "+N more" (the list of all of them). The page
scrolls sideways on small screens; month view is unchanged. Filters: Person (Everyone / Only mine / a person), Client, Vendor, Client status
(Scheduled / Updated / Overdue). Marks: "Overdue" (planned day before today and not Updated),
"Scheduled not assigned". An Updated item without a planned date but with a **Done on** date
shows on that day and slot as "Updated (Done on)" (no slot: the day's row above the hours); its
details say "Done on" instead of "Planned". Click an entry for its details, notes, **Change date**
and **Cancel schedule**. While the trial is on, making an item Scheduled opens the scheduling dialog to pick a
day and one or more time slots: 08:30–10:30, 10:30–12:30, Lunch break 12:30–14:00, 14:00–16:00,
16:00–18:00, or Whole day (the four 2-hour slots, 08:30–18:00).

## Products (`/products`)

All collected products and whether they're monitored.

- **Show**: All products, Monitoring (default), Not monitoring, **New products** (added by the
  latest monthly product sync). New products start with monitoring **off**.
- **Sort by**: Vendor, Product, Monitoring first. Search, rows per page (25 / 50 / 100).
- **Monitor** switch per product (CVE users). The vendor name opens the vendor page.
- "Added automatically" shows products the monthly sync added and where it found them.

## Vendors (`/vendors`)

The 16 vendors. A vendor's page shows:

- its **products** with a search, **Monitoring ON / OFF** per product and **Monitor all
  products** (CVE users);
- the **clients** that have this vendor, with Analysis, Remediation and remediation notes.

## Clients (`/clients`)

The CVE customers. List with search and rows per page; **Add client** (CVE users).

A client has: customer name (required), contract number (must be unique), contract type
(Analisi, Analisi+Remediation, Nessun contratto, Non rinnovato, PatchingManagement), priority
(High / Medium / Low), annual contract fee, contract start / end, **contacts** (one is
**Primary**), **managed vendors** ("technologies") with Analysis, Remediation, SLA remediation
(free text, e.g. "CVSS > 9.0") and remediation notes, and general notes.

The client page shows all of it, **Edit client** (asks to confirm), **Delete client** (asks to
confirm; also deletes its contacts and vendor links), and **Recent related CVEs**: every
CVE of every advisory of the client's vendors, with the client's affected flag and status, Review
/ Scheduled assignees and last change. Each column has a menu to sort and filter (vendor, CVSS,
severity, status, dates, assignee). You can set a status from here too: the same as on the advisory
page (every CVE of that advisory for the client, the same popups).

**Report** (just before Recent related CVEs, collapsed: click the arrow to open it): the Reports
page's client based report for this client only, with the same choices: date range and presets,
Filter on (published / work date), Filter by status, factors, charts, the **Columns** chooser,
**Run report**, **Export PDF** and **Export Excel**. The result and the files are exactly what the
Reports page gives with only this client ticked (the header names the client); column choices are
remembered the same way. **Open in Reports** opens the Reports page with this client ticked. Every
role can use it; it only reads data.

Client data is encrypted in the database and never appears in Recent Changes.

## Recent Changes (`/activity`)

The audit log: time, user, action, type, item and change. Filter by type (Workflow, Client CVE,
Clients, Products) and by analyst name. Automatic changes appear as `system` (auto-completion,
products the monthly sync added: "Product added automatically: <product> (<vendor>)", role
changes). For clients only the fact and ids are shown, never names, contract data or notes;
client and vendor names are looked up when the page is shown.

**Search by CVE**: type a CVE number in the search box (e.g. `CVE-2026-12345`, or part of it like
`2026-12345`; not case-sensitive, spaces ignored) and press Enter or **Apply**. It lists the
entries about that CVE itself (client status, time spent, version notes) and about the advisories
that contain it (advisory status, CVSS, severity, advisory work, assignments, Done on, planned
dates and their notes, products, bulk changes). It works with the type and analyst filters and
the paging, and searches all 7 days on the server, not only the page shown. At least 4 digits;
something that matches more than 300 advisories asks you to type more. Nothing found: "No changes
for this CVE in the last 7 days". Only CVE and advisory ids are searched, never client data.

## System Health (`/system-health`)

Whether the automatic jobs work. "All systems OK" or "Problems found (N)" with the list. Sections:

- **Next runs**: next collection window, window times, next backup, next product sync.
- **Nightly backup**: last run, duration, last successful, restore test passed, backups kept.
- **Monthly product sync**: last run, products added, link to the new products.
- **Vendors**: each vendor's last run, last successful run, status, error; the name links to the
  vendor's own advisories page.
- **Collection windows**: the last 20 windows and catch-ups; click one for each vendor's result.

It flags: a vendor with no successful run in 24 hours, no successful backup in 26 hours, no
successful product sync in 32 days, a scheduled window with no run, a run that never finished
("interrupted"). **Partial** (amber) means the vendor saved what it could and the next window
tries again; **failed** (red) needs a look.

## Settings (`/settings`)

Your user name, **Log out**, and **Change password** (at least 12 characters, different from the
current one). Changing it logs out your other sessions; wrong current passwords count toward the
lockout.
