<!--
The in-app Guide (sidebar "Guide", route /guide), rendered by
dashboard/dashboard/pages/guide_page.py. Edit this file and redeploy the
dashboard (frontend too) to change the page.

Format:
- "## Title {#id}" and "### Title {#id}" start a section; the id is the
  link target (/guide#id) and must stay stable: pages link to some of
  them (the "?" buttons). The search box filters these sections.
- "{#id .calendar-only}" on a heading: the whole section is shown only
  while the Patch Calendar trial is on.
- Lines between "<!-- calendar-only -->" and "<!-- /calendar-only -->":
  shown only while the trial is on.
- "<!-- flow -->" on its own line: the status flow diagram.
- Text before the first "##" is not shown (this comment).

KEEP IN SYNC with dashboard/docs/in-app-guide.it.md (Italian, the
"Italiano" switch): the same sections, in the same order, with the same
ids, ".calendar-only" flags, calendar-only blocks and flow marker.
tests/test_in_app_guide.py fails otherwise. Change both files together.
-->

## 1. The daily workflow {#daily-workflow}

This is how we handle an advisory, from the moment the system finds it to the moment every
affected client is updated.

<!-- flow -->

In short:

1. **Find** the new and updated advisories (Dashboard, Advisories page).
2. **Review** each one: which clients are really affected? Assign them.
3. **Schedule** the update with each affected client.
4. **Complete**: mark each client Updated and enter the time spent.
5. Advisories that concern nobody: **Not applicable**.

### a. Finding new advisories {#finding-advisories}

The system collects advisories from the vendors three times a day (07:30, 10:30 and 13:30
Italian time). Start your day on the **Dashboard**.

1. Look at **Today's CVEs**: advisories that our system found or saw change **today**, for
   **monitored products only** (products with monitoring switched on, see
   [Products and monitoring](#products-page)).
2. Look at **Last 7 days** for the same over the last week (today included), e.g. after a day
   off.
3. Each row shows a label:
   - **New**: our system saw this advisory for the first time in that period.
   - **Updated**: the vendor changed something people can see (title, description, CVSS,
     severity, dates, CVEs or products). Changes in the vendor's raw data only don't count.
4. **Detected** is when *our system* noticed the advisory or the change, not the vendor's
   publish date. **Status** is the advisory's current status in our workflow.
5. The cards show at most 3 rows. Click **Show all** to open the Advisories page with exactly
   the advisories the card counts.
6. Click an advisory to open its page and review it.

On the **Advisories** page you can also look for advisories yourself: search by advisory ID,
title or CVE, and filter by vendor, severity, minimum CVSS, status, product, published and
updated dates, and **Monitoring products only**. See [Advisories](#advisories-page).

### b. Reviewing an advisory {#reviewing-advisory}

Open the advisory and read it: the **description**, the **CVEs**, the **CVSS** and severity, and
the **Affected Products** (which versions are affected and how to fix them). Then:

1. Set the **Workflow** status (top bar) to **Reviewing**, so the others know you are on it.
2. Go to **Potentially affected clients**. These are all the clients that have this vendor, one
   row per client and CVE. Being in this list does **not** mean they are affected.
3. For each client and CVE, check whether the client really uses an affected product and
   version. Each row has two choices side by side, **Affected [ ]   Not affected [ ]**; at most
   one is ticked:
   - It does: tick **Affected**. The client's status starts as **Reviewing**.
   - It doesn't: tick **Not affected**. "by <name>, <date>" shows under it, and the row turns grey
     and moves to the end of the list.
   - While one is ticked, the other is greyed out and can't be ticked. To change your mind,
     untick the ticked one first: the row is back to not checked and both can be ticked again.

   Not affected clients don't count for completion. Delivery and Control room see the choices
   but can't change them.
   After ticking **Affected** a **Note** opens (optional; **Skip** saves nothing): free text,
   e.g. the client's current version and the one to update to. The small icon next to
   **Affected** opens it again; hover it to see the note's beginning. It is per client and CVE in this
   advisory, also shown on the client page, My Workspace and Workflow, with who changed it last.
   Unticking **Affected** hides it (it is kept and shows again when ticked). Delivery and Control
   room can read it.
   **Many rows at once**: **Mark all as Not affected** or **Mark all as Affected** in the
   card's header, or the **⋯** menu next to a client's name (**All CVEs Affected** / **All CVEs
   Not affected**, that client only). See [Advisory page](#advisory-page).
4. Set the advisory to **Applicable** once at least one client is affected. If no client is
   affected, set it to **Not applicable** (see [step e](#not-applicable)): the clients you
   haven't checked are then marked **Not affected** for you.
5. For each affected client choose who checks it in **Review** (the Review stage), e.g. yourself.
   You choose per client: the same person shows on all of that client's CVE rows.
6. Later, when the update is planned, choose who installs it in **Scheduled** (the Scheduled
   stage).

The people you assign see the item in their **My Workspace** and in the sidebar's blue badge.
You can also assign from the Review Queue's **By client** view.

### c. Scheduling the update {#scheduling}

After you have emailed the client and agreed on when the update will be installed:

1. Set the client's status to **Scheduled**: on the advisory page or the client's page (on any
   CVE row), or for the whole item in My Workspace or on the Workflow page. Either way **every CVE
   of the advisory for that client** becomes Scheduled at once, except the ones marked **Not
   affected** (by hand or automatic), which stay Not affected; Not checked ones become Affected.
2. Make sure someone is assigned in **Scheduled**.

<!-- calendar-only -->
With the **Calendar** switched on, setting Scheduled opens the **scheduling dialog**:

1. Pick the day on the small calendar. The numbers on the days show patches already planned that
   day (hover to see them).
2. Click one or more **time slots**: 08:30–10:30, 10:30–12:30, **Lunch break** 12:30–14:00,
   14:00–16:00, 16:00–18:00 (they don't have to be next to each other), or **Whole day**
   (08:30–18:00) for the four 2-hour slots. Whole day leaves the Lunch break as it is: it already
   covers that time, so with it the date is just "whole day". Click a slot again to unselect it. On today, slots that are already over can't be chosen. A slot that says
   "2 other patches in this slot" already has patches planned then (hover to see them). Add a
   **short note** if you want.
3. Click **Schedule** (at least one slot is needed). The status and the date are saved together;
   **Cancel** saves nothing.

The date belongs to the client's whole item (all the advisory's CVEs for that client):

- The dialog opens **once** and the date applies to every CVE of the item (they all become
  Scheduled together).
- Updated keeps the date. It goes away once none of the item's CVEs is Scheduled or Updated.

The planned date then appears (e.g. "30-10-2026 08:30–10:30, 14:00–16:00" or "30-10-2026 whole
day") on the client row, in My Workspace, on the Workflow page, on the
**Calendar** page and in the dashboard's **Patches this week** card. To move it, use **Change
date**; if the update is called off, use **Cancel schedule** (the client goes back to Reviewing).
<!-- /calendar-only -->

### d. Completing {#completing}

When the update is installed at the client:

1. Set the client's status to **Updated** (on the advisory page, the client's page, My
   Workspace or the Workflow page). Every CVE of the advisory for that client becomes Updated at
   once (not the Not affected ones). It works the same from every page (advisory page, client page,
   My Workspace, Workflow, Calendar): the same popups, the same result.
2. A **Remediation time** popup opens with **one** field for the client on this advisory,
   however many CVEs (it names the CVEs becoming Updated). Enter the hours and minutes you
   spent (more than 0, at most 99h 59m). Nothing is saved until you click **Save**.
   - Setting another CVE of the same client and advisory Updated later asks again, filled in
     with the time so far: saving replaces it (still one time).
   - Each advisory has its own time for the client: a CVE in several advisories is counted in
     each advisory's own time.
   - **Analysis only** clients (contract type **Analisi**): no remediation time at all. Setting
     them Updated asks for no time: a small **"Mark as Updated?"** confirmation opens instead
     (the same on every page; Cancel changes nothing). Reports always show remediation 0 for them.
   - **Assigned to Delivery**: when the person on the client's **Scheduled** stage is a Delivery
     user, the popup says "Assigned to Delivery: time optional" and **Save** works with the field
     empty (or 0): no time is saved (0 in Reports). A time you enter is saved as usual. With a CVE
     user on the Scheduled stage, or nobody, the time is still needed.
   - **Done on** (optional, under the time): when the update was really done, if it wasn't now,
     e.g. work done last week and recorded today. A date (today or earlier, never later) and,
     if you like, a time slot (the Calendar's slots, Lunch break included, or Whole day). Left
     empty, nothing changes: the moment you save counts. It's one date for the client and the
     advisory (all its CVEs); if you set CVEs Updated at different times, the last Done on
     entered counts. It isn't offered when the client already has a planned date in the
     Calendar: the planned date stays the date of the update.
3. When **every affected client is Updated for every CVE**, the advisory becomes **Completed**
   by itself. You don't need to change the advisory status.

The advisory's top bar shows **Time spent so far** (once Completed: **Time spent (total)**).
Hover or click it for the breakdown per client (one time each), with who entered it and when.

- **Advisory work**: time spent on the advisory itself and not on one client, e.g. the
  analysis. Click the **pencil** next to Time spent to set it (0 to 99h 59m). It's added to the
  total. In **Reports** it always counts as **remediation** time (see Reports).
- To correct a client's time, click the pencil next to the time on that client's first CVE row.
  The same popup shows the client's **Done on**: change it, or empty it and save to remove it. The
  breakdown shows it next to the client ("done on 12-11-2026"). For an **Analysis only** client
  the row says "Analysis only: no remediation time" and the pencil only changes the **Done on**.
- Times entered per CVE before 19-11-2026 were added up into the one time per client and
  advisory (nothing lost).

### e. Advisories that don't concern us {#not-applicable}

If no client is affected, set the advisory's Workflow status to **Not applicable**. It leaves the
Review Queue and no client work is shown for it on the Workflow page or in My Workspace. To close
many at once, use the Advisories page's [bulk change](#bulk-status).

**The clients are marked Not affected for you.** Before saving, a confirmation says what will
happen, e.g. "19 clients (38 client + CVE rows not checked yet) will be marked Not affected" and
"2 clients have work on this advisory; they keep their status".

- Every client with this vendor gets its **not checked** CVEs marked **Not affected**, by you,
  now.
- A client with **any work** on the advisory keeps everything as it is: an Affected CVE
  (Reviewing, Scheduled or Updated), someone assigned, recorded time, a note or a planned date.
- CVEs someone already marked Not affected by hand stay theirs.
- Set the advisory to any **other status** (or **Undo** a bulk change) and exactly these rows go
  back to not checked. A row you changed by hand in the meantime is yours and stays.
- Only a person's Not applicable does this; the automatic closing below doesn't.
- Advisories that were already Not applicable got the same marks once. Those closed by the
  go-live clean-up show **by system (go-live cleanup)**.

An advisory you set to Not applicable **stays** Not applicable. Only advisories that the
**system** closed can come back to **New** by themselves:

- Old advisories closed in bulk at go-live come back when the vendor publishes a visible update
  (their Not affected marks go back to not checked too).
- If automatic closing is switched on, an advisory whose vendor **no client has** is closed when
  it arrives; its page says "Not applicable automatically: no client has this vendor" next to
  the status. It comes back when a client gets that vendor, or when the vendor updates it and a
  client now has the vendor.

These changes appear in [Recent Changes](#recent-changes) as made by **system**, except the
automatic closing itself (it would fill the page; reopening does appear).

## 2. The app, page by page {#pages}

The sidebar on the left opens every page. On a narrow screen open it with the menu button at the
top. Lists keep their filters, sorting and page in the address, so a reload, a copied link or the
browser's Back opens them as they were. Detail pages have a **Back to …** link.

### Dashboard {#dashboard}

At the top, five numbers (Advisories (last 30 days), In review, Scheduled, Applicable,
Monitoring Products). Below them the cards, in rows of two: **Today's CVEs** | **Work in
progress**, **Last 7 days** | **To check**, then **Reports**. On a narrow screen they are
one column in that order. The list cards show a few rows in a box that scrolls; **Show all**
opens the full list.

| Card | What it shows | Click |
|---|---|---|
| **Advisories (last 30 days)** | Advisories published or updated by the vendor in the last 30 days. | Advisories, "Last 30 days" |
| **In review** | Client items with status Reviewing. | Workflow, Reviewing |
| **Scheduled** | Client items with status Scheduled. | Workflow, Scheduled |
| **Applicable** | Advisories with status Applicable (waiting for client updates). | — |
| **Monitoring Products** | Products with monitoring on. | Products, Monitoring |
| **To check** | New advisories that at least one client could be affected by (a client has the vendor; monitoring not needed), newest detected first. Shows how many clients, never which. | Show all: Advisories, "Has potentially affected clients" + New |
| **Today's CVEs** | Advisories for monitored products that our system found or saw change today (see [Finding new advisories](#finding-advisories)). | Show all: Advisories, "Detected today" |
| **Last 7 days** | The same over the last 7 days. | Show all: Advisories, "Detected in the last 7 days" |
| **Work in progress** | Open items someone is assigned to, all employees, newest assignments first. | Show all: Workflow |
| **Reports** | Two big buttons: **Client based report** and **Vendor based report**. | [Reports](#reports), with that base chosen |

**Workflow status in the lists** (CVE users): the rows of **Today's CVEs**, **Last 7 days** and
**To check** have a small **Status** dropdown, see [Status dropdown in lists](#list-status).

<!-- calendar-only -->
With the Calendar switched on there is also **Patches this week** (last row, next to
Reports): the
patches planned this week (Monday to Sunday) with date and time, client, advisory, who installs
it and its status in the Calendar's colours (Scheduled blue, Updated green with a check mark,
Overdue red), and how many are overdue in all. **Show all** opens the Calendar's week view.
<!-- /calendar-only -->

### Advisories {#advisories-page}

Every collected advisory, 20 per page, newest first.

- **Search**: advisory ID, title or CVE (part of it is enough).
- **Vendors** (tick one or more), **Severity**, **Min CVSS**, **Status**, **Product** (part of a
  product name).
- **Published** from–to and **Updated** from–to. With both set, an advisory matches if it was
  published **or** updated in them. **Last 7 days** / **Last 30 days** fill both.
- **Sort by** published, updated or detected date (when our system last saw a real change),
  newest or oldest first.
- **Monitoring products only**: only advisories about a product with monitoring on.
- **Has potentially affected clients**: only advisories whose vendor at least one client has.
- Chips from the dashboard links (**Detected today**, **Detected in the last 7 days**,
  **Priority queue**, **Has potentially affected clients**): remove them with their ×.
- **Save search** (CVE users): give the current filters a name. **Saved searches** (next to it,
  everyone) lists yours: click one to open it, the bin deletes it. Saved searches are personal.
- **Export PDF** (top right, everyone): every advisory of the current search, all pages, in the
  list's order, with the filters written at the top. Up to 5,000 advisories; with more, narrow
  the filters.
- **Clear filters** resets everything.
- **Status** dropdown on each row (CVE users): change one advisory's workflow status without
  opening it, see [Status dropdown in lists](#list-status).
- **Select** (CVE users): change the workflow status of many advisories at once, see
  [Changing many advisories at once](#bulk-status).

### Status dropdown in lists {#list-status}

On the dashboard cards **Today's CVEs**, **Last 7 days** and **To check**, and on each row of the
**Advisories** page, CVE users can change an advisory's workflow status straight from the list:

- Choose **New**, **Reviewing**, **Applicable**, **Not applicable** or **Completed**, the same
  five as on the advisory page.
- It works exactly like the **Workflow** dropdown on the advisory page: the same history and
  Recent Changes line; **Not applicable** asks you to confirm first, with how many clients will be
  marked Not affected, and another status later undoes those marks (see
  [step e](#not-applicable)); **Applicable** with every affected client already Updated becomes
  **Completed** straight away.
- Clicking the dropdown doesn't open the advisory; click elsewhere on the row for that.
- The row changes at once: an advisory that is no longer New leaves **To check**, and the card
  counts update.
- Delivery and Control room see the status as a badge, as before.
- In selection mode (**Select**) the rows show the badge; use the bar to change many at once.

### Changing many advisories at once {#bulk-status}

On the **Advisories** page (CVE users):

1. Search and filter until the list shows the advisories you mean.
2. Click **Select** (next to Search / Clear filters). Checkboxes appear on the rows and a bar
   above the list.
3. Tick rows one by one, or use the bar: **Select all on this page (N)** or **Select all N
   advisories in this search** (every page, exactly the list's filters). **Clear selection**
   unticks everything. Rows you tick stay selected when you go to another page of the same
   search; a different search clears them.
4. Click **Set workflow status…** and choose **New**, **Reviewing**, **Applicable**, **Not
   applicable** or **Completed** (the same five as on the advisory page). Confirm "Set N
   advisories to …?".

What happens:

- At most **2,000** advisories per change; with more, narrow the search.
- With **New** or **Not applicable**, advisories with **client work** (a client status, someone
  assigned, recorded time, a note or a planned date) are **skipped**. The message says how many
  ("12 have client work and were not changed"); **Show them** lists them with links.
- Advisories already at that status are left alone.
- Not applicable marks the clients Not affected exactly as a single change does (see
  [step e](#not-applicable)).
- Each advisory gets its own line in its history; **Recent Changes** shows **one** line for the
  whole change, e.g. "Hanna set 85 advisories to Not applicable".
- **Undo** on the result message, for **10 minutes** and only for you: everything goes back to
  its previous status, except advisories someone changed since or that got client work since.
- You stay in selection mode with nothing selected, ready for the next change. **Done** hides the
  checkboxes again.

### Advisory page {#advisory-page}

Everything about one advisory. See [Reviewing an advisory](#reviewing-advisory) for how to use it.

- **Top bar**: vendor, advisory ID, title and source type; CVSS and severity; Published,
  Updated and Detected dates; the **Workflow** status; **Time spent** (see
  [Completing](#completing)). **View on vendor site** opens the vendor's page.
- **Severity**: one rule for every vendor: the CVSS band of the score shown (0.1–3.9 Low,
  4.0–6.9 Medium, 7.0–8.9 High, 9.0–10 Critical). Without a score (or 0.0) it is the vendor's own
  rating, else empty.
- **Vendor's own rating**: next to the severity, in grey, the vendor's rating when it gives one,
  e.g. **Cisco: Critical** or **Microsoft: Important**. It can differ from ours (Cisco rates
  some 8.1 advisories Critical; ours is High).
- **Base score** (Palo Alto): the CVSS and severity are the ones on Palo Alto's page, its CVSS-BT
  score (base + exploit maturity, usually lower than the base score). The CVSS base score is
  shown next to it in grey, e.g. **CVSS 4.6 Base 8.2**. If Palo Alto later reports an exploit, the
  score goes up and the advisory shows as **Updated**. A CVSS override or manual severity still
  wins.
- **Grey notes under the status**:
  - "Not applicable automatically: no client has this vendor" (see
    [step e](#not-applicable)).
  - "From the Fortinet RSS feed; details pending": Fortinet's details (affected versions, per-CVE
    scores, fixes) haven't arrived yet; the system fills them in on a later run.
  - "From CERT alert(s) (…)" (VMware): built from national CERT alerts while Broadcom's site can't
    be read. "CVSS from NVD": the score is NVD's; "details pending": no score yet.
- Choosing **Not applicable** asks you to confirm first, with how many clients will be marked Not
  affected (see [step e](#not-applicable)).
- **CVSS override** (CVE users): click **Edit** next to the CVSS to enter your own score. It
  replaces the vendor's everywhere and the severity follows it. Tick **N/A (no score)** when
  the advisory has no real score: it shows **CVSS N/A**, doesn't count as CVSS ≥ 7 (Priority
  queue, Min CVSS) and comes last when sorting by CVSS. **Clear** goes back to the vendor's.
- **Severity** (CVE users): click **Edit** next to the severity badge and pick Critical, High,
  Medium, Low or None. A manual severity always wins, over the vendor's rating and over the
  severity from the CVSS; vendor updates never change it. Without one, CVSS N/A takes the
  vendor's own rating (else None). **Clear** goes back to the calculated / vendor severity.
- Both show a **manual** badge and "set by … on …". They are in the audit log and the workflow
  history, but are not vendor updates: the advisory doesn't appear in Today's CVEs for them.
- **CVEs**: the CVE IDs of the advisory.
- **Description**: the vendor's text. Long lists and texts scroll inside their box; **Show all**
  opens the full box (also for Affected Products and the clients).
- **Affected Products**: each product with its status, affected versions, not affected / fixed
  versions and remediation, and a **Monitoring** badge if we monitor it. CVE users can **Edit**
  a product (your values replace the vendor's), **Hide** one the vendor listed by mistake,
  **Revert to vendor data**, or **Add product**. These corrections don't count as vendor updates.
- **Potentially affected clients**: every client with this vendor, one row per CVE: the client's
  **Analysis** and **Remediation** contract for this vendor, the **Affected** / **Not affected**
  choices (see [Reviewing an advisory](#reviewing-advisory)), the client **Status**, the time spent, and who is on **Review** and
  **Scheduled**. A status chosen on one row goes to all the client's CVEs of this advisory
  (not the Not affected ones); ticking **Affected** alone changes only that row. Setting Updated
  asks for the time (the popup is the confirmation: Cancel changes nothing). Rows marked Not
  affected come last, lighter (also on the client page, the Review Queue and Workflow), with who
  marked them and when ("by system (go-live cleanup)" for those of the go-live clean-up). These
  are this advisory's statuses: a CVE that is also in another advisory has its own there.
- **Marking many rows at once** (CVE users): in the clients card's header, **Mark all as Not
  affected** or **Mark all as Affected**; for one client, the **⋯** menu next to its name (**All
  CVEs Affected** / **All CVEs Not affected**). It also **changes earlier decisions**:
  - **Not affected**: not checked rows, and Affected rows still at **Reviewing**, become Not
    affected (by you, now). Rows at **Scheduled** or **Updated** (planned or done) stay as they are.
  - **Affected**: not checked rows, and **Not affected** rows (also the automatic ones from Not
    applicable), become Affected at Reviewing. Rows already Affected stay at their status.
  - Notes and recorded times on the rows are kept and don't stop a row from changing.
  - A confirmation says exactly what happens first, e.g. "Mark 28 rows of Fake Client as Not
    affected? 27 are currently Affected (Reviewing) and will be changed. 0 Scheduled / Updated rows
    stay as they are."
  - No note is asked for (add notes per CVE afterwards). The advisory's completion and **To check**
    update as for a single change.
  - Each row is in the history; Recent Changes shows **one** line, e.g. "Hanna marked 540 rows of
    VMSA-2026-0007 as Not affected (9 clients)". Automatic completion and the dashboard update as
    usual.
- **Analyst Notes**: notes for the team. CVE users can add, edit and delete them.
- **Change history**: every change our system detected, with the old and new values. "Not
  counted" means only the vendor's raw data changed (it doesn't appear in Today's CVEs). A
  renamed advisory shows e.g. "Advisory ID: BROADCOM-38288 → VMSA-2026-0007" (a VMware advisory
  first known from CERT alerts gets its real ID).

### Review Queue {#review-queue}

The advisories still in progress: **New**, **Reviewing** or **Applicable**. Two views:

- **By advisory**: tabs New / Reviewing / Applicable, one row per advisory. Click a row to open
  it. A good place to see what nobody has looked at yet (the New tab).
- **By client**: one row per affected client and advisory, with the client's status and who is
  on **Review** and **Scheduled**. You can change the assignees right here. Extra filters:
  client and client status (**Still open** = Reviewing or Scheduled).

Both views share the filters: vendor, severity, min CVSS, monitoring products only, published /
updated dates.

A client item's status is the **least advanced** over the advisory's CVEs: "Updated" means
Updated for all of them.

### My Workspace {#my-workspace}

Your own to-do list: the items where **you** are assigned to the **current stage**:

- the Review stage while the item is Not checked or Reviewing;
- the Scheduled stage while it is Scheduled.

The blue badge next to My Workspace in the sidebar shows how many there are.

Columns: **Client**, **Vendor**, **Advisory**, **CVEs** (as on Workflow), **Client
status**, **Stage** (Review or Scheduled) and **Assigned** (when). The list scrolls inside its
card, also sideways on a small screen.

- Change an item's **status** right in the list. It's set for **all** the advisory's CVEs for
  that client. Scheduled may open the scheduling dialog (Calendar on), Updated opens the Time
  spent popup.
- Filters: client, client status, stage (Both stages / Review / Scheduled).
- **Show done** also lists the items where your stage is finished, newest first.
- Click the advisory to open it.

### Workflow {#workflow-page}

Who is working on which client for which advisory, for the whole team. It lists every client item
that is in play: someone is assigned, it has a client status, or its advisory is Reviewing or
Applicable. Not applicable advisories and not affected clients are not listed.

- **Employee**: All employees; All employees (assigned); My current items; Assigned to me (any
  stage); Unassigned; or one person.
- **Status**: Open (not done) by default, All statuses, or one status. Also **Client** and
  **Vendor**, and **Group by employee**.
- Columns: **Client**, **Advisory**, **CVEs**, **Client status**, **Review** and **Scheduled**
  (who), **Last change** and **Vendor**.
- **CVEs**: one per line, its note icon (CVEs marked Affected) right after it, filled when there's
  a note. With more than 3, the first 3 and "+N more" under them; click it to see them all,
  **Show less** to close.
- The item's current stage is highlighted.
- CVE users can change an open item's status here (same rules as My Workspace).
- CVE users **assign** right in the table: the **Review** and **Scheduled** dropdowns list the
  people who can be assigned (CVE and Delivery, never Control room) and **Unassigned**. It saves
  at once, as on the advisory page: the assignee sees it in My Workspace and their badge.
  Delivery and Control room see the names only.

### Calendar {#calendar .calendar-only}

The planned patches by **month**, **week** or **day**: client, advisory and its CVEs, when, and
who it's for. Use **Previous**, **Today** and **Next** to move; click a day's name to open that
day.

- **Week** and **day** look like Outlook: the hours (08:00–18:00) on the left, and each slot's
  entry at its real time and height (08:30–10:30 starts at half past 8, the Lunch break is 1.5
  hours tall). An entry with two slots shows one block per slot. **Whole day** entries are in a
  row at the top, above the hours. On a small screen the page scrolls sideways.
- Entries at the same time sit **side by side**, sharing the width (two: half each, three: a third
  each), never on top of each other. With more than 4, the first 3 are shown and **+N more** opens
  the list of all of them; click one for its details. The whole-day row works the same way.
- **Month** shows each day's first entries and "+N more" (opens the day).

- Each entry shows its status by colour, icon and label (the legend above the calendar):
  - **Scheduled** (blue, calendar icon): planned, not done yet.
  - **Updated** (green, check mark): done; it stays on its planned date. A client set Updated
    without a planned date but with a **Done on** date shows on that day and slot, as
    "Updated (Done on)" (without a slot: in the day's row at the top).
  - **Overdue** (red, warning icon): the planned day is before today and the client isn't Updated
    yet.
- Filters: **Person** (Everyone, Only mine, Scheduled not assigned, or one person), client,
  vendor, client status (all three by default, or only Scheduled, Updated or Overdue).
- **Scheduled not assigned**: nobody is on the Scheduled stage.
- Click an entry for its details and notes: for an Updated one also when it was marked Updated
  and by whom, and the remediation time (one for the item). From there CVE users can **Change
  date**, **Mark as Updated** (asks for the remediation time, not for Analysis only clients),
  **Cancel schedule** and add notes. **Open the
  advisory** opens its page.

The Calendar is a trial: it's only there while it is switched on.

### Clients and the client page {#clients}

**Clients** lists our CVE customers with their contacts (primary first, the first 3 and "+N
more") and technologies. Search, **Sort by** (Name A→Z / Z→A, Priority High→Low / Low→High;
clients without a priority last) and rows per page at the top; CVE users can **Add client**.

Click a client to open its page:

- **Contract information**: contract number and type, priority, annual fee, start and end.
- **Contacts**: name, email, phone. A contact needs at least one of them (an email must look
  like one). A primary contact is optional: **Make primary** / **Remove primary** in the Add and
  Edit forms; at most one.
- **Managed technologies** (vendors): for each vendor whether we do **Analysis** and
  **Remediation**, the **SLA remediation** (e.g. "CVSS > 9.0") and remediation notes. Only
  clients with a vendor appear in that vendor's advisories.
- **Report** (just before Recent related CVEs, collapsed; click the arrow): the same report as the
  [Reports](#reports) page in Client based mode, for this client only. Same choices (dates, Filter
  on, Filter by status, factors, charts, Columns), **Run report**, **Export PDF** and **Export
  Excel**, and the same numbers and files. **Open in Reports** opens the Reports page with this
  client ticked. Everyone can use it; it only reads data.
- **Recent related CVEs**: every CVE of the advisories of the client's vendors, with whether the
  client is affected, its status, the Review / Scheduled people and the last change. Each column
  has a menu to sort and filter. CVE users can change the **Affected** / **Not affected** choice
  (as on the advisory page) and the status here too.
- CVE users can **Edit client** and **Delete client** (both ask to confirm).

### Vendors {#vendors-page}

The vendors we collect from. Click **Manage vendor** to open a vendor's page:

- its **Products**, with a search, **Monitoring ON / OFF** per product and **Monitor all
  products** (CVE users);
- the **Clients** that have this vendor, with Analysis, Remediation and the remediation notes.

### Products and monitoring {#products-page}

All collected products and whether we **monitor** them. Monitoring decides what appears in
Today's CVEs, Last 7 days and "Monitoring products only".

- **Show**: All products, Monitoring (default), Not monitoring, **New products** (added by the
  monthly product sync; they start with monitoring off, so check them).
- **Sort by** vendor, product or monitoring first; search; rows per page.
- The **Monitor** switch per product (CVE users).

### Reports {#reports}

Summaries of the advisories and the client work, as tables and charts, exported as PDF or Excel.
Everyone can use them (CVE, Delivery, Control room); reports only read data. Open them from the
sidebar or from the dashboard's **Reports** block (**Client based report** / **Vendor based
report**, with that base already chosen).

1. Pick the base: **Client based** or **Vendor based**. Every client (or vendor) starts ticked:
   untick the ones you don't want. **All** ticks every box (with a search typed, only the ones
   shown); click it again, or **None**, to untick them. The count shows above the list (e.g.
   **26 of 27 selected**). The report uses exactly the ticked ones; with none ticked, Run report
   and the exports are off (**Select at least one**). The result and the PDF / Excel header say
   **All clients** / **All vendors** when every one is ticked, otherwise the chosen names (more
   than 10: the first 10 and "+N more").
2. Pick the **Date range** (Last 30 days, This month, Last month, This quarter, This year, or
   type dates: Custom) and what it **filters on**:
   - **Advisory published date**: advisories published in the range, with all their work.
   - **Date of the work**: work done in the range (status changes, times, planned dates),
     whatever the advisory's date. Times count only work in the range.
3. Tick the **Factors** (grouped: Advisories, Status, Time, Speed, People, Trend, Detail) and the
   **Charts** (pie: shares, bar: side by side). Ticked at the start: Advisories per vendor, Time
   per client and Remediation (hours) per vendor (client based); Advisories per vendor and
   Remediation (hours) per vendor (vendor based). The advisories and CVEs per client or per vendor
   are in the summary table (no chart for them). Per-vendor charts (both bases; client based: the
   vendors of the chosen clients):
   - **Remediation (hours) per vendor**: a bar per vendor, the remediation time below.
   - **Total CVEs reported per vendor**: a pie, each slice with the vendor and its share (e.g.
     "Fortinet 29%"). The CVEs in the report: of the chosen clients / vendors, in the date range,
     after the status filters.
   - **CVE trend**: per vendor one small bar per month of the date range (each month its own
     colour, the legend names the months) and a line with the vendor's total. With **Advisory
     published date** a CVE counts in its advisory's published month; with **Date of the work** in
     the month of its first work in the range.
   Pies leave out vendors with 0 (they stay in the tables).
4. Optional, **Filter by status** (nothing ticked in a group = all):
   - **Advisory status** (New, Reviewing, Applicable, Not applicable, Completed): only advisories
     with that status. E.g. only **Completed**: the whole report uses only Completed advisories.
   - **Client status** (Not checked, Reviewing, Scheduled, Updated, Not affected): only the client
     CVEs with that status. E.g. only **Updated**: only Updated client CVEs, their time included.
   Both groups can be used together. The filter is shown on the result and in the PDF / Excel
   header. **Completed** and **Updated** are ticked when the form opens; change them as you like.
   **Clear** unticks all (= every status), **Reset to default** ticks Completed + Updated again.
5. **Run report**: the tables (scroll sideways; the detail list shows its first 500 rows) and the
   charts. **Export PDF** or **Export Excel** downloads the same report (Excel: one sheet per
   table and real charts). Nothing is kept on the server, and nothing is recorded: running or
   exporting a report doesn't appear in Recent Changes.
6. **Columns** (above the summary table and the detail list): tick the columns you want to see
   (**Select all** / **Select none**). The client or vendor column is always shown. Unticking
   hides a column at once, no need to run the report again, and the PDF / Excel export then holds
   only the ticked columns, in the same order. All columns are ticked by default; your choice is
   kept in this browser for the next report of the same base (client based or vendor based).
   **Reset to default** shows every column of that table again.
7. **Vendor filter** (client based detail list): click the **Vendor** column header to choose
   the vendors (a checkbox each, **Select all** / **Unselect all**). All are ticked for each new
   report. Unticking a vendor hides its rows at once, no need to run the report again; a small
   filter icon in the header shows that some vendors are hidden. The PDF / Excel detail list then
   shows only the ticked vendors. Summary tables and charts don't change.

The times:

- **Remediation**: the one remediation time per client + advisory **plus** the **advisory work**
  time (the pencil on the advisory page), which always counts as remediation. **Analysis only**
  clients (contract type Analisi): always 0. Vendor based: each advisory's work time is added to
  its vendor. Client based: it isn't tied to one client, so it is split equally between the
  clients with remediation **Affected** for that advisory (e.g. 3h with 3 affected clients = 1h
  each, also when you choose only one of them; Analysis only clients don't get a share). If no
  such client was Affected, it isn't counted in client reports (vendor reports still count it).
  With **Date of the work** it counts when it was entered. The detail list (client based) shows
  the client's time on its first CVE row of the advisory.
- **Done on**: a client with a Done on date counts as updated on that date (Published → Updated,
  per month, the detail list's Updated date), and with **Date of the work** its update and times
  count on that date, not on the day they were entered.
- **Who worked on it** (per person): time is credited to the **assigned person**, not to whoever
  clicked. Remediation time goes to the person on the **Scheduled** stage when the client was set
  Updated; the analysis time (2 h) to the person on the **Review** stage at the first decision.
  If nobody was assigned then: the current assignee of that stage; if there is none either: the
  person who recorded it. The advisory work time goes to the person who entered it. **Items
  handled** counts the items credited to each person. **Status changes** stay with who really
  made them.
- **Analysis**: a fixed 2 hours per client + advisory (never per CVE) with at least one CVE
  **Affected** (Reviewing, Scheduled or Updated), for every contract type (Analysis only too). Not
  affected (by hand or automatic) and Not checked never count.
- **Total**: remediation + analysis. (There is no separate "Advisory work time" factor any more:
  it is part of remediation.)

Vendor based, per vendor, a client counts as **affected** with at least one CVE affected,
**updated** when all its affected CVEs are Updated, **not affected** when none is affected and at
least one is marked Not affected. In the **Clients** factors these are three separate
checkboxes (**Affected clients**, **Not affected clients**, **Updated clients**): each adds only
its own column, and its bars in the **Clients per vendor** chart (with none ticked the chart shows
all three).

### Recent Changes {#recent-changes}

What was changed in the app in the **last 7 days** (older entries are removed every night):
time, user, action, type, item and change. Filter by type (Workflow, Client CVE, Clients,
Products), by analyst and by **CVE**. Automatic changes are shown as **system** (an advisory completed or
reopened by itself, products added by the monthly sync). For clients only the fact is shown,
never contract data or notes.

- **Search by CVE**: type a CVE number (e.g. CVE-2026-12345, or part of it like 2026-12345; upper
  or lower case, spaces don't matter) and press Enter or **Apply**. You get the changes about that
  CVE (client status, time spent, notes) and about the advisories that contain it (status, CVSS,
  severity, assignments, Done on, planned dates, products, bulk changes). It works with the other
  filters and searches the whole 7 days, not just the page you see. Type at least 4 digits. If
  nothing matches: "No changes for this CVE in the last 7 days".
- A bulk change is **one** line ("Hanna set 85 advisories to Not applicable · 12 with client
  work not changed"), and its undo another; they are under **Workflow**.
- The clients marked Not affected by a Not applicable are not listed one by one: the advisory's
  own line covers them (each one is in the advisory's history).
- Marking many client rows at once on the advisory page is **one** line too ("Hanna marked 540
  rows of VMSA-2026-0007 as Not affected (9 clients, 27 changed from Affected)"), under **Client
  CVE**; each row is in the advisory's history.

### System Health {#system-health}

Whether the automatic jobs work: collection, nightly backup, monthly product sync and the audit
log clean-up. At the top: **All systems OK** or **Problems found (N)** with the list. The red
badge next to System Health in the sidebar shows the number of problems.

| Colour | Meaning |
|---|---|
| **Green** | OK: the last run succeeded. |
| **Yellow** (amber) | Partial: the vendor saved what it could; the next window tries again. Usually no action needed. |
| **Red** | Failed or interrupted, or overdue (no successful run in 24 hours, even without a recorded failure). Tell the administrator. |
| Blue | Running now. |
| Grey | Never run yet. |

Grey notes next to a vendor explain a run that isn't a problem:

- **via CERT alerts (Broadcom blocked)** (VMware): Broadcom's site couldn't be read, but the CERT
  alerts covered the window. Green.
- **Details pending for N** (Fortinet): advisories saved from the RSS feed while their details
  couldn't be fetched yet. Yellow (partial) until the details arrive; not overdue, because the
  feed was read.

Sections: **Next runs**, **Nightly backup**, **Monthly product sync**, **Audit log retention**,
**Vendors** (each vendor's last run and error) and **Collection windows** (the last 20; click one
for each vendor's result). **Refresh** checks again.

### Settings {#settings}

- Your user name and **Log out**.
- **Change password**: at least 12 characters and different from your current one. Your other
  sessions are signed out.
- **Light / dark mode**: the sun / moon button at the top of the sidebar. Until you use it, your
  computer's setting decides; your choice is remembered in this browser.

## 3. Statuses and roles {#statuses}

| Status | Applies to | Meaning | Set by |
|---|---|---|---|
| **New** | Advisory | Collected; nobody has looked at it yet. | the system |
| **Reviewing** | Advisory | An analyst is checking which clients it concerns. | analyst |
| **Applicable** | Advisory | It concerns at least one client; client work is under way. | analyst |
| **Not applicable** | Advisory | It concerns no client. | analyst (or the system, see [step e](#not-applicable)) |
| **Completed** | Advisory | Every affected client is Updated for every CVE. | automatic |
| **Reviewing** | Client + CVE | The client is affected and being checked. Start status when you tick Affected. | analyst |
| **Scheduled** | Client + CVE | The update is agreed and planned. | analyst |
| **Updated** | Client + CVE | The update is installed (one remediation time per client + advisory; none for Analysis only clients). | analyst |

Only an **affected** client has a client status. For each client + CVE in an advisory there are
three states: **Affected** (with its status), **Not affected** (checked, with who and when) or
**not checked**. The status is per advisory: a CVE in two advisories has its own status, time and
note in each. On the Workflow page, My Workspace and the Review Queue an item (advisory + client)
can also be **Not checked** (nothing recorded yet) or **Not affected**.

A Completed advisory goes back to **Applicable** by itself when a new affected client or CVE
appears, or a client is no longer Updated.

**Who can do what**

| | CVE | Delivery | Control room |
|---|---|---|---|
| See every page, advisory and client | ✓ | ✓ | ✓ |
| Change statuses (also from the lists), tick Affected, assign people | ✓ | — | — |
| Enter time spent, schedule updates | ✓ | — | — |
| Edit products, CVSS, severity, notes, clients, monitoring | ✓ | — | — |
| Save searches | ✓ | — | — |
| Change many advisories at once (Select), Undo | ✓ | — | — |
| Export the advisories list as PDF | ✓ | ✓ | ✓ |
| Can be assigned work (My Workspace) | ✓ | ✓ | — |
| Change own password, light / dark mode | ✓ | ✓ | ✓ |

Delivery and Control room users see their role as a badge next to their name; edit buttons are
hidden or greyed out for them. **Control room** is for control room managers: they follow the
work but never appear in the Review / Scheduled dropdowns and have no My Workspace.

### Automatic rules {#automatic-rules}

What the system does by itself (shown as **system** in Recent Changes unless noted):

| Rule | When | What happens |
|---|---|---|
| Completed | Every affected client is Updated for every CVE | The advisory becomes **Completed**. |
| Reopened to Applicable | A Completed advisory gets a new affected client or CVE, or a client leaves Updated | Back to **Applicable**. |
| Auto-close (switch, if on) | A new advisory whose vendor no client has | **Not applicable** with a note on its page (not in Recent Changes). It reopens to New when a client gets the vendor. |
| Go-live clean-up | Once, before go-live: old untouched New advisories | **Not applicable**. A visible vendor update reopens one to **New** and puts its Not affected marks back to not checked. |
| Not applicable → Not affected | A **person** sets Not applicable (single or bulk) | Not checked CVEs of clients without work become **Not affected** (see [step e](#not-applicable)); another status puts them back. Not in Recent Changes one by one. |
| Recent Changes | Every night | Entries older than 7 days are removed. The advisories' own history is kept. |

An advisory **a person** set to Not applicable never reopens by itself.

## 4. FAQ {#faq}

### Why is this advisory in Today's CVEs? {#faq-todays-cves}

Because our system **found it** (New) or **saw a visible change** in it (Updated) today, and it
concerns at least one **monitored product**. The date that counts is when our system detected
it, not the vendor's publish date, so an old advisory that the vendor changed today appears too.
Open it and look at **Change history** to see what changed.

### Why did an advisory reopen? {#faq-reopened}

- **Completed → Applicable**: a client was marked affected for one of its CVEs, or a client's
  status went back from Updated.
- **Not applicable → New**: the system had closed it (go-live clean-up, or no client had the
  vendor) and then the vendor updated it, or a client got that vendor.

Look in [Recent Changes](#recent-changes): automatic changes are shown as **system** with the
reason. An advisory set to Not applicable by a person never reopens by itself. See also
[Automatic rules](#automatic-rules).

### Why is a client Not affected that nobody marked? {#faq-auto-not-affected}

Someone set the advisory to **Not applicable**: every client without work on it then gets its
not checked CVEs marked Not affected, by that person (or **by system (go-live cleanup)** for the
go-live clean-up). Set the advisory to another status and those marks go back to not checked.
See [step e](#not-applicable).

### Why can't I save Updated? {#faq-updated}

- You must enter the **remediation time** (more than 0, at most 99h 59m) in the popup: one time
  for the client on the advisory. The **Save** button stays disabled until it is filled in.
  Exceptions: a Delivery user on the client's Scheduled stage ("Assigned to Delivery: time
  optional"): Save works with no time; an **Analysis only** client: no time, only the "Mark as
  Updated?" confirmation.
- On the advisory and client pages the status menu works only when the client is ticked
  **Affected** for that CVE.
- **Delivery** and **Control room** users can't change statuses.

### What is the "unsaved changes" warning? {#faq-unsaved}

If you leave a form you changed without saving (link, Back, closing a dialog), the app asks
"You have unsaved changes. Leave without saving?". **Stay** keeps you on the form; **Leave
without saving** throws your changes away. Closing the tab or reloading shows the browser's own
warning.

### How do I type dates? {#faq-dates}

Dates are always **dd-mm-yyyy** (with a time: dd-mm-yyyy HH:MM), whatever your browser's
language. You can type `21-10-2026` (also `21/10/2026`, `21.10.2026` or `21102026`) or pick it
from the calendar (weeks start on Monday). A date that isn't valid shows a message and isn't
used. All times are Italian time.
