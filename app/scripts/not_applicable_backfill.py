"""One-time backfill: the "Not applicable marks clients Not affected" rule
(migration d4f1a7c3e9b2, app/services/not_applicable_clients.py) applied
to every advisory that is already Not applicable.

    sudo bash deploy/release/run_as_service.sh not-applicable-backfill --dry-run
    sudo bash deploy/release/run_as_service.sh not-applicable-backfill
    sudo bash deploy/release/run_as_service.sh not-applicable-backfill --undo --dry-run
    sudo bash deploy/release/run_as_service.sh not-applicable-backfill --undo

Groups (by advisory_tracking):
- go-live cleanup (bulk_closed_at set): Not affected by nobody (shown as
  unknown), at the cleanup time (bulk_closed_at); the workflow history
  rows by "system: go-live cleanup".
- analyst (single or bulk change): by the analyst who last set Not
  applicable, at that time (workflow_history). Without such a history
  row (closed before the history existed, or by hand in the database):
  by nobody, at the tracking row's last change, history by
  "system: Not applicable backfill"; counted as "who unknown".
- auto-closed (no client has the vendor): nothing to do; counted.

The same rule as the live code: only not-checked CVEs of clients
without work on the advisory; marked (auto_not_affected, plus
not_affected_backfill) so a later status change -- by an analyst, or the
cleanup's reopen on a vendor update -- reverts them. One workflow
history row per client + CVE; no audit entries (Recent Changes).

The real run commits per batch of advisories (each re-checked and
locked while Not applicable); safe to re-run (marked rows aren't
not-checked any more). --undo puts back to Not checked only the rows the
backfill marked and nobody changed since. Prints counts only, never a
client value.
"""

import argparse
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db.models import ClientCVETracking, User
from app.db.session import SessionLocal
from app.services.not_applicable_clients import mark_not_affected, plan_marks
from app.services.workflow_history import set_actor

CLEANUP_ACTOR = "system: go-live cleanup"
UNKNOWN_ACTOR = "system: Not applicable backfill"
UNDO_ACTOR = "system: Not applicable backfill undo"
BATCH = 200

GROUPS = ("analyst", "cleanup", "auto-closed")


@dataclass
class Target:
    advisory_id: int
    group: str
    at: datetime
    # The analyst (still an account) for not_affected_by; None otherwise.
    user_id: int | None
    # Who the history rows name.
    actor_id: int | None
    actor_name: str
    who_unknown: bool = False


def _targets(db: Session) -> list[Target]:
    rows = db.execute(text(
        "SELECT advisory_id, bulk_closed_at, auto_closed_at, updated_at FROM advisory_tracking "
        "WHERE status = 'NOT_APPLICABLE' ORDER BY advisory_id"
    )).all()
    # The latest Not applicable per advisory, by a person.
    closed_by = {
        row[0]: row[1:]
        for row in db.execute(text(
            "SELECT DISTINCT ON (advisory_id) advisory_id, actor_user_id, actor_name, changed_at "
            "FROM workflow_history WHERE kind = 'advisory_status' AND new_status = 'NOT_APPLICABLE' "
            "ORDER BY advisory_id, changed_at DESC, id DESC"
        ))
    }
    accounts = set(db.scalars(select(User.id)))

    targets = []
    for advisory_id, bulk_closed_at, auto_closed_at, updated_at in rows:
        if auto_closed_at is not None:
            targets.append(Target(advisory_id, "auto-closed", auto_closed_at, None, None, ""))
        elif bulk_closed_at is not None:
            targets.append(Target(advisory_id, "cleanup", bulk_closed_at, None, None, CLEANUP_ACTOR))
        else:
            history = closed_by.get(advisory_id)
            if history is not None and history[0] is not None:
                user_id, name, at = history
                account = user_id if user_id in accounts else None
                targets.append(Target(advisory_id, "analyst", at, account, user_id, name))
            else:
                at = history[2] if history is not None else updated_at
                targets.append(Target(advisory_id, "analyst", at, None, None, UNKNOWN_ACTOR, who_unknown=True))
    return targets


def run(dry_run: bool) -> int:
    counts = {group: Counter() for group in GROUPS}

    with SessionLocal() as db:
        targets = _targets(db)
        db.rollback()

    for start in range(0, len(targets), BATCH):
        batch = targets[start:start + BATCH]
        with SessionLocal() as db:
            # Still Not applicable, and held so a reopen waits for this batch.
            still = set(db.scalars(text(
                "SELECT advisory_id FROM advisory_tracking WHERE advisory_id = ANY(:ids) "
                "AND status = 'NOT_APPLICABLE' FOR UPDATE"
            ).bindparams(ids=[t.advisory_id for t in batch])))
            for target in batch:
                c = counts[target.group]
                if target.advisory_id not in still:
                    c["no longer Not applicable"] += 1
                    continue
                c["advisories"] += 1
                c["who unknown"] += target.who_unknown
                plan = plan_marks(db, target.advisory_id)
                c["clients skipped (work)"] += plan.clients_with_work
                if target.group == "auto-closed":
                    # Nothing to do; a client with the vendor here would
                    # mean the auto-close is stale (reported, untouched).
                    c["advisories with clients (left alone)"] += bool(plan.rows)
                    continue
                if not plan.rows:
                    continue
                c["advisories with rows to mark"] += 1
                c["clients"] += plan.clients_to_mark
                c["client + CVE rows"] += len(plan.rows)
                if not dry_run:
                    set_actor(db, user_id=target.actor_id, name=target.actor_name)
                    user = db.get(User, target.user_id) if target.user_id is not None else None
                    mark_not_affected(db, target.advisory_id, user, at=target.at, backfill=True, plan=plan)
            if dry_run:
                db.rollback()
            else:
                db.commit()
                print(f"  batch {start // BATCH + 1}: committed ({min(start + BATCH, len(targets))}"
                      f" of {len(targets)} advisories)")

    print(("DRY RUN, nothing changed." if dry_run else "Done.") + " Not applicable advisories:")
    for group in GROUPS:
        print(f"  {group}: " + (", ".join(f"{k} {v}" for k, v in counts[group].items()) or "none"))
    rows = sum(counts[g]["client + CVE rows"] for g in GROUPS)
    print(f"  workflow history rows{' it would write' if dry_run else ' written'}: {rows}"
          " (one per client + CVE); no Recent Changes entries")
    return 0


def undo(dry_run: bool) -> int:
    with SessionLocal() as db:
        advisories = list(db.scalars(
            select(ClientCVETracking.advisory_id)
            .where(ClientCVETracking.not_affected_backfill.is_(True))
            .distinct()
            .order_by(ClientCVETracking.advisory_id)
        ))
    total = 0
    for start in range(0, len(advisories), BATCH):
        batch = advisories[start:start + BATCH]
        with SessionLocal() as db:
            if not dry_run:
                set_actor(db, user_id=None, name=UNDO_ACTOR)
            rows = db.scalars(
                select(ClientCVETracking)
                .where(
                    ClientCVETracking.advisory_id.in_(batch),
                    ClientCVETracking.not_affected_backfill.is_(True),
                )
                .with_for_update()
            ).all()
            total += len(rows)
            for row in rows:
                row.not_affected_at = None
                row.not_affected_by_id = None
                row.auto_not_affected = False
                row.not_affected_backfill = False
            if dry_run:
                db.rollback()
            else:
                db.commit()
    print(("DRY RUN, nothing changed. Would put back" if dry_run else "Put back")
          + f" {total} client + CVE rows of {len(advisories)} advisories to Not checked"
          + f" ({total} workflow history rows)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="counts only, nothing changed")
    parser.add_argument("--undo", action="store_true", help="put the backfilled rows back to Not checked")
    args = parser.parse_args(argv)
    try:
        return undo(args.dry_run) if args.undo else run(args.dry_run)
    except Exception as exc:
        # Batches already committed stay (re-running continues); the
        # failing one is rolled back.
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
