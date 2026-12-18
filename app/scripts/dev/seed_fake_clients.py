"""
Seed the dev database with fake clients.

Creates COUNT (default 50) obviously fake clients ("Dev Client 001",
contract "DEV-0001", @example.invalid contacts) with contacts, links to
2-5 of the vendors in the database, and review statuses for some of those
vendors' CVEs -- enough to work on client features without real data.

Refuses to run unless the database name ends in "_dev", so it can never
write to production. Deterministic: the same --seed gives the same data.

    set -a; . ~/.config/security-monitor/dev.env; set +a
    .venv/bin/python -m app.scripts.dev.seed_fake_clients [--count 50] [--replace]

--replace first deletes ALL clients in the dev database (with their
contacts, vendor links and CVE statuses, via ON DELETE CASCADE).
"""

import argparse
import random
import sys
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from sqlalchemy import delete, func, select

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    CVE,
    Client,
    ClientContact,
    ClientCVETracking,
    ClientVendor,
    Vendor,
)
from app.db.session import SessionLocal, engine

# The dashboard's own choices (dashboard/dashboard/constants.py), so fake
# clients look real.
CONTRACT_TYPES = [
    "Analisi",
    "Analisi+Remediation",
    "Nessun contratto",
    "Non rinnovato",
    "PatchingManagement",
]
PRIORITIES = ["High", "Medium", "Low"]
# Only affected clients have a status (client_cve_tracking).
CVE_STATUSES = [
    "REVIEWING",
    "SCHEDULED",
    "UPDATED",
]
SLA_CHOICES = [None, "24h", "72h", "7 days", "30 days"]

CVE_STATUS_ROWS_PER_CLIENT = 8


def database_name() -> str:
    """The configured database's name ("x_dev"), or the file name without
    extension for SQLite ("x_dev.db" -> "x_dev")."""
    name = engine.url.database or ""
    if engine.url.get_backend_name() == "sqlite":
        return Path(name).stem
    return name


def ensure_dev_database() -> None:
    name = database_name()
    if not name.endswith("_dev"):
        sys.exit(
            f"Refusing to run: database '{name}' doesn't end in '_dev'. "
            "Load ~/.config/security-monitor/dev.env first."
        )


def seed(
    *,
    count: int,
    replace: bool,
    seed_value: int,
) -> None:
    rng = random.Random(seed_value)
    today = date.today()

    with SessionLocal() as db:
        existing = db.scalar(select(func.count()).select_from(Client))

        if existing and not replace:
            sys.exit(
                f"The dev database already has {existing} clients. "
                "Use --replace to delete them first."
            )

        if replace and existing:
            # Contacts, vendor links and CVE statuses go with them
            # (ON DELETE CASCADE).
            db.execute(delete(Client))
            print(f"Deleted {existing} existing clients")

        vendor_ids = list(db.scalars(select(Vendor.id).order_by(Vendor.id)))
        if not vendor_ids:
            sys.exit("No vendors in the dev database -- run deploy/dev/load_dev_data.sh first.")

        # (advisory, CVE) pairs per vendor, to give clients statuses on
        # CVEs of their vendors' advisories (per client + advisory + CVE).
        cves_by_vendor: dict[int, list[tuple[int, int]]] = {vendor_id: [] for vendor_id in vendor_ids}
        for vendor_id, advisory_id, cve_id in db.execute(
            select(Advisory.vendor_id, Advisory.id, AdvisoryCVE.cve_id)
            .join(AdvisoryCVE, AdvisoryCVE.advisory_id == Advisory.id)
            .join(CVE, CVE.id == AdvisoryCVE.cve_id)
            .distinct()
        ):
            cves_by_vendor[vendor_id].append((advisory_id, cve_id))

        totals = {"contacts": 0, "vendor_links": 0, "cve_statuses": 0}

        for number in range(1, count + 1):
            label = f"{number:03d}"
            start = today - timedelta(days=rng.randint(30, 900))

            client = Client(
                name=f"Dev Client {label}",
                contract_number=f"DEV-{number:04d}",
                annual_contract_fee=Decimal(rng.randrange(5_000, 150_000, 500)),
                contract_type=rng.choice(CONTRACT_TYPES),
                priority=rng.choice(PRIORITIES),
                contract_start=start,
                contract_end=start + timedelta(days=rng.choice([365, 730, 1095])),
                notes=rng.choice([None, "Fake client for development."]),
            )
            db.add(client)
            db.flush()

            for index in range(1, rng.randint(1, 3) + 1):
                db.add(
                    ClientContact(
                        client_id=client.id,
                        name=f"Dev Person {label}-{index}",
                        # .invalid is reserved and never delivers mail.
                        email=f"person{label}-{index}@example.invalid",
                        phone=f"+00 555 {number:04d}{index}",
                        is_primary=index == 1,
                    )
                )
                totals["contacts"] += 1

            linked = rng.sample(vendor_ids, k=min(len(vendor_ids), rng.randint(2, 5)))
            for vendor_id in linked:
                db.add(
                    ClientVendor(
                        client_id=client.id,
                        vendor_id=vendor_id,
                        analysis_enabled=True,
                        remediation_enabled=rng.random() < 0.5,
                        remediation_notes=rng.choice([None, "Fake remediation notes."]),
                        sla_remediation=rng.choice(SLA_CHOICES),
                    )
                )
                totals["vendor_links"] += 1

            candidate_cves = sorted({c for v in linked for c in cves_by_vendor.get(v, [])})
            for advisory_id, cve_id in rng.sample(
                candidate_cves, k=min(len(candidate_cves), CVE_STATUS_ROWS_PER_CLIENT)
            ):
                is_affected = rng.random() < 0.4
                db.add(
                    ClientCVETracking(
                        client_id=client.id,
                        advisory_id=advisory_id,
                        cve_id=cve_id,
                        status=(
                            rng.choice(CVE_STATUSES)
                            if is_affected
                            else None
                        ),
                        is_affected=is_affected,
                        # The others: checked, Not affected (who unknown).
                        not_affected_at=(
                            None
                            if is_affected
                            else datetime.now(timezone.utc)
                        ),
                    )
                )
                totals["cve_statuses"] += 1

        # All clients or none.
        db.commit()

    print(
        f"Seeded {count} fake clients into '{database_name()}': "
        f"{totals['contacts']} contacts, {totals['vendor_links']} vendor links, "
        f"{totals['cve_statuses']} CVE statuses"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed the dev database with fake clients.")
    parser.add_argument("--count", type=int, default=50, help="number of clients (default 50)")
    parser.add_argument("--replace", action="store_true",
                        help="delete all existing clients in the dev database first")
    parser.add_argument("--seed", type=int, default=42, help="random seed (default 42)")
    args = parser.parse_args()

    if args.count < 1:
        parser.error("--count must be at least 1")

    # Before anything touches the database.
    ensure_dev_database()

    seed(count=args.count, replace=args.replace, seed_value=args.seed)


if __name__ == "__main__":
    main()
