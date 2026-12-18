"""
The monthly product sync (app/scripts/sync_products.py; systemd
security-monitor-product-sync.timer), run as the collector role.

Per vendor:
1. its live product list, if it publishes one
   (app/services/vendor_product_lists.py);
2. product names in the raw data of its advisories collected since the
   last successful run (app/services/advisory_product_names.py) -- names
   the collector drops today;
3. junk dropped (app/services/product_names.is_junk) and names matched
   to the vendor's existing products with one near-duplicate rule
   (product_names.match_key);
4. new products added, monitoring OFF (no monitored_products row), marked
   with when / which run / from where; advisories that named a product
   the sync added get a link (added_by_product_sync, kept when the
   advisory is collected again);
5. one Recent Changes entry per product added, by "system", through the
   database function log_product_added_automatically (migration
   e3b7d1a9c5f2) -- the collector role can't touch audit_logs itself.

Each vendor is saved in its own transaction: one vendor failing doesn't
undo another. dry_run: everything is read and counted, nothing is saved.
Only counts and fixed texts are returned (no exception messages: they
end up in job_runs).
"""

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import httpx
from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from app.db.models import Advisory, AdvisoryProduct, Product, Vendor
from app.services.advisory_product_names import EXTRACTORS
from app.services.audit import add_audit_log
from app.services.product_names import VENDOR_ALIASES, candidate, match_key
from app.services.vendor_product_lists import LIVE_LISTS

VENDOR_LIST = "vendor_list"
ADVISORY = "advisory"
NAME_COLUMN_MAX = 200


@dataclass
class Found:
    name: str
    source: str  # VENDOR_LIST | ADVISORY
    advisory_id: int | None = None
    # Every advisory (database id) that named it.
    advisory_ids: set[int] = field(default_factory=set)


@dataclass
class VendorResult:
    slug: str
    vendor: str
    status: str = "ok"  # "ok" | "partial" | "failed"
    listed: int = 0  # names on the vendor's live list
    advisories: int = 0  # advisories read
    found: int = 0  # names found in advisories
    junk: int = 0
    added: int = 0
    added_from_list: int = 0
    added_from_advisories: int = 0
    linked: int = 0
    result: str = ""  # fixed text when not ok

    def as_dict(self) -> dict:
        return asdict(self)


def _vendor(db: Session, name: str, *, create: bool) -> Vendor | None:
    vendor = db.scalar(select(Vendor).where(Vendor.name == name))
    if vendor is None and create:
        vendor = Vendor(name=name)
        db.add(vendor)
        db.flush()
    return vendor


def _advisories(db: Session, vendor: Vendor | None, since: datetime) -> list[Advisory]:
    if vendor is None:
        return []
    return list(db.scalars(
        select(Advisory)
        .where(
            Advisory.vendor_id == vendor.id,
            or_(Advisory.collected_at >= since, Advisory.published_at >= since),
        )
        .order_by(Advisory.id)
    ))


def log_product_added(db: Session, product: Product) -> None:
    """The Recent Changes entry: on PostgreSQL through the database
    function (the only audit_logs access the collector role has); on
    SQLite (tests, local runs) the same entry directly."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT log_product_added_automatically(:id)"), {"id": product.id})
        return
    advisory = db.get(Advisory, product.added_from_advisory_id) if product.added_from_advisory_id else None
    add_audit_log(
        db, user=None, action="CREATE", entity_type="PRODUCT", entity_id=str(product.id),
        changes={"automatic": True, "product": product.name, "vendor": product.vendor.name,
                 "source": product.added_from, "advisory_id": product.added_from_advisory_id,
                 "advisory_ref": advisory.advisory_id if advisory else None},
    )


def sync_vendor(
    db: Session,
    *,
    slug: str,
    vendor_name: str,
    since: datetime,
    job_run_id: int | None,
    dry_run: bool,
    now: datetime | None = None,
    live_list: Callable[[], list[str]] | None = None,
    extractor: Callable | None = None,
    client: httpx.Client | None = None,
) -> VendorResult:
    """One vendor; commits (or, dry_run, rolls back) its own changes."""
    now = now or datetime.now(timezone.utc)
    result = VendorResult(slug=slug, vendor=vendor_name)
    found: dict[str, Found] = {}
    problems = []
    # A name that is only the vendor's (or an alias: "Cloud Software
    # Group" for Citrix) isn't a product.
    vendor_keys = {match_key(vendor_name, alias) for alias in (vendor_name, *VENDOR_ALIASES.get(vendor_name.lower(), ()))}

    def consider(raw: str, source: str, advisory_id: int | None = None) -> None:
        name = candidate(raw)
        if name is None or len(name) > NAME_COLUMN_MAX or match_key(vendor_name, name) in vendor_keys:
            result.junk += 1
            return
        key = match_key(vendor_name, name)
        entry = found.setdefault(key, Found(name=name, source=source, advisory_id=advisory_id))
        if advisory_id is not None:
            entry.advisory_ids.add(advisory_id)

    if live_list is not None:
        try:
            names = live_list()
            result.listed = len(names)
            for name in names:
                consider(name, VENDOR_LIST)
        except Exception:
            problems.append("product list couldn't be read")

    vendor = _vendor(db, vendor_name, create=not dry_run)
    if extractor is not None:
        failed_reads = 0
        for advisory in _advisories(db, vendor, since):
            result.advisories += 1
            try:
                names = extractor(advisory, client)
            except Exception:
                failed_reads += 1
                continue
            result.found += len(names)
            for name in names:
                consider(name, ADVISORY, advisory.id)
        if failed_reads:
            problems.append(f"{failed_reads} advisor{'y' if failed_reads == 1 else 'ies'} couldn't be read")

    try:
        existing = {}
        if vendor is not None:
            for product in db.scalars(select(Product).where(Product.vendor_id == vendor.id).order_by(Product.id)):
                existing.setdefault(match_key(vendor_name, product.name), product)

        added: list[Product] = []
        for key, entry in found.items():
            product = existing.get(key)
            if product is None:
                result.added += 1
                if entry.source == VENDOR_LIST:
                    result.added_from_list += 1
                else:
                    result.added_from_advisories += 1
                if dry_run:
                    result.linked += len(entry.advisory_ids)
                    continue
                product = Product(
                    vendor_id=vendor.id, name=entry.name,
                    added_automatically_at=now, added_by_job_run_id=job_run_id,
                    added_from=entry.source,
                    added_from_advisory_id=entry.advisory_id if entry.source == ADVISORY else None,
                )
                db.add(product)
                db.flush()
                existing[key] = product
                added.append(product)
            # Links only to products this sync added (now or in an earlier
            # run): the collector's own products keep the collector's links.
            if product.added_automatically_at is None or dry_run:
                continue
            for advisory_id in sorted(entry.advisory_ids):
                link = db.get(AdvisoryProduct, (advisory_id, product.id))
                if link is None:
                    db.add(AdvisoryProduct(
                        advisory_id=advisory_id, product_id=product.id,
                        affected_versions=[], not_affected_versions=[],
                        status="affected", added_by_product_sync=True,
                    ))
                    result.linked += 1
        db.flush()
        for product in added:
            log_product_added(db, product)
        if dry_run:
            db.rollback()
        else:
            db.commit()
    except Exception:
        db.rollback()
        result.status = "failed"
        result.result = "saving failed; nothing saved for this vendor"
        result.added = result.added_from_list = result.added_from_advisories = result.linked = 0
        return result

    if problems:
        nothing_read = (live_list is None or result.listed == 0) and (extractor is None or result.found == 0)
        result.status = "failed" if nothing_read and not found else "partial"
        result.result = "; ".join(problems)
    return result


def outcome(results: list[VendorResult], *, dry_run: bool = False) -> tuple[str, str]:
    """(status, summary) of a run: ok / partial (some vendor not ok) /
    failed (every vendor failed)."""
    failed = sorted(r.slug for r in results if r.status == "failed")
    partial = sorted(r.slug for r in results if r.status == "partial")
    if not results or len(failed) == len(results):
        status = "failed"
    elif failed or partial:
        status = "partial"
    else:
        status = "ok"
    added = sum(r.added for r in results)
    from_list = sum(r.added_from_list for r in results)
    linked = sum(r.linked for r in results)
    summary = (
        f"{len(results)} vendors: {added} product{'' if added == 1 else 's'} "
        + ("would be added" if dry_run else "added")
        + f" ({from_list} from vendor lists, {added - from_list} from advisories), "
        + f"{linked} advisory link{'' if linked == 1 else 's'}"
    )
    if partial:
        summary += f"; partial: {', '.join(partial)}"
    if failed:
        summary += f"; failed: {', '.join(failed)}"
    return status, summary


def run(
    session_factory,
    *,
    slugs: list[str],
    since: datetime,
    job_run_id: int | None,
    dry_run: bool,
    live_lists: dict | None = None,
    extractors: dict | None = None,
    vendor_names: dict[str, str] | None = None,
) -> list[VendorResult]:
    """Every vendor in slugs, one after another."""
    live_lists = LIVE_LISTS if live_lists is None else live_lists
    extractors = EXTRACTORS if extractors is None else extractors
    if vendor_names is None:
        from app.services.system_health import vendor_names as collector_vendor_names

        vendor_names = collector_vendor_names()
    results = []
    with httpx.Client() as client:
        for slug in slugs:
            with session_factory() as db:
                results.append(sync_vendor(
                    db, slug=slug, vendor_name=vendor_names[slug], since=since,
                    job_run_id=job_run_id, dry_run=dry_run,
                    live_list=live_lists.get(slug), extractor=extractors.get(slug), client=client,
                ))
    return results
