"""
This script takes normalized advisories from the collector and safely saves them into the database.
It does three main things:
1. Save or update the advisory
   → title, CVSS, severity, dates, source, etc.

2. Synchronize related data
   → CVEs
   → products
   → affected versions
   → remediation/status

3. Detect whether something changed
   → new advisory      → create "created" event
   → existing + changed → create "updated" event
   → existing + same    → no event
"""

import json
from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Advisory,
    AdvisoryCVE,
    AdvisoryEvent,
    AdvisoryProduct,
    CVE,
    Product,
    Vendor,
)
from app.collectors.cvss import apply_severity_rule
from app.models.advisory import AdvisoryRecord, ProductImpact
from app.services.product_names import match_key


def _normalize_datetime(
    value: datetime | None,
) -> str | None:
    if value is None:
        return None

    # Compared and kept in the event's changes as UTC with its zone,
    # e.g. "2026-10-12T13:26:00+00:00". Incoming records are always
    # aware (AdvisoryRecord); a naive value is one SQLite read back
    # without its zone, and every stored date is UTC.
    if value.tzinfo is None:
        value = value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    ).isoformat()


def _normalize_versions(
    versions: list[str],
) -> list[str]:
    return sorted(versions)


def _snapshot_existing_advisory(
    advisory: Advisory,
) -> dict:
    return {
        "title": advisory.title,
        "description": advisory.description,
        "cvss": advisory.cvss,
        "severity": advisory.severity,
        "published_at": _normalize_datetime(
            advisory.published_at
        ),
        "updated_at": _normalize_datetime(
            advisory.updated_at
        ),
        "cves": _existing_cve_snapshot(
            advisory
        ),
        "source_data": advisory.source_data,
        "products": {
            link.product.name: {
                "affected_versions": (
                    _normalize_versions(
                        list(
                            link.affected_versions
                            or []
                        )
                    )
                ),
                "not_affected_versions": (
                    _normalize_versions(
                        list(
                            link.not_affected_versions
                            or []
                        )
                    )
                ),
                "remediation": link.remediation,
                "status": link.status,
            }
            for link in advisory.product_links
            # The monthly product sync's links aren't the vendor's data.
            if not link.added_by_product_sync
        },
    }


def _snapshot_incoming_record(
    record: AdvisoryRecord,
) -> dict:
    return {
        "title": record.title,
        "description": record.description,
        "cvss": record.cvss,
        "severity": record.severity,
        "published_at": _normalize_datetime(
            record.published_at
        ),
        "updated_at": _normalize_datetime(
            record.updated_at
        ),
        "cves": _record_cve_snapshot(
            record
        ),
        "source_data": record.source_data,
        "products": {
            product.name: {
                "affected_versions": (
                    _normalize_versions(
                        list(
                            product.affected_versions
                        )
                    )
                ),
                "not_affected_versions": (
                    _normalize_versions(
                        list(
                            product.not_affected_versions
                        )
                    )
                ),
                "remediation": (
                    product.remediation
                ),
                "status": product.status,
            }
            for product in record.products
        },
    }


def _existing_cve_snapshot(
    advisory: Advisory,
) -> dict[str, dict[str, object]]:
    return {
        link.cve.cve_id: {
            "cvss": link.cvss,
            "severity": link.severity,
        }
        for link in advisory.cve_links
    }


def _record_cve_snapshot(
    record: AdvisoryRecord,
) -> dict[str, dict[str, object]]:
    details = {
        detail.cve_id: {
            "cvss": detail.cvss,
            "severity": detail.severity,
        }
        for detail in record.cve_details
    }

    all_cve_ids = set(record.cves) | set(details)

    return {
        cve_id: details.get(
            cve_id,
            {
                "cvss": None,
                "severity": None,
            },
        )
        for cve_id in sorted(all_cve_ids)
    }


def _build_changes(
    old_snapshot: dict,
    new_snapshot: dict,
) -> dict:
    changes = {}

    for field, new_value in (
        new_snapshot.items()
    ):
        old_value = old_snapshot.get(
            field
        )

        if old_value != new_value:
            changes[field] = {
                "old": old_value,
                "new": new_value,
            }

    return changes


# Changed fields that people don't see: the vendor's raw data, kept for
# reference. An update of only these is recorded but isn't a "real"
# change (AdvisoryEvent.visible_change).
INVISIBLE_CHANGE_FIELDS = frozenset({"source_data"})


# Collector rules changed: 2026-11-12 (docs/collectors.md, problems 2, 4,
# 5, 7: newest CVSS version, five-word per-CVE severity, Trend Micro
# bulletins with all their CVEs, Ivanti / ManageEngine revisions; HPE's
# page scores) and 2026-11-13 (problem 6: one severity rule for every
# vendor, apply_severity_rule). The first save of an existing advisory
# under new rules is an "Updated" people see only if the vendor revised
# it. Each save stamps source_data[RULES_KEY]; bump RULES_VERSION for a
# later rule change. Every vendor is covered since 2026-11-13.
RULES_VERSION = "2026-11-13"
RULES_KEY = "collector_rules"


def _revised_later(changes: dict) -> bool:
    """The vendor's updated date moved later (a real revision)."""
    change = changes.get("updated_at") or {}
    old, new = change.get("old"), change.get("new")
    if new is None:
        return False
    if old is None:
        return True
    # Snapshots hold them as UTC ISO text (_normalize_datetime).
    return datetime.fromisoformat(str(new)) > datetime.fromisoformat(str(old))


def is_visible_change(
    changes: dict | None,
) -> bool:
    """True when an update changed something people can see: title,
    description, CVSS, severity, dates, CVEs, or products (affected /
    not-affected versions, remediation, status)."""
    return any(
        field not in INVISIBLE_CHANGE_FIELDS
        for field in changes or {}
    )


def _json_safe(value):
    """value as JSON stores it: dates and anything else JSON can't hold
    become text (ISO format for dates)."""
    return json.loads(
        json.dumps(
            value,
            default=lambda item: (
                item.isoformat()
                if hasattr(item, "isoformat")
                else str(item)
            ),
        )
    )


# Text longer than its column (title VARCHAR(500), product name
# VARCHAR(200), source type VARCHAR(30)) is cut to fit, ending with "…",
# instead of failing the save: Broadcom's synopsis lists every CVE, and
# VMSA-2026-0011's 24 CVEs made a 522-character title. The full values
# are kept in source_data[FULL_VALUES_KEY]. Identifiers (advisory ID, CVE
# IDs) are never cut -- two different IDs could become one -- so a too
# long ID fails that record (one bad advisory; see save_advisory_records).
ELLIPSIS = "…"
FULL_VALUES_KEY = "full_values"


def _column_length(column) -> int | None:
    return getattr(column.type, "length", None)


def fit_text(value: str | None, limit: int | None) -> str | None:
    """value cut to at most limit characters, ending with "…" when cut."""
    if value is None or limit is None or len(value) <= limit:
        return value
    return value[: limit - len(ELLIPSIS)].rstrip() + ELLIPSIS


def _fit_to_columns(record: AdvisoryRecord) -> AdvisoryRecord:
    """record with every text that's too long for its column cut to fit
    (fit_text); the originals go into source_data[FULL_VALUES_KEY]. Raises
    ValueError for an advisory or CVE ID too long for its column."""
    id_limit = _column_length(Advisory.__table__.c.advisory_id)
    if len(record.advisory_id) > id_limit:
        raise ValueError(
            f"advisory ID is {len(record.advisory_id)} characters, "
            f"longer than its column ({id_limit})"
        )
    cve_limit = _column_length(CVE.__table__.c.cve_id)
    long_cves = [
        cve_id
        for cve_id in set(record.cves) | {detail.cve_id for detail in record.cve_details}
        if len(cve_id) > cve_limit
    ]
    if long_cves:
        raise ValueError(
            f"CVE ID longer than its column ({cve_limit}): "
            f"{sorted(long_cves)[0][:60]}{ELLIPSIS}"
        )

    full: dict = {}
    update: dict = {}
    for field in ("title", "source_type"):
        value = getattr(record, field)
        cut = fit_text(value, _column_length(Advisory.__table__.c[field]))
        if cut != value:
            full[field] = value
            update[field] = cut

    name_limit = _column_length(Product.__table__.c.name)
    if any(len(product.name) > name_limit for product in record.products):
        full["products"] = [
            product.name
            for product in record.products
            if len(product.name) > name_limit
        ]
        # Two names that end up the same are merged later
        # (_with_known_product_names).
        update["products"] = [
            product.model_copy(update={"name": fit_text(product.name, name_limit)})
            for product in record.products
        ]

    if not full:
        return record
    update["source_data"] = {
        **(record.source_data or {}),
        FULL_VALUES_KEY: full,
    }
    return record.model_copy(update=update)


def _with_known_product_names(
    db: Session,
    vendor: Vendor,
    record: AdvisoryRecord,
) -> AdvisoryRecord:
    """A product name the vendor has no product of that exact name for
    takes the name of an existing product that's a near-duplicate of it
    (product_names.match_key, the product sync's rule: "QNE" = "QNE
    (ADRA)"), so a name variant doesn't become a second product. Exact
    names are kept as-is; impacts that end up under one name are merged."""
    if not record.products:
        return record

    existing = set(
        db.scalars(
            select(Product.name).where(
                Product.vendor_id == vendor.id
            )
        )
    )
    by_key: dict[str, str] = {}
    for name in sorted(existing):
        by_key.setdefault(match_key(vendor.name, name), name)

    merged: dict[str, ProductImpact] = {}
    for impact in record.products:
        if impact.name in existing:
            name = impact.name
        else:
            name = by_key.setdefault(match_key(vendor.name, impact.name), impact.name)
        target = merged.get(name)
        if target is None:
            merged[name] = impact.model_copy(update={"name": name}, deep=True)
            continue
        for field in ("affected_versions", "not_affected_versions"):
            values = getattr(target, field)
            values.extend(v for v in getattr(impact, field) if v not in values)
        target.remediation = target.remediation or impact.remediation

    return record.model_copy(
        update={"products": list(merged.values())}
    )


def save_advisory_record(
    db: Session,
    record: AdvisoryRecord,
) -> Advisory:
    # A record with no update history of its own (never revised since
    # publication) should still have a meaningful "Updated" date rather
    # than a blank one -- fall back to published_at. Applied here, once,
    # for every collector rather than duplicated in each of them.
    if (
        record.updated_at is None
        and record.published_at is not None
    ):
        record = record.model_copy(
            update={
                "updated_at": record.published_at
            }
        )

    # One severity rule for every vendor (cvss.apply_severity_rule): the
    # band of the stored score, else the vendor's word.
    record = apply_severity_rule(record)

    # Text too long for its column is cut to fit (full value kept in
    # source_data); a too long ID raises.
    record = _fit_to_columns(record)

    # Collected under the current collector rules (see RULES_VERSION):
    # the mark lets the first save under new rules tell its rule-made
    # changes from the vendor's.
    record = record.model_copy(
        update={
            "source_data": {
                **(record.source_data or {}),
                RULES_KEY: RULES_VERSION,
            }
        }
    )

    # source_data is the vendor's raw data, kept for reference in a JSON
    # column: values JSON can't hold (dates) are stored as text, so one
    # odd raw field can't fail a vendor's whole batch.
    if record.source_data is not None:
        record = record.model_copy(
            update={
                "source_data": _json_safe(
                    record.source_data
                )
            }
        )

    # --------------------------------------------------
    # Vendor
    # --------------------------------------------------

    vendor = db.scalar(
        select(Vendor).where(
            Vendor.name == record.vendor
        )
    )

    if vendor is None:
        vendor = Vendor(
            name=record.vendor
        )

        db.add(vendor)
        db.flush()

    record = _with_known_product_names(
        db, vendor, record
    )

    incoming_snapshot = (
        _snapshot_incoming_record(
            record
        )
    )

    # --------------------------------------------------
    # Advisory
    # --------------------------------------------------

    advisory = db.scalar(
        select(Advisory).where(
            Advisory.vendor_id == vendor.id,
            Advisory.advisory_id
            == record.advisory_id,
        )
    )

    renamed_from = None

    if (
        advisory is None
        and record.replaces_advisory_id
        and record.replaces_advisory_id != record.advisory_id
    ):
        advisory = db.scalar(
            select(Advisory).where(
                Advisory.vendor_id == vendor.id,
                Advisory.advisory_id
                == record.replaces_advisory_id,
            )
        )

        if advisory is not None:
            renamed_from = advisory.advisory_id
            advisory.advisory_id = record.advisory_id

    is_new = advisory is None
    old_snapshot = None
    # Saved with its details still to come (source_data.details_pending,
    # e.g. Fortinet from its RSS feed): the save that fills them in is
    # recorded, but isn't an "Updated" change people see.
    fills_in_details = (
        not is_new
        and isinstance(advisory.source_data, dict)
        and bool(advisory.source_data.get("details_pending"))
        and not (record.source_data or {}).get("details_pending")
    )
    # First save since the collector's rules changed (RULES_VERSION): what
    # changes may come from the new rules alone, not from the vendor.
    rules_changed = (
        not is_new
        and (
            advisory.source_data.get(RULES_KEY)
            if isinstance(advisory.source_data, dict)
            else None
        ) != RULES_VERSION
    )

    if advisory is None:
        advisory = Advisory(
            vendor_id=vendor.id,
            advisory_id=record.advisory_id,
            title=record.title,
            description=record.description,
            cvss=record.cvss,
            severity=record.severity,
            published_at=record.published_at,
            updated_at=record.updated_at,
            source_url=str(record.source_url),
            source_type=record.source_type,
            source_data=record.source_data,
            collected_at=record.collected_at,
        )

        db.add(advisory)
        db.flush()

    else:
        # Capture the old state BEFORE modifying it.
        old_snapshot = (
            _snapshot_existing_advisory(
                advisory
            )
        )

        # Products not loaded this time: they're kept as they are, so
        # they aren't a change either.
        if not record.products_complete:
            incoming_snapshot["products"] = old_snapshot["products"]

        advisory.title = record.title
        advisory.description = (
            record.description
        )
        advisory.cvss = record.cvss
        advisory.severity = record.severity
        advisory.published_at = (
            record.published_at
        )
        advisory.updated_at = (
            record.updated_at
        )
        advisory.source_url = str(
            record.source_url
        )
        advisory.source_type = (
            record.source_type
        )
        advisory.source_data = record.source_data

        # Always refresh when we last collected it,
        # but this field is deliberately excluded
        # from change detection.
        advisory.collected_at = (
            record.collected_at
        )

    # --------------------------------------------------
    # Synchronize CVEs
    # --------------------------------------------------

    existing_cve_links = {
        link.cve.cve_id: link
        for link in advisory.cve_links
    }

    incoming_cve_details = {
        detail.cve_id: detail
        for detail in record.cve_details
    }

    incoming_cves = (
        set(record.cves)
        | set(incoming_cve_details)
    )

    # Remove CVEs no longer present
    for cve_id, link in list(
        existing_cve_links.items()
    ):
        if cve_id not in incoming_cves:
            advisory.cve_links.remove(
                link
            )

    # Add new CVEs or update their metadata
    for cve_id in incoming_cves:
        detail = incoming_cve_details.get(
            cve_id
        )

        cvss = (
            detail.cvss
            if detail is not None
            else None
        )

        severity = (
            detail.severity
            if detail is not None
            else None
        )

        existing_link = existing_cve_links.get(
            cve_id
        )

        if existing_link is not None:
            existing_link.cvss = cvss
            existing_link.severity = severity
            continue

        cve = db.scalar(
            select(CVE).where(
                CVE.cve_id == cve_id
            )
        )

        if cve is None:
            cve = CVE(
                cve_id=cve_id
            )

            db.add(cve)
            db.flush()

        advisory.cve_links.append(
            AdvisoryCVE(
                cve=cve,
                cvss=cvss,
                severity=severity,
            )
        )
    # --------------------------------------------------
    # Synchronize products
    # --------------------------------------------------

    existing_product_links = {
        link.product.name: link
        for link in advisory.product_links
    }

    incoming_product_names = {
        product.name
        for product in record.products
    }

    # Remove products no longer present -- unless the record's products
    # couldn't be loaded this time, and except links the monthly product
    # sync made (from names this collector doesn't keep).
    for product_name, link in list(
        existing_product_links.items()
    ):
        if (
            record.products_complete
            and not link.added_by_product_sync
            and product_name
            not in incoming_product_names
        ):
            advisory.product_links.remove(
                link
            )

    # Add or update products
    for product_impact in record.products:
        product = db.scalar(
            select(Product).where(
                Product.vendor_id
                == vendor.id,
                Product.name
                == product_impact.name,
            )
        )

        if product is None:
            product = Product(
                vendor_id=vendor.id,
                name=product_impact.name,
            )

            db.add(product)
            db.flush()

        existing_link = (
            existing_product_links.get(
                product_impact.name
            )
        )

        if existing_link is None:
            advisory.product_links.append(
                AdvisoryProduct(
                    product=product,
                    affected_versions=list(
                        product_impact
                        .affected_versions
                    ),
                    not_affected_versions=list(
                        product_impact
                        .not_affected_versions
                    ),
                    remediation=(
                        product_impact.remediation
                    ),
                    status=product_impact.status,
                )
            )

        else:
            # The vendor's data names it now: an ordinary link from here on.
            existing_link.added_by_product_sync = False

            existing_link.affected_versions = list(
                product_impact.affected_versions
            )

            existing_link.not_affected_versions = list(
                product_impact
                .not_affected_versions
            )

            existing_link.remediation = (
                product_impact.remediation
            )

            existing_link.status = (
                product_impact.status
            )

    # --------------------------------------------------
    # Advisory event
    # --------------------------------------------------

    if is_new:
        db.add(
            AdvisoryEvent(
                advisory=advisory,
                event_type="created",
                changes=None,
            )
        )

    else:
        changes = _build_changes(
            old_snapshot,
            incoming_snapshot,
        )

        if renamed_from is not None:
            changes["advisory_id"] = {
                "old": renamed_from,
                "new": record.advisory_id,
            }

        # A re-fetch the vendor didn't revise (updated date unchanged):
        # recorded, not an "Updated" people see.
        unrevised_refetch = (
            record.quiet_unless_revised
            and "updated_at" not in changes
        )

        # The first save under new collector rules: an "Updated" people
        # see only when the vendor revised it (its updated date moved
        # later); rule-made changes alone (a score from a newer CVSS
        # version, a severity word normalised, a bulletin's older CVEs
        # added) are recorded but not shown.
        rules_only = rules_changed and not _revised_later(changes)

        if changes:
            db.add(
                AdvisoryEvent(
                    advisory=advisory,
                    event_type="updated",
                    changes=changes,
                    visible_change=(
                        is_visible_change(changes)
                        and not fills_in_details
                        and not unrevised_refetch
                        and not rules_only
                    ),
                )
            )

    db.flush()

    return advisory


def save_error_message(exc: Exception) -> str:
    """A short message for a record that couldn't be saved: the database's
    own error (without SQLAlchemy's SQL and parameters), first line only."""
    cause = getattr(exc, "orig", None) or exc
    text = str(cause).strip().splitlines()
    return f"not saved: {text[0] if text else type(cause).__name__}"


def save_advisory_records(
    db: Session,
    records: list[AdvisoryRecord],
    *,
    on_error: Callable[[AdvisoryRecord, Exception], None] | None = None,
) -> list[Advisory]:
    """Saves the records and commits. Without on_error, all or nothing:
    the first failure rolls everything back and raises. With on_error
    (the collector runs), each record is saved in its own savepoint: one
    that fails is rolled back alone and passed to on_error, the others
    are saved."""
    advisories: list[Advisory] = []

    try:
        for record in records:
            if on_error is None:
                advisories.append(save_advisory_record(db, record))
                continue

            savepoint = db.begin_nested()
            try:
                advisory = save_advisory_record(db, record)
            except Exception as exc:
                savepoint.rollback()
                on_error(record, exc)
                continue
            savepoint.commit()
            advisories.append(advisory)

        db.commit()

    except Exception:
        db.rollback()
        raise

    return advisories