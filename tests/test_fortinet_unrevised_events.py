"""
app/scripts/fortinet_unrevised_events.py: visible Fortinet "updated"
events since the bf71ca8 deploy whose only changed fields are products /
source_data become invisible; everything else stays (other fields, other
vendors, before the deploy, already invisible). Dry run changes nothing;
--undo puts them back.

Fake data in a temporary SQLite database.

    .venv/bin/python tests/test_fortinet_unrevised_events.py
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)

REPO = Path(__file__).resolve().parents[1]


def main() -> int:
    db_path = temp_dir("fortinet-unrevised-") / "test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    sys.path.insert(0, str(REPO))

    from sqlalchemy import select

    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryEvent, Vendor
    from app.db.session import SessionLocal, engine
    from app.scripts import fortinet_unrevised_events as script

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2
    Base.metadata.create_all(engine)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    after = datetime(2026, 11, 10, 6, 30, tzinfo=timezone.utc)
    before = datetime(2026, 11, 9, 14, 0, tzinfo=timezone.utc)
    prod = {"products": {"old": {}, "new": {}}}
    src = {"source_data": {"old": None, "new": {}}}
    # label: (vendor, detected_at, changes, visible) ; True = should be hidden
    cases = {
        "products+source_data": ("Fortinet", after, {**prod, **src}, True, True),
        "products only": ("Fortinet", after, prod, True, True),
        "with cves too": ("Fortinet", after, {**prod, **src, "cves": {}}, True, False),
        "with updated_at": ("Fortinet", after, {**prod, "updated_at": {}}, True, False),
        "before the deploy": ("Fortinet", before, {**prod, **src}, True, False),
        "other vendor": ("Cisco", after, {**prod, **src}, True, False),
    }
    with SessionLocal() as db:
        vendors = {name: Vendor(name=name) for name in ("Fortinet", "Cisco")}
        ids = {}
        for n, (label, (vendor, at, changes, visible, _)) in enumerate(cases.items()):
            advisory = Advisory(vendor=vendors[vendor], advisory_id=f"FAKE-{n}", title=label,
                                source_url="https://example.invalid", source_type="test", collected_at=after)
            event = AdvisoryEvent(advisory=advisory, event_type="updated", changes=changes,
                                  visible_change=visible, detected_at=at)
            db.add(event)
            db.flush()
            ids[label] = event.id
        db.commit()

    def visible() -> dict:
        with SessionLocal() as db:
            by_id = {e.id: e.visible_change for e in db.scalars(select(AdvisoryEvent)).all()}
        return {label: by_id[i] for label, i in ids.items()}

    print("dry run")
    with SessionLocal() as db:
        script.hide(db, dry_run=True)
    check("dry run changes nothing", all(visible().values()), str(visible()))

    print("real run")
    with SessionLocal() as db:
        rc = script.hide(db, dry_run=False)
    expected = {label: not case[4] for label, case in cases.items()}
    check("only products/source_data events since the deploy hidden", rc == 0 and visible() == expected,
          f"{rc} {visible()}")

    print("undo")
    with SessionLocal() as db:
        rc = script.undo(db, [ids["products+source_data"], ids["products only"]], dry_run=False)
    check("undo: visible again", rc == 0 and all(visible().values()), str(visible()))

    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("All passed")
    return 0


def test_fortinet_unrevised_events() -> None:
    result = subprocess.run([sys.executable, __file__], cwd=REPO)
    assert result.returncode == 0


if __name__ == "__main__":
    sys.exit(main())
