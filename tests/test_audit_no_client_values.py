"""
F4: no sensitive client value ever reaches audit_logs.

Every client change the API offers (create, update of each field,
contacts added/changed/removed, client-vendor links created, changed and
removed, client CVE tracking, delete) is made with a unique marker in
every sensitive field -- name, contract number, contract type, fee,
contact name/email/phone, notes, remediation notes, SLA text. Then every
column of every audit row is searched for the markers: none may appear.

The audit entries must still say who, which client and WHICH fields
changed, and keep the values of non-sensitive fields (dates, priority,
status, yes/no settings).

Runs the FastAPI app in-process against a throwaway SQLite database with
fake data only -- never the production database or the running services.

    .venv/bin/python tests/test_audit_no_client_values.py
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import use_test_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]

USERNAME = "Audit Tester"
PASSWORD = "correct horse battery staple 42"


def main() -> int:
    db_path = temp_dir("f4test-") / "test.db"

    # Must be set before the app (and its engine) is imported.
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    # Client fields are encrypted: throwaway keys for this test only.
    use_test_keys(db_path.parent / "keys")
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app.db.base import Base
    from app.db.models import Advisory, AdvisoryCVE, AuditLog, CVE, Vendor
    from app.db.session import SessionLocal, engine
    from app.main import app
    from app.services.audit import REDACTED
    from app.services.auth import create_user

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != str(db_path):
        print(f"Refusing to run: engine points at {engine.url!r}, not the temp database.")
        return 2

    Base.metadata.create_all(engine)

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
        vendors = [Vendor(name=f"Vendor{i}") for i in range(3)]
        db.add_all(vendors)
        db.flush()
        cve = CVE(cve_id="CVE-2026-00042")
        advisory = Advisory(
            vendor_id=vendors[0].id, advisory_id="V0-1", title="Fake advisory",
            cvss=7.5, severity="High", published_at=now, updated_at=now,
            source_url="https://example.com/v0-1", source_type="html", collected_at=now,
        )
        db.add_all([cve, advisory])
        db.flush()
        db.add(AdvisoryCVE(advisory_id=advisory.id, cve_id=cve.id, cvss=7.5, severity="High"))
        db.commit()
        v0, v1, v2 = (v.id for v in vendors)
        advisory_db_id = advisory.id

    # A unique marker per sensitive value; the fee is a number, so its
    # markers are distinctive digits.
    markers: list[str] = []

    def secret(label: str) -> str:
        value = f"SECRET-{label}-{len(markers):03d}"
        markers.append(value)
        return value

    fees = ["918273.45", "564738.29"]
    markers.extend(fees)

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    def call(method: str, url: str, body=None, expected=(200, 201, 204)) -> dict:
        response = client.request(method, url, json=body)
        if response.status_code not in expected:
            raise SystemExit(f"{method} {url} -> {response.status_code}: {response.text[:300]}")
        return response.json() if response.content else {}

    def vendor_link(vendor_id: int) -> dict:
        return {
            "vendor_id": vendor_id, "analysis_enabled": True, "remediation_enabled": False,
            "remediation_notes": secret("remediation"), "sla_remediation": secret("sla"),
        }

    print("Client changes through the API")
    created = call("POST", "/api/clients/", {
        "name": secret("name"), "contract_number": secret("contract"),
        "annual_contract_fee": fees[0], "contract_start": "2026-01-01",
        "contract_end": "2026-12-31", "contract_type": secret("ctype"), "priority": "HIGH",
        "notes": secret("notes"),
        "contacts": [
            {"name": secret("p1name"), "email": secret("p1mail") + "@example.com",
             "phone": secret("p1phone"), "is_primary": True},
            {"name": secret("p2name"), "email": None, "phone": secret("p2phone")},
        ],
        "vendors": [vendor_link(v0), vendor_link(v1)],
    })
    client_id = created["id"]
    detail = call("GET", f"/api/clients/{client_id}")
    contacts = detail["contacts"]

    # Every field changed at once, contacts changed/added/removed, the
    # vendor list changed.
    call("PUT", f"/api/clients/{client_id}", {
        "name": secret("name2"), "contract_number": secret("contract2"),
        "annual_contract_fee": fees[1], "contract_start": "2026-02-01",
        "contract_end": "2027-01-31", "contract_type": secret("ctype2"), "priority": "LOW",
        "notes": secret("notes2"),
        "contacts": [
            {"id": contacts[0]["id"], "name": secret("p1name2"),
             "email": secret("p1mail2") + "@example.com", "phone": secret("p1phone2")},
            {"name": secret("p3name"), "email": secret("p3mail") + "@example.com", "phone": None,
             "is_primary": True},
        ],
        "vendors": [vendor_link(v0), vendor_link(v2)],
    })

    # Only one sensitive field changed.
    call("PUT", f"/api/clients/{client_id}", {
        "name": secret("name3"), "contract_number": None, "annual_contract_fee": fees[1],
        "contract_start": "2026-02-01", "contract_end": "2027-01-31",
        "contract_type": None, "priority": "LOW", "notes": None,
    })

    # Client-vendor link endpoints: new link, changed link, removed link.
    call("PUT", f"/api/clients/{client_id}/vendors/{v1}", {
        "analysis_enabled": True, "remediation_enabled": True,
        "remediation_notes": secret("link-new"), "sla_remediation": secret("link-sla"),
    })
    call("PUT", f"/api/clients/{client_id}/vendors/{v1}", {
        "analysis_enabled": False, "remediation_enabled": True,
        "remediation_notes": secret("link-changed"), "sla_remediation": secret("link-sla2"),
    })
    call("DELETE", f"/api/clients/{client_id}/vendors/{v1}")

    # Client CVE tracking (non-sensitive values only).
    call("PUT", f"/api/clients/{client_id}/cves/CVE-2026-00042/tracking",
         {"advisory_id": advisory_db_id, "status": "REVIEWING", "is_affected": True})

    call("DELETE", f"/api/clients/{client_id}")

    with SessionLocal() as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        audit = [
            {
                "action": row.action, "entity_type": row.entity_type,
                "entity_id": row.entity_id, "username": row.username,
                "changes": row.changes,
                "text": json.dumps({c.name: getattr(row, c.name) for c in AuditLog.__table__.columns},
                                   default=str),
            }
            for row in rows
        ]

    client_rows = [a for a in audit if a["entity_type"].startswith("CLIENT")]
    print(f"{len(client_rows)} client audit entries written")

    print("No sensitive value anywhere in audit_logs")
    found = sorted({m for m in markers for a in audit if m in a["text"]})
    check(f"none of the {len(markers)} markers in any column of any audit row", not found,
          f"{len(found)} markers found")
    check("the markers did reach the client tables (test is meaningful)",
          bool(markers) and len(client_rows) >= 8)

    print("Who, which client and which fields are still recorded")

    def entry(action: str, entity_type: str, nth: int = 0) -> dict:
        matches = [a for a in client_rows if a["action"] == action and a["entity_type"] == entity_type]
        return matches[nth] if len(matches) > nth else {}

    created_entry = entry("CREATE", "CLIENT")
    check("create: who and which client",
          created_entry.get("username") == USERNAME and created_entry.get("entity_id") == str(client_id))
    snapshot = (created_entry.get("changes") or {}).get("created", {})
    check("create: sensitive fields present but redacted",
          all(snapshot.get(f) == REDACTED for f in
              ("name", "contract_number", "annual_contract_fee", "contract_type", "notes")))
    check("create: dates and priority kept",
          snapshot.get("contract_start") == "2026-01-01" and snapshot.get("priority") == "HIGH")
    check("create: contacts keep ids, not names",
          all(c.get("id") and c.get("name") == REDACTED for c in snapshot.get("contacts", [])))
    check("create: an empty field stays empty (not redacted)",
          any(c.get("email") is None for c in snapshot.get("contacts", [])))
    check("create: which contact is primary is kept",
          [c.get("is_primary") for c in snapshot.get("contacts", [])] == [True, False])

    update = (entry("UPDATE", "CLIENT", 0).get("changes") or {})
    check("update: which fields changed is recorded",
          {"name", "contract_number", "annual_contract_fee", "contract_type", "notes",
           "contacts", "vendors", "priority", "contract_start"} <= set(update))
    check("update: sensitive change has no values",
          update.get("annual_contract_fee") == {"old": REDACTED, "new": REDACTED})
    check("update: priority change keeps its values",
          update.get("priority") == {"old": "HIGH", "new": "LOW"})
    second = (entry("UPDATE", "CLIENT", 1).get("changes") or {})
    check("update: cleared field recorded as set -> empty",
          second.get("contract_number") == {"old": REDACTED, "new": None})

    link_update = (entry("UPDATE", "CLIENT_VENDOR").get("changes") or {})
    check("client-vendor update: yes/no kept, notes redacted",
          link_update.get("analysis_enabled") == {"old": True, "new": False}
          and link_update.get("remediation_notes") == {"old": REDACTED, "new": REDACTED})
    link_delete = (entry("DELETE", "CLIENT_VENDOR").get("changes") or {}).get("deleted", {})
    check("client-vendor delete: vendor kept, notes redacted",
          link_delete.get("vendor_id") == v1 and link_delete.get("remediation_notes") == REDACTED)

    # A status change: one line for the item (CLIENT_ITEM_STATUS).
    tracking = (entry("UPDATE", "CLIENT_ITEM_STATUS").get("changes") or {})
    check("client status: status values and the CVE count kept",
          tracking.get("status", {}).get("new") == "REVIEWING" and tracking.get("cve_count") == 1, str(tracking))

    check("delete: recorded with redacted snapshot",
          (entry("DELETE", "CLIENT").get("changes") or {}).get("deleted", {}).get("name") == REDACTED)

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
