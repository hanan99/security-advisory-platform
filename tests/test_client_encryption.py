"""
Field-level encryption of client data (app/services/client_crypto.py,
app/db/encrypted_fields.py, the three migration steps and
app/scripts/encrypt_client_data.py).

- migration path: plain rows from before -> step 1 (columns) -> step 3 is
  refused while anything is unencrypted -> encrypt --dry-run changes
  nothing -> encrypt -> check -> step 3 drops the plain columns
- no plain-text marker ever appears in any client table or the audit log
  (every column of every row, read as text), before or after API writes
- an encrypted value moved to another row, or to another column of the
  same row, fails to decrypt: the API answers 503 and shows nothing
- a wrong or missing key fails clearly (503 + a log message naming table,
  column, row and key id, never a value); the check script exits 1
- the API works as before for a logged-in user: create, list (sorted by
  name), detail, update, client-vendor links, vendor/advisory client
  lists; duplicate contract numbers are refused via the blind index
- key rotation re-encrypts everything under the new key
- rollback: step 3 down + restore-plaintext brings the plain values back,
  and step 1 then downgrades cleanly

Runs against a throwaway PostgreSQL instance (started and stopped by the
test, in a temporary folder) with fake data and throwaway keys only.

    .venv/bin/python tests/test_client_encryption.py
"""

import logging
import os
import subprocess
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import write_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402

USERNAME = "Crypto Tester"
PASSWORD = "correct horse battery staple 42"
MARK = "ZZPLAINMARK"  # in every fake sensitive value; must never be stored

BEFORE_STEP_1 = "d4a7b2e9c1f3"
STEP_1 = "e5c1a9d3b7f2"
STEP_3 = "f8b3d6a2c4e1"
CLIENT_TABLES = ("clients", "client_contacts", "client_vendors")


def main() -> int:
    tmp = temp_dir("crypto-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    keys = tmp / "keys"
    write_keys(keys)
    os.environ["DATABASE_URL"] = url
    os.environ["CLIENT_DATA_KEY_DIR"] = str(keys)
    sys.path.insert(0, str(REPO))

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def tool(*args: str, key_dir: Path | None = None) -> subprocess.CompletedProcess:
        env = {**os.environ, "CLIENT_DATA_KEY_DIR": str(key_dir or keys)}
        return subprocess.run([sys.executable, "-W", "ignore", *args], cwd=REPO, env=env,
                              capture_output=True, text=True)

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return tool("-m", "alembic", *args)

    def script(*args: str, key_dir: Path | None = None) -> subprocess.CompletedProcess:
        return tool("-m", "app.scripts.encrypt_client_data", *args, key_dir=key_dir)

    from sqlalchemy import create_engine, text
    engine = create_engine(url)

    def sql(statement: str, **params):
        with engine.begin() as connection:
            return connection.execute(text(statement), params)

    def marker_rows() -> int:
        """Rows of any client table (or the audit log) that contain the
        plain-text marker anywhere, every column read as text."""
        total = 0
        for table in CLIENT_TABLES + ("audit_logs",):
            total += sql(f"SELECT count(*) FROM {table} t WHERE t::text LIKE :m",
                         m=f"%{MARK}%").scalar()
        return total

    # ------------------------------------------------------------------
    print("Migration from plain-text rows")
    result = alembic("upgrade", BEFORE_STEP_1)
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2
    vendor_id = sql("INSERT INTO vendors (name) VALUES ('CryptoVendor') RETURNING id").scalar()
    old_ids = []
    for n in range(3):
        client_id = sql(
            "INSERT INTO clients (name, contract_number, annual_contract_fee, contract_type, "
            "priority, contact_name, contact_email, contact_phone, notes, created_at, updated_at) "
            "VALUES (:name, :number, 1234.5, :ctype, 'high', :cname, :email, :phone, :notes, now(), now()) "
            "RETURNING id",
            name=f"Old {MARK} client {n}", number=f"OLD-{MARK}-{n}", ctype=f"Gold {MARK}",
            cname=f"Contact {MARK}", email=f"{MARK.lower()}{n}@example.invalid",
            phone=f"+39 000 {MARK}", notes=f"Notes {MARK}",
        ).scalar()
        old_ids.append(client_id)
        sql("INSERT INTO client_contacts (client_id, name, email, phone, created_at, updated_at) "
            "VALUES (:c, :name, :email, NULL, now(), now())",
            c=client_id, name=f"Person {MARK}", email=f"p{MARK}@example.invalid")
        sql("INSERT INTO client_vendors (client_id, vendor_id, analysis_enabled, remediation_enabled, "
            "remediation_notes, sla_remediation) VALUES (:c, :v, true, false, :notes, :sla)",
            c=client_id, v=vendor_id, notes=f"Remediate {MARK}", sla=f"48h {MARK}")

    check("step 1 (add encrypted columns) runs without a key",
          alembic("upgrade", STEP_1).returncode == 0)
    result = alembic("upgrade", STEP_3)
    check("step 3 refused while values aren't encrypted",
          result.returncode != 0 and "not encrypted" in result.stdout + result.stderr,
          result.stdout[-300:])
    check("... and changed nothing (plain columns still there)",
          sql("SELECT count(*) FROM clients WHERE name IS NOT NULL").scalar() == 3)

    result = script("encrypt", "--dry-run")
    check("encrypt --dry-run: rolled back",
          result.returncode == 0 and "rolled back" in result.stdout
          and sql("SELECT count(*) FROM clients WHERE name_enc IS NOT NULL").scalar() == 0,
          result.stdout + result.stderr)
    result = script("encrypt")
    check("encrypt: every value encrypted and checked",
          result.returncode == 0 and "clients: 3 rows, 24 values encrypted" in result.stdout
          and "client_contacts: 3 rows, 6 values encrypted" in result.stdout
          and "client_vendors: 3 rows, 6 values encrypted" in result.stdout,
          result.stdout + result.stderr)
    check("encrypt output: counts only, no values", MARK not in result.stdout + result.stderr)
    result = script("encrypt")
    check("encrypt again: nothing new, existing values verified",
          result.returncode == 0 and "0 values encrypted, 24 already encrypted" in result.stdout,
          result.stdout + result.stderr)
    result = script("check")
    check("check passes", result.returncode == 0 and "check passed" in result.stdout,
          result.stdout + result.stderr)

    result = alembic("upgrade", STEP_3)
    check("step 3 drops the plain columns", result.returncode == 0, result.stderr[-500:])
    plain_left = sql(
        "SELECT count(*) FROM information_schema.columns WHERE table_name IN "
        "('clients','client_contacts','client_vendors') AND column_name IN "
        "('name','contract_number','annual_contract_fee','contract_type','contact_name',"
        "'contact_email','contact_phone','notes','email','phone','remediation_notes','sla_remediation')"
    ).scalar()
    check("no plain-text columns left", plain_left == 0, str(plain_left))
    check("no plain-text marker anywhere after migration", marker_rows() == 0)
    stored = sql("SELECT name_enc FROM clients ORDER BY id LIMIT 1").scalar()
    check("stored format v1:<key id>:<data>",
          stored.startswith("v1:") and len(stored.split(":")) == 3 and len(stored.split(":")[1]) == 8)
    check("same value, different ciphertext (random nonce)",
          sql("SELECT count(DISTINCT contract_type_enc) FROM clients").scalar() == 3)

    # The API below is the current code: the rest of the schema too (the
    # legacy contact_* values move into client_contacts, encrypted).
    result = alembic("upgrade", "head")
    check("later migrations up to head", result.returncode == 0, result.stderr[-500:])
    check("no plain-text marker anywhere at head", marker_rows() == 0)

    # ------------------------------------------------------------------
    print("API for a logged-in user")
    from fastapi.testclient import TestClient

    from app.db.session import SessionLocal
    from app.main import app
    from app.services.auth import create_user
    from app.services.client_crypto import reset_keyring

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    listed = client.get("/api/clients/").json()
    old = {item["id"]: item for item in listed}
    check("migrated rows decrypt through the API",
          old[old_ids[1]]["name"] == f"Old {MARK} client 1"
          and old[old_ids[1]]["contract_number"] == f"OLD-{MARK}-1"
          and old[old_ids[1]]["annual_contract_fee"] in ("1234.50", 1234.5)
          and old[old_ids[1]]["contacts"][0]["email"] == f"{MARK.lower()}1@example.invalid"
          and old[old_ids[1]]["priority"] == "high",
          str(old.get(old_ids[1])))

    created = client.post("/api/clients/", json={
        "name": f"Alpha {MARK}", "contract_number": f"NEW-{MARK}-1",
        "annual_contract_fee": "98765.43", "contract_type": f"Platinum {MARK}",
        "priority": "low", "notes": f"Some notes {MARK}",
        "contract_start": "2026-01-01", "contract_end": "2027-01-01",
        "contacts": [{"name": f"Ann {MARK}", "email": f"ann{MARK}@example.invalid", "phone": "+39 1"}],
        "vendors": [{"vendor_id": vendor_id, "analysis_enabled": True,
                     "remediation_notes": f"Patch {MARK}", "sla_remediation": f"24h {MARK}"}],
    })
    check("create client", created.status_code == 201, created.text[:300])
    new_id = created.json()["id"]
    detail = client.get(f"/api/clients/{new_id}").json()
    check("detail returns the plain values",
          detail["name"] == f"Alpha {MARK}" and detail["contract_number"] == f"NEW-{MARK}-1"
          and detail["annual_contract_fee"] in ("98765.43", 98765.43)
          and detail["contract_type"] == f"Platinum {MARK}" and detail["notes"] == f"Some notes {MARK}"
          and detail["contract_end"] == "2027-01-01"
          and detail["contacts"][0]["email"] == f"ann{MARK}@example.invalid"
          and detail["vendors"][0]["remediation_notes"] == f"Patch {MARK}"
          and detail["vendors"][0]["sla_remediation"] == f"24h {MARK}",
          str(detail)[:400])
    duplicate = client.post("/api/clients/", json={"name": "Other", "contract_number": f"NEW-{MARK}-1"})
    check("duplicate contract number refused (blind index)", duplicate.status_code == 409)
    duplicate_old = client.post("/api/clients/", json={"name": "Other", "contract_number": f"OLD-{MARK}-0"})
    check("... also against a migrated client", duplicate_old.status_code == 409)

    updated = client.put(f"/api/clients/{new_id}", json={
        "name": f"Aardvark {MARK}", "contract_number": f"NEW-{MARK}-2", "annual_contract_fee": "10",
        "contract_type": f"Silver {MARK}", "priority": "medium", "notes": None,
        "contacts": [{"id": detail["contacts"][0]["id"], "name": f"Ann B {MARK}", "email": None},
                     {"name": f"Bob {MARK}", "phone": "+39 2"}],
        "vendors": [{"vendor_id": vendor_id, "remediation_notes": f"Patched {MARK}"}],
    })
    check("update client", updated.status_code == 200, updated.text[:300])
    body = updated.json()
    check("update: new values read back",
          body["name"] == f"Aardvark {MARK}" and body["contract_number"] == f"NEW-{MARK}-2"
          and body["annual_contract_fee"] in ("10.00", 10.0) and body["notes"] is None
          and [c["name"] for c in body["contacts"]] == [f"Ann B {MARK}", f"Bob {MARK}"]
          and body["vendors"][0]["remediation_notes"] == f"Patched {MARK}"
          and body["vendors"][0]["sla_remediation"] is None,
          str(body)[:400])
    reused = client.post("/api/clients/", json={"name": "Reuse", "contract_number": f"NEW-{MARK}-1"})
    check("old contract number free again after the change", reused.status_code == 201)
    link = client.put(f"/api/clients/{old_ids[0]}/vendors/{vendor_id}",
                      json={"analysis_enabled": False, "remediation_notes": f"Link {MARK}"})
    check("client-vendor link update",
          link.status_code == 200 and link.json()["remediation_notes"] == f"Link {MARK}")
    names = [item["name"] for item in client.get("/api/clients/").json()]
    check("list sorted by name (after decrypting)", names == sorted(names, key=str.casefold), str(names))
    vendor_clients = client.get(f"/api/vendors/{vendor_id}/clients")
    check("vendor's client list works, sorted",
          vendor_clients.status_code == 200
          and [c["client_name"] for c in vendor_clients.json()]
          == sorted([c["client_name"] for c in vendor_clients.json()], key=str.casefold),
          vendor_clients.text[:300])
    check("no plain-text marker anywhere after API writes (incl. the audit log)", marker_rows() == 0)

    # ------------------------------------------------------------------
    print("Encrypted values can't be moved")
    logging.getLogger("security_monitor").disabled = True  # expected error lines below
    a, b = old_ids[0], old_ids[1]
    original = sql("SELECT name_enc, notes_enc FROM clients WHERE id = :b", b=b).one()
    sql("UPDATE clients SET name_enc = (SELECT name_enc FROM clients WHERE id = :a) WHERE id = :b", a=a, b=b)
    response = client.get(f"/api/clients/{b}")
    check("value swapped from another row: 503, nothing shown",
          response.status_code == 503 and MARK not in response.text, response.text[:200])
    sql("UPDATE clients SET name_enc = :v WHERE id = :b", v=original.name_enc, b=b)
    sql("UPDATE clients SET notes_enc = contract_type_enc WHERE id = :b", b=b)
    response = client.get(f"/api/clients/{b}")
    check("value swapped from another column: 503", response.status_code == 503)
    sql("UPDATE clients SET notes_enc = :v WHERE id = :b", v=original.notes_enc, b=b)
    check("restored: the client reads again", client.get(f"/api/clients/{b}").status_code == 200)
    result = script("check")
    check("check passes again", result.returncode == 0, result.stdout + result.stderr)

    # ------------------------------------------------------------------
    print("Wrong or missing key")
    wrong = tmp / "wrong-keys"
    write_keys(wrong)
    os.environ["CLIENT_DATA_KEY_DIR"] = str(wrong)
    reset_keyring()
    response = client.get("/api/clients/")
    check("wrong key: 503 with a clear message",
          response.status_code == 503 and "encryption key is missing or wrong" in response.text)
    check("wrong key: advisories still work", client.get("/api/advisories/").status_code == 200)
    result = script("check", key_dir=wrong)
    check("wrong key: check exits 1 naming the key id, no values",
          result.returncode == 1 and "isn't loaded" in result.stdout and MARK not in result.stdout,
          result.stdout[-300:])
    os.environ["CLIENT_DATA_KEY_DIR"] = str(tmp / "no-such-dir")
    reset_keyring()
    check("missing key: 503", client.get("/api/clients/").status_code == 503)
    created_without = client.post("/api/clients/", json={"name": f"Nokey {MARK}"})
    check("missing key: nothing can be written in plain text instead",
          created_without.status_code == 503 and marker_rows() == 0)
    os.environ["CLIENT_DATA_KEY_DIR"] = str(keys)
    reset_keyring()
    check("right key again: works", client.get("/api/clients/").status_code == 200)

    # ------------------------------------------------------------------
    print("Key rotation")
    new_keys = tmp / "new-keys"
    write_keys(new_keys, previous=keys)
    result = script("rotate", key_dir=new_keys)
    check("rotate: re-encrypts with the new key", result.returncode == 0 and "re-encrypted" in result.stdout,
          result.stdout + result.stderr)
    (new_keys / "client-data.previous.key").unlink()
    result = script("check", key_dir=new_keys)
    check("after rotation: everything decrypts with the new key alone",
          result.returncode == 0 and "check passed" in result.stdout, result.stdout + result.stderr)
    os.environ["CLIENT_DATA_KEY_DIR"] = str(new_keys)
    reset_keyring()
    check("after rotation: API works, contract number still found",
          client.get("/api/clients/").status_code == 200
          and client.post("/api/clients/", json={"name": "x", "contract_number": f"OLD-{MARK}-2"}).status_code == 409)
    keys = new_keys

    # ------------------------------------------------------------------
    print("Rollback: plain columns back")
    result = alembic("downgrade", STEP_1)
    check("step 3 downgrade: plain columns re-added", result.returncode == 0, result.stderr[-300:])
    result = script("restore-plaintext")
    check("restore-plaintext", result.returncode == 0 and "values restored" in result.stdout,
          result.stdout + result.stderr)
    check("plain values back (every client has its name again)",
          sql("SELECT count(*) FROM clients WHERE name IS NULL").scalar() == 0
          and sql("SELECT count(*) FROM clients WHERE name LIKE :m", m=f"%{MARK}%").scalar() == 4)
    result = alembic("downgrade", BEFORE_STEP_1)
    check("step 1 downgrade after restoring", result.returncode == 0, result.stderr[-300:])
    engine.dispose()

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
