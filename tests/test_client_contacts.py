"""
Client contacts in one place (migration c9d4e7a1f5b2, app/api/clients.py).

- migration: legacy clients.contact_* values move into client_contacts,
  encrypted for their new row, and become the primary contact; a legacy
  contact equal to an existing one isn't copied again (that one becomes
  primary); clients without a legacy contact get their first contact as
  primary; a legacy contact without a name gets a placeholder name; the
  contact_* columns are gone; the output has counts only
- name optional (migration a6f3c8e2d9b5): a contact needs one of name,
  email or phone (also in the database); email-only and phone-only
  contacts are saved, fully empty rows ignored, a malformed email
  refused; existing primary flags unchanged
- the Clients list and the detail page show every contact, the primary
  one (if any) first and marked (also for a client whose only contacts
  were in client_contacts -- the "Company 2" bug)
- create/update: primary is optional and never automatic (not the first
  contact, not when the primary is removed); the marked contact is
  primary; two marked is refused; making, switching and removing the
  primary works (at most one per client, also in the database)
- no plain-text marker in any client table or the audit log
- downgrade gives nameless contacts a placeholder name and fills
  contact_* from the primary contact again; a second upgrade doesn't
  duplicate anything

Runs against a throwaway PostgreSQL instance (started and stopped by the
test, in a temporary folder) with fake data and throwaway keys only.

    .venv/bin/python tests/test_client_contacts.py
"""

import os
import subprocess
import sys
from pathlib import Path

from _tempdir import temp_dir  # noqa: E402  (tests/ is on sys.path)
from _client_keys import write_keys  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_f4_audit_migration import start_postgres  # noqa: E402

USERNAME = "Contacts Tester"
PASSWORD = "correct horse battery staple 42"
MARK = "ZZPLAINMARK"  # in every fake sensitive value; must never be stored

BEFORE = "b3e8f1c6d2a7"
UNIFY = "c9d4e7a1f5b2"
CLIENT_TABLES = ("clients", "client_contacts", "client_vendors")


def main() -> int:
    tmp = temp_dir("contacts-")
    url, stop = start_postgres(tmp)
    try:
        return run(url, tmp)
    finally:
        subprocess.run(stop, capture_output=True)


def run(url: str, tmp: Path) -> int:
    keys = write_keys(tmp / "keys")
    os.environ["DATABASE_URL"] = url
    os.environ["CLIENT_DATA_KEY_DIR"] = str(keys)
    sys.path.insert(0, str(REPO))

    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"  ({detail})" if not ok else ""))
        if not ok:
            failures.append(label)

    def alembic(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "alembic", *args],
                              cwd=REPO, env=dict(os.environ), capture_output=True, text=True)

    from sqlalchemy import create_engine, text

    from app.services.client_crypto import decrypt, encrypt

    engine = create_engine(url)

    def sql(statement: str, **params):
        with engine.begin() as connection:
            return connection.execute(text(statement), params)

    def marker_rows() -> int:
        total = 0
        for table in CLIENT_TABLES + ("audit_logs",):
            total += sql(f"SELECT count(*) FROM {table} t WHERE t::text LIKE :m",
                         m=f"%{MARK}%").scalar()
        return total

    def add_client(label: str, contact: tuple | None) -> int:
        """A client as the old code stored it: encrypted fields, and the
        legacy contact_* columns (name, email, phone) when given."""
        client_id = sql("SELECT nextval(pg_get_serial_sequence('clients', 'id'))").scalar()
        values = {"name": f"{label} {MARK}"}
        if contact:
            values.update(zip(("contact_name", "contact_email", "contact_phone"), contact))
        columns = {
            f"{column}_enc": encrypt(value, table="clients", column=column, row=str(client_id))
            for column, value in values.items()
        }
        sql(f"INSERT INTO clients (id, {', '.join(columns)}, created_at, updated_at) "
            f"VALUES (:id, {', '.join(':' + c for c in columns)}, now(), now())",
            id=client_id, **columns)
        return client_id

    def add_contact(client_id: int, name: str, email: str | None = None, phone: str | None = None) -> int:
        contact_id = sql("SELECT nextval(pg_get_serial_sequence('client_contacts', 'id'))").scalar()
        values = {
            f"{column}_enc": encrypt(value, table="client_contacts", column=column, row=str(contact_id))
            for column, value in (("name", name), ("email", email), ("phone", phone))
        }
        sql("INSERT INTO client_contacts (id, client_id, name_enc, email_enc, phone_enc, created_at, updated_at) "
            "VALUES (:id, :c, :name_enc, :email_enc, :phone_enc, now(), now())",
            id=contact_id, c=client_id, **values)
        return contact_id

    def contacts_of(client_id: int) -> list[dict]:
        rows = sql("SELECT id, name_enc, email_enc, is_primary FROM client_contacts "
                   "WHERE client_id = :c ORDER BY id", c=client_id).all()
        return [
            {
                "id": row.id,
                "name": decrypt(row.name_enc, table="client_contacts", column="name", row=str(row.id)),
                "email": decrypt(row.email_enc, table="client_contacts", column="email", row=str(row.id)),
                "is_primary": row.is_primary,
            }
            for row in rows
        ]

    # ------------------------------------------------------------------
    print("Migration")
    result = alembic("upgrade", BEFORE)
    if result.returncode != 0:
        print(result.stderr[-2000:])
        return 2

    legacy_only = add_client("Legacy only", (f"Lena {MARK}", f"lena{MARK}@example.invalid", "+00 1"))
    duplicate = add_client("Duplicate", (f"Dora {MARK}", f"dora{MARK}@example.invalid", None))
    add_contact(duplicate, f"Other {MARK}")
    dora_id = add_contact(duplicate, f"Dora {MARK}", f"DORA{MARK}@example.invalid ")
    different = add_client("Different", (f"Dan {MARK}", None, None))
    first_of_different = add_contact(different, f"Eve {MARK}")
    # The reported bug: contacts only in client_contacts, none in contact_*.
    table_only = add_client("Company 2", None)
    first_of_table_only = add_contact(table_only, f"Tom {MARK}", f"tom{MARK}@example.invalid")
    add_contact(table_only, f"Tim {MARK}")
    unnamed = add_client("Unnamed", (None, f"nobody{MARK}@example.invalid", None))
    no_contacts = add_client("No contacts", None)

    result = alembic("upgrade", UNIFY)
    output = result.stdout + result.stderr
    check("upgrade runs", result.returncode == 0, output[-1500:])
    check("output: counts only",
          "4 clients had legacy contact fields: 3 moved" in output
          and "1 without a name" in output and "1 already there" in output
          and "1 other clients got their first contact as primary" in output
          and MARK not in output and MARK.lower() not in output,
          output[-600:])
    columns = sql("SELECT count(*) FROM information_schema.columns WHERE table_name = 'clients' "
                  "AND column_name LIKE 'contact%'").scalar()
    check("contact_* columns dropped", columns == 0, str(columns))

    contacts = contacts_of(legacy_only)
    check("legacy-only client: contact moved, primary",
          [(c["name"], c["email"], c["is_primary"]) for c in contacts]
          == [(f"Lena {MARK}", f"lena{MARK}@example.invalid", True)], str(contacts))
    contacts = contacts_of(duplicate)
    check("legacy equal to an existing contact: not duplicated, that one primary",
          len(contacts) == 2 and [c["id"] for c in contacts if c["is_primary"]] == [dora_id], str(contacts))
    contacts = contacts_of(different)
    check("legacy different from existing: moved and primary, the other not",
          len(contacts) == 2 and contacts[0]["id"] == first_of_different
          and not contacts[0]["is_primary"] and contacts[1]["name"] == f"Dan {MARK}"
          and contacts[1]["is_primary"], str(contacts))
    contacts = contacts_of(table_only)
    check("no legacy contact: first contact primary",
          [c["id"] for c in contacts if c["is_primary"]] == [first_of_table_only], str(contacts))
    contacts = contacts_of(unnamed)
    check("legacy contact without a name: placeholder name",
          [(c["name"], c["is_primary"]) for c in contacts] == [("Primary contact", True)], str(contacts))
    check("client without contacts: still none", contacts_of(no_contacts) == [])
    check("no plain-text marker after the migration", marker_rows() == 0)
    try:
        sql("UPDATE client_contacts SET is_primary = true WHERE client_id = :c", c=different)
        check("database refuses two primary contacts", False)
    except Exception:
        check("database refuses two primary contacts", True)

    # ------------------------------------------------------------------
    print("API")
    # The app's models are today's: later migrations (e.g. users.role) too.
    primaries = sql("SELECT id, is_primary FROM client_contacts ORDER BY id").all()
    result = alembic("upgrade", "head")
    check("upgrade to head for the API", result.returncode == 0, (result.stdout + result.stderr)[-800:])
    check("name optional (a6f3c8e2d9b5): existing primary flags unchanged, counts only",
          sql("SELECT id, is_primary FROM client_contacts ORDER BY id").all() == primaries
          and "client_contacts: name optional, 8 existing rows unchanged" in result.stdout
          and MARK not in result.stdout, result.stdout[-400:])
    from fastapi.testclient import TestClient

    from app.db.session import SessionLocal
    from app.main import app
    from app.services.auth import create_user

    with SessionLocal() as db:
        create_user(db, username=USERNAME, password=PASSWORD)
    client = TestClient(app)
    response = client.post("/api/auth/login", data={"username": USERNAME, "password": PASSWORD},
                           follow_redirects=False)
    if response.status_code != 303:
        print(f"login failed: {response.status_code}")
        return 2

    def summary(contacts: list[dict]) -> list[tuple]:
        return [(c["name"], c["email"], c["phone"], c["is_primary"]) for c in contacts]

    listed = {item["id"]: item for item in client.get("/api/clients/").json()}
    check("list: every contact, primary first (the 'Company 2' bug too)",
          [(c["name"], c["is_primary"]) for c in listed[table_only]["contacts"]]
          == [(f"Tom {MARK}", True), (f"Tim {MARK}", False)]
          and listed[table_only]["contacts"][0]["email"] == f"tom{MARK}@example.invalid"
          and "contact_name" not in listed[table_only],
          str(listed[table_only]))
    check("list: migrated legacy contact shown",
          summary(listed[legacy_only]["contacts"])
          == [(f"Lena {MARK}", f"lena{MARK}@example.invalid", "+00 1", True)]
          and [c["name"] for c in listed[different]["contacts"]] == [f"Dan {MARK}", f"Eve {MARK}"])
    check("list: client without contacts shows none", listed[no_contacts]["contacts"] == [])

    detail = client.get(f"/api/clients/{different}").json()
    check("detail: every contact, primary first and marked",
          [(c["name"], c["is_primary"]) for c in detail["contacts"]]
          == [(f"Dan {MARK}", True), (f"Eve {MARK}", False)]
          and "contact_name" not in detail, str(detail)[:400])

    created = client.post("/api/clients/", json={
        "name": f"New {MARK}",
        "contacts": [{"name": f"Ann {MARK}"}, {"name": f"Bob {MARK}", "email": f"bob{MARK}@example.invalid"}],
    })
    check("create: none marked -> no primary (never automatic)",
          created.status_code == 201
          and [c["is_primary"] for c in created.json()["contacts"]] == [False, False],
          created.text[:300])
    new_id = created.json()["id"]
    created = client.post("/api/clients/", json={
        "name": f"New2 {MARK}",
        "contacts": [{"name": f"Ann {MARK}"}, {"name": f"Bob {MARK}", "is_primary": True}],
    })
    check("create: marked contact primary, listed first",
          created.status_code == 201
          and [(c["name"], c["is_primary"]) for c in created.json()["contacts"]]
          == [(f"Bob {MARK}", True), (f"Ann {MARK}", False)],
          created.text[:300])
    refused = client.post("/api/clients/", json={
        "name": f"Bad {MARK}",
        "contacts": [{"name": "A", "is_primary": True}, {"name": "B", "is_primary": True}],
    })
    check("create: two primary contacts refused, nothing saved",
          refused.status_code == 400
          and sql("SELECT count(*) FROM clients").scalar() == 8)

    created = client.post("/api/clients/", json={
        "name": f"Only email {MARK}",
        "contacts": [
            {"email": f" only{MARK}@example.invalid "},
            {"name": "", "email": "  ", "phone": ""},
            {"name": None, "email": None, "phone": None, "is_primary": True},
            {"phone": "+00 9"},
        ],
    })
    check("create: email-only and phone-only contacts saved, empty rows ignored, no primary",
          created.status_code == 201
          and summary(created.json()["contacts"])
          == [(None, f"only{MARK}@example.invalid", None, False), (None, None, "+00 9", False)],
          created.text[:400])
    email_only_id = created.json()["id"]
    check("... stored encrypted, without a name",
          [(c["name"], c["email"]) for c in contacts_of(email_only_id)]
          == [(None, f"only{MARK}@example.invalid"), (None, None)])
    for label, email in (("no @", "nobody.example.invalid"), ("no domain dot", "a@b"), ("space", "a b@c.d")):
        refused = client.post("/api/clients/", json={
            "name": f"Bad email {MARK}", "contacts": [{"name": "A", "email": email}],
        })
        check(f"create: invalid email refused ({label}), nothing saved",
              refused.status_code == 400 and "email" in refused.text
              and sql("SELECT count(*) FROM clients").scalar() == 9, refused.text[:200])
    try:
        sql("INSERT INTO client_contacts (id, client_id, created_at, updated_at) "
            "VALUES (nextval(pg_get_serial_sequence('client_contacts', 'id')), :c, now(), now())",
            c=email_only_id)
        check("database refuses a fully empty contact", False)
    except Exception:
        check("database refuses a fully empty contact", True)

    contacts = client.get(f"/api/clients/{new_id}").json()["contacts"]
    ann, bob = contacts[0], contacts[1]
    updated = client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"id": ann["id"], "name": ann["name"], "is_primary": True},
                     {"id": bob["id"], "name": bob["name"], "email": bob["email"]}],
    })
    check("update: make a contact primary",
          updated.status_code == 200
          and [(c["id"], c["is_primary"]) for c in updated.json()["contacts"]]
          == [(ann["id"], True), (bob["id"], False)], updated.text[:400])
    updated = client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"id": ann["id"], "name": ann["name"]},
                     {"id": bob["id"], "name": bob["name"], "email": bob["email"], "is_primary": True}],
    })
    check("update: switch the primary contact",
          updated.status_code == 200
          and [(c["id"], c["is_primary"]) for c in updated.json()["contacts"]]
          == [(bob["id"], True), (ann["id"], False)], updated.text[:400])
    check("... and the list follows",
          [(c["id"], c["is_primary"])
           for c in {c["id"]: c for c in client.get("/api/clients/").json()}[new_id]["contacts"]]
          == [(bob["id"], True), (ann["id"], False)])
    updated = client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"id": ann["id"], "name": ann["name"]},
                     {"id": bob["id"], "name": bob["name"], "email": bob["email"]}],
    })
    check("update: remove primary -> zero primaries",
          updated.status_code == 200
          and [(c["id"], c["is_primary"]) for c in updated.json()["contacts"]]
          == [(ann["id"], False), (bob["id"], False)], updated.text[:400])
    client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"id": ann["id"], "name": ann["name"]},
                     {"id": bob["id"], "name": bob["name"], "is_primary": True}],
    })
    updated = client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"id": ann["id"], "name": ann["name"]}, {"name": f"Cid {MARK}"}],
    })
    check("update: primary contact removed -> no new primary",
          updated.status_code == 200
          and summary(updated.json()["contacts"])
          == [(f"Ann {MARK}", None, None, False), (f"Cid {MARK}", None, None, False)], updated.text[:400])
    cid = updated.json()["contacts"][1]
    updated = client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"id": ann["id"], "name": ann["name"]},
                     {"id": cid["id"], "name": "", "email": f"cid{MARK}@example.invalid"},
                     {"name": " ", "email": "", "phone": " "}],
    })
    check("update: name cleared but email kept -> saved without a name; empty row ignored",
          updated.status_code == 200
          and summary(updated.json()["contacts"])
          == [(f"Ann {MARK}", None, None, False), (None, f"cid{MARK}@example.invalid", None, False)],
          updated.text[:400])
    refused = client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"id": ann["id"], "name": ann["name"], "email": "not-an-email"}],
    })
    check("update: invalid email refused, nothing changed",
          refused.status_code == 400 and len(contacts_of(new_id)) == 2)
    refused = client.put(f"/api/clients/{new_id}", json={
        "name": f"New {MARK}",
        "contacts": [{"name": "A", "is_primary": True}, {"name": "B", "is_primary": True}],
    })
    check("update: two primary contacts refused, nothing changed",
          refused.status_code == 400 and len(contacts_of(new_id)) == 2)
    unchanged = client.put(f"/api/clients/{new_id}", json={"name": f"Renamed {MARK}"})
    check("update without contacts: contacts kept",
          unchanged.status_code == 200 and len(unchanged.json()["contacts"]) == 2)
    cleared = client.put(f"/api/clients/{new_id}", json={"name": f"New {MARK}", "contacts": []})
    check("update: all contacts removed",
          cleared.status_code == 200 and cleared.json()["contacts"] == []
          and {c["id"]: c for c in client.get("/api/clients/").json()}[new_id]["contacts"] == [])
    audit = sql("SELECT changes::text FROM audit_logs WHERE entity_type = 'CLIENT' "
                "AND changes::text LIKE '%is_primary%' ORDER BY id").all()
    check("audit log records primary changes", len(audit) >= 1)
    check("no plain-text marker after API writes (incl. the audit log)", marker_rows() == 0)

    # ------------------------------------------------------------------
    print("Rollback")
    result = alembic("downgrade", BEFORE)
    check("downgrade runs", result.returncode == 0, (result.stdout + result.stderr)[-800:])
    check("downgrade: nameless contacts get the placeholder name (counts only)",
          "2 contacts without a name got the placeholder name" in result.stdout
          and [decrypt(row.name_enc, table="client_contacts", column="name", row=str(row.id))
               for row in sql("SELECT id, name_enc FROM client_contacts WHERE client_id = :c ORDER BY id",
                              c=email_only_id)] == ["Contact", "Contact"],
          result.stdout[-400:])
    row = sql("SELECT contact_name_enc, contact_email_enc FROM clients WHERE id = :c", c=table_only).one()
    check("downgrade: contact_* filled from the primary contact",
          decrypt(row.contact_name_enc, table="clients", column="contact_name", row=str(table_only))
          == f"Tom {MARK}"
          and decrypt(row.contact_email_enc, table="clients", column="contact_email", row=str(table_only))
          == f"tom{MARK}@example.invalid")
    count_before = sql("SELECT count(*) FROM client_contacts").scalar()
    result = alembic("upgrade", UNIFY)
    check("upgrade again: nothing duplicated",
          result.returncode == 0 and "0 moved" in result.stdout
          and sql("SELECT count(*) FROM client_contacts").scalar() == count_before,
          (result.stdout + result.stderr)[-800:])
    engine.dispose()

    print()
    print("All passed" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
