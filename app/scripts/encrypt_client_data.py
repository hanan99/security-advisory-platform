"""
Encrypt, check, restore or re-key the sensitive client data
(app/services/client_crypto.py). Prints counts only -- never a value or
a key. Each command runs in one transaction: all or nothing.

    python -m app.scripts.encrypt_client_data encrypt [--dry-run]
        Step 2 of the migration: encrypts the plain-text values of
        existing rows into the *_enc columns (and the contract-number
        blind index), and checks each one by decrypting it. Rows already
        encrypted are checked against their plain value, not rewritten.
        Stops first if two clients share a contract number.

    python -m app.scripts.encrypt_client_data check
        Decrypts every encrypted value, checks the blind indexes, and
        counts values per key id. Exit code 1 if anything fails.

    python -m app.scripts.encrypt_client_data restore-plaintext [--dry-run]
        Rollback: writes the decrypted values back into the plain columns
        (they must exist: before step 3, or after downgrading it).

    python -m app.scripts.encrypt_client_data rotate [--dry-run]
        Key rotation: re-encrypts every value not under the current key
        (the old key as client-data.previous.key) and recomputes every
        blind index with the current index key.

In production, run it through deploy/release/run_as_service.sh
encrypt-client-data <command>: as secmon, with the database login and
the keys from systemd, never through your shell.
"""

import argparse
import sys
from collections import Counter

from sqlalchemy import inspect, text

from app.db.encrypted_fields import EncryptedField
from app.db.models import Client, ClientContact, ClientVendor, PatchSchedule, PatchScheduleNote
from app.db.session import engine
from app.services.client_crypto import (
    ClientDataKeyError,
    blind_index,
    decrypt,
    encrypt,
    key_id_of,
    keyring,
)

MODELS = (Client, ClientContact, ClientVendor)

# Tables created encrypted (never had plain columns): only check and
# rotate cover them, while they exist. Patch scheduling (trial).
ENCRYPTED_FROM_START = (PatchSchedule, PatchScheduleNote)


def _checked_models(connection) -> tuple:
    tables = set(inspect(connection).get_table_names())
    return MODELS + tuple(m for m in ENCRYPTED_FROM_START if m.__tablename__ in tables)


class Failed(Exception):
    pass


def _key_columns(model) -> list[str]:
    return ["client_id", "vendor_id"] if model is ClientVendor else ["id"]


def _row_key(model, row) -> str:
    if model is ClientVendor:
        return f"{row._mapping['client_id']}:{row._mapping['vendor_id']}"
    return str(row._mapping["id"])


def _legacy_field(name: str) -> EncryptedField:
    field = EncryptedField()
    field.__set_name__(Client, name)
    return field


# The client's own contact fields, moved into client_contacts by migration
# c9d4e7a1f5b2: still handled while their columns exist (before that
# migration, or after downgrading it).
LEGACY_CLIENT_FIELDS = [
    _legacy_field(name)
    for name in ("contact_name", "contact_email", "contact_phone")
]


def _client_columns(connection) -> set[str]:
    return {column["name"] for column in inspect(connection).get_columns("clients")}


def _fields(connection, model):
    fields = model.encrypted_fields()
    if model is Client and "contact_name_enc" in _client_columns(connection):
        fields += LEGACY_CLIENT_FIELDS
    return fields


def _plain_columns_present(connection) -> bool:
    return "name" in _client_columns(connection)


def _rows(connection, model, columns: list[str]):
    keys = _key_columns(model)
    return connection.execute(text(
        f"SELECT {', '.join(keys + columns)} FROM {model.__tablename__} ORDER BY {', '.join(keys)}"
    )).all()


def _update(connection, model, row, values: dict) -> None:
    keys = _key_columns(model)
    assignments = ", ".join(f"{column} = :{column}" for column in values)
    where = " AND ".join(f"{key} = :key_{key}" for key in keys)
    connection.execute(
        text(f"UPDATE {model.__tablename__} SET {assignments} WHERE {where}"),
        {**values, **{f"key_{key}": row._mapping[key] for key in keys}},
    )


def _check_no_duplicate_contract_numbers(connection) -> None:
    duplicates = connection.execute(text(
        "SELECT count(*) FROM (SELECT contract_number FROM clients "
        "WHERE contract_number IS NOT NULL GROUP BY contract_number HAVING count(*) > 1) d"
    )).scalar()
    if duplicates:
        raise Failed(
            f"{duplicates} contract numbers are used by more than one client; the blind "
            "index allows each only once. Fix them in the app first; nothing was changed."
        )


def cmd_encrypt(connection) -> None:
    if not _plain_columns_present(connection):
        raise Failed("the plain-text columns are already gone: nothing to encrypt")
    _check_no_duplicate_contract_numbers(connection)

    for model in MODELS:
        table = model.__tablename__
        fields = _fields(connection, model)
        columns = [field.name for field in fields] + [field.column_attr for field in fields]
        counts = Counter()
        for row in _rows(connection, model, columns):
            counts["rows"] += 1
            row_key = _row_key(model, row)
            values = {}
            for field in fields:
                plain = field.to_text(row._mapping[field.name])
                stored = row._mapping[field.column_attr]
                if plain is None:
                    continue
                if stored is not None:
                    if decrypt(stored, table=table, column=field.name, row=row_key) != plain:
                        raise Failed(
                            f"{table}.{field.name} of row {row_key}: the encrypted value doesn't "
                            "match the plain one; nothing was changed"
                        )
                    counts["already encrypted"] += 1
                    continue
                stored = encrypt(plain, table=table, column=field.name, row=row_key)
                if decrypt(stored, table=table, column=field.name, row=row_key) != plain:
                    raise Failed(f"{table}.{field.name} of row {row_key}: round trip failed")
                values[field.column_attr] = stored
                if field.blind_index:
                    values[field.index_attr] = blind_index(plain, table=table, column=field.name)
                counts["values encrypted"] += 1
            if values:
                _update(connection, model, row, values)
        print(f"{table}: {counts['rows']} rows, {counts['values encrypted']} values encrypted, "
              f"{counts['already encrypted']} already encrypted")

    left = 0
    for model in MODELS:
        for field in _fields(connection, model):
            left += connection.execute(text(
                f"SELECT count(*) FROM {model.__tablename__} "
                f"WHERE {field.name} IS NOT NULL AND {field.column_attr} IS NULL"
            )).scalar()
    if left:
        raise Failed(f"{left} plain values still without an encrypted value; nothing was changed")
    print("all plain values have an encrypted value")


def cmd_check(connection) -> None:
    current = keyring().current.key_id
    failures = 0
    by_key = Counter()
    for model in _checked_models(connection):
        table = model.__tablename__
        fields = _fields(connection, model)
        columns = [field.column_attr for field in fields]
        columns += [field.index_attr for field in fields if field.blind_index]
        counts = Counter()
        for row in _rows(connection, model, columns):
            counts["rows"] += 1
            row_key = _row_key(model, row)
            for field in fields:
                stored = row._mapping[field.column_attr]
                if stored is None:
                    continue
                try:
                    plain = decrypt(stored, table=table, column=field.name, row=row_key)
                except ClientDataKeyError as exc:
                    failures += 1
                    print(f"  FAILED: {exc}")
                    continue
                counts["values ok"] += 1
                by_key[key_id_of(stored)] += 1
                if field.blind_index and row._mapping[field.index_attr] != blind_index(
                    plain, table=table, column=field.name
                ):
                    failures += 1
                    print(f"  FAILED: {table}.{field.index_attr} of row {row_key} doesn't match")
        print(f"{table}: {counts['rows']} rows, {counts['values ok']} values decrypt correctly")
    for key_id, count in sorted(by_key.items()):
        print(f"key {key_id}{' (current)' if key_id == current else ''}: {count} values")
    if _plain_columns_present(connection):
        print("note: the plain-text columns still exist (step 3 not run yet)")
    if failures:
        raise Failed(f"{failures} values failed")
    print("check passed")


def cmd_restore_plaintext(connection) -> None:
    if not _plain_columns_present(connection):
        raise Failed("the plain-text columns don't exist: downgrade step 3 first")
    for model in MODELS:
        table = model.__tablename__
        fields = _fields(connection, model)
        restored = rows = 0
        for row in _rows(connection, model, [field.column_attr for field in fields]):
            rows += 1
            row_key = _row_key(model, row)
            values = {}
            for field in fields:
                stored = row._mapping[field.column_attr]
                if stored is not None:
                    values[field.name] = field.from_text(
                        decrypt(stored, table=table, column=field.name, row=row_key)
                    )
            if values:
                _update(connection, model, row, values)
                restored += len(values)
        print(f"{table}: {rows} rows, {restored} values restored to the plain columns")


def cmd_rotate(connection) -> None:
    current = keyring().current.key_id
    for model in _checked_models(connection):
        table = model.__tablename__
        fields = _fields(connection, model)
        counts = Counter()
        columns = [field.column_attr for field in fields]
        for row in _rows(connection, model, columns):
            row_key = _row_key(model, row)
            values = {}
            for field in fields:
                stored = row._mapping[field.column_attr]
                if stored is None:
                    continue
                plain = decrypt(stored, table=table, column=field.name, row=row_key)
                if key_id_of(stored) != current:
                    values[field.column_attr] = encrypt(plain, table=table, column=field.name, row=row_key)
                    counts["re-encrypted"] += 1
                if field.blind_index:
                    values[field.index_attr] = blind_index(plain, table=table, column=field.name)
                    counts["blind indexes"] += 1
            if values:
                _update(connection, model, row, values)
        print(f"{table}: {counts['re-encrypted']} values re-encrypted with key {current}, "
              f"{counts['blind indexes']} blind indexes recomputed")


COMMANDS = {
    "encrypt": cmd_encrypt,
    "check": cmd_check,
    "restore-plaintext": cmd_restore_plaintext,
    "rotate": cmd_rotate,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=sorted(COMMANDS))
    parser.add_argument("--dry-run", action="store_true",
                        help="do everything, then roll back")
    args = parser.parse_args()

    print(f"database: {engine.url.get_backend_name()} {engine.url.database}")
    try:
        print(f"current key id: {keyring().current.key_id}")
        with engine.connect() as connection:
            transaction = connection.begin()
            try:
                COMMANDS[args.command](connection)
            except BaseException:
                transaction.rollback()
                raise
            if args.dry_run or args.command == "check":
                transaction.rollback()
                if args.dry_run:
                    print("dry run: rolled back, nothing changed")
            else:
                transaction.commit()
                print("committed")
    except (Failed, ClientDataKeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
