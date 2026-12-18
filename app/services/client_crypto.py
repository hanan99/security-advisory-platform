"""
Field-level encryption of sensitive client data.

Values are encrypted with AES-256-GCM, a new random 96-bit nonce per value,
and stored as text:

    v1:<key id>:<base64(nonce || ciphertext || tag)>

Each value is bound to where it belongs: the GCM associated data is
"security-monitor|v1|<table>|<column>|<row>", so a value copied to another
row or column fails to decrypt instead of showing up there.

The contract number also gets a blind index -- HMAC-SHA256 with a separate
key -- for exact lookups and the "no duplicate contract numbers" rule
without storing the number in plain text.

Keys are files holding 32 random bytes, base64-encoded, in one directory:

    client-data.key            encryption key (current)
    client-index.key           blind-index key
    client-data.previous.key   optional: an older encryption key, used only
                               to decrypt (during a key rotation)

The directory is CLIENT_DATA_KEY_DIR, or else systemd's
CREDENTIALS_DIRECTORY (production: LoadCredential= in the service unit,
so only the service itself can read the keys). Keys are read on first
use, never at import: code that doesn't touch client data (collectors,
migrations without data steps) never needs them.

Errors name the table, column, row and key id -- never a value or a key.
"""

import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT_VERSION = "v1"
DATA_KEY_FILE = "client-data.key"
INDEX_KEY_FILE = "client-index.key"
PREVIOUS_DATA_KEY_FILE = "client-data.previous.key"
NONCE_BYTES = 12
KEY_BYTES = 32


class ClientDataKeyError(Exception):
    """Client data can't be encrypted or decrypted: a key is missing or
    wrong, or a stored value was changed or moved. The message never
    contains a value or a key."""


@dataclass(frozen=True)
class _Key:
    key_id: str
    secret: bytes


@dataclass(frozen=True)
class Keyring:
    current: _Key
    index_secret: bytes
    # key id -> key, the current one included
    by_id: dict[str, _Key]


def key_dir() -> Path | None:
    value = os.environ.get("CLIENT_DATA_KEY_DIR") or os.environ.get(
        "CREDENTIALS_DIRECTORY"
    )
    return Path(value) if value else None


def _key_id(secret: bytes) -> str:
    """Short, non-secret fingerprint of a key (an HMAC under the key
    itself), stored with each value so the right key can be picked."""
    return hmac.new(secret, b"security-monitor key id", hashlib.sha256).hexdigest()[:8]


def _read_key(path: Path) -> bytes:
    try:
        raw = path.read_text().strip()
    except FileNotFoundError:
        raise ClientDataKeyError(f"client data key file {path.name} not found in the key directory") from None
    except PermissionError:
        raise ClientDataKeyError(f"client data key file {path.name} can't be read (permission denied)") from None
    try:
        secret = base64.b64decode(raw, validate=True)
    except ValueError:
        secret = b""
    if len(secret) != KEY_BYTES:
        raise ClientDataKeyError(
            f"client data key file {path.name} must hold {KEY_BYTES} random bytes, base64-encoded"
        )
    return secret


@lru_cache(maxsize=1)
def keyring() -> Keyring:
    directory = key_dir()
    if directory is None:
        raise ClientDataKeyError(
            "client data keys not configured: set CLIENT_DATA_KEY_DIR, or give the "
            "service its keys with LoadCredential="
        )
    current = _read_key(directory / DATA_KEY_FILE)
    index_secret = _read_key(directory / INDEX_KEY_FILE)
    if hmac.compare_digest(current, index_secret):
        raise ClientDataKeyError("the encryption key and the blind-index key must be different")

    keys = [_Key(_key_id(current), current)]
    previous_path = directory / PREVIOUS_DATA_KEY_FILE
    if previous_path.exists():
        previous = _read_key(previous_path)
        keys.append(_Key(_key_id(previous), previous))
    if len({key.key_id for key in keys}) != len(keys):
        raise ClientDataKeyError("client-data.previous.key is the same key as client-data.key")

    return Keyring(
        current=keys[0],
        index_secret=index_secret,
        by_id={key.key_id: key for key in keys},
    )


def reset_keyring() -> None:
    """Forget the loaded keys (after rotating them, and in tests)."""
    keyring.cache_clear()


def _aad(table: str, column: str, row: str) -> bytes:
    return f"security-monitor|{FORMAT_VERSION}|{table}|{column}|{row}".encode()


def encrypt(value: str | None, *, table: str, column: str, row: str) -> str | None:
    """Encrypt a text value for table.column of one row; None stays None."""
    if value is None:
        return None
    key = keyring().current
    nonce = secrets.token_bytes(NONCE_BYTES)
    sealed = AESGCM(key.secret).encrypt(nonce, value.encode(), _aad(table, column, row))
    return f"{FORMAT_VERSION}:{key.key_id}:{base64.b64encode(nonce + sealed).decode()}"


def key_id_of(stored: str) -> str:
    parts = stored.split(":", 2)
    return parts[1] if len(parts) == 3 else ""


def decrypt(stored: str | None, *, table: str, column: str, row: str) -> str | None:
    """Decrypt a value stored by encrypt() for the same table, column and
    row. Raises ClientDataKeyError when the key is missing or wrong, or the
    value was changed or moved from another row or column."""
    if stored is None:
        return None
    where = f"{table}.{column} of row {row}"
    parts = stored.split(":", 2)
    if len(parts) != 3 or parts[0] != FORMAT_VERSION:
        raise ClientDataKeyError(f"{where} isn't an encrypted value in the expected format")
    _, key_id, payload = parts
    key = keyring().by_id.get(key_id)
    if key is None:
        raise ClientDataKeyError(
            f"{where} was encrypted with key {key_id}, which isn't loaded (wrong key?)"
        )
    try:
        blob = base64.b64decode(payload, validate=True)
    except ValueError:
        raise ClientDataKeyError(f"{where} isn't an encrypted value in the expected format") from None
    try:
        plain = AESGCM(key.secret).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], _aad(table, column, row))
    except InvalidTag:
        raise ClientDataKeyError(
            f"{where} can't be decrypted with key {key_id}: the key is wrong, or the value "
            "was changed or moved from another row or column"
        ) from None
    return plain.decode()


def blind_index(value: str | None, *, table: str, column: str) -> str | None:
    """Keyed hash for exact-match lookups (contract number); None stays None."""
    if value is None:
        return None
    message = f"{table}|{column}|".encode() + value.encode()
    return hmac.new(keyring().index_secret, message, hashlib.sha256).hexdigest()
