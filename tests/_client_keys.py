"""Throwaway client-data keys for the tests (app/services/client_crypto.py).

Fresh random keys in a test's own temporary folder -- never the dev or
production keys.
"""

import base64
import os
import secrets
from pathlib import Path


def write_keys(directory: Path, *, previous: Path | None = None) -> Path:
    """Write a new encryption key and blind-index key into directory; with
    previous, that folder's encryption key becomes client-data.previous.key
    (as during a key rotation)."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in ("client-data.key", "client-index.key"):
        (directory / name).write_text(base64.b64encode(secrets.token_bytes(32)).decode() + "\n")
    if previous is not None:
        (directory / "client-data.previous.key").write_text((previous / "client-data.key").read_text())
    return directory


def use_test_keys(directory: Path) -> Path:
    """Write throwaway keys and point the app at them (CLIENT_DATA_KEY_DIR);
    call before the app is imported."""
    os.environ["CLIENT_DATA_KEY_DIR"] = str(write_keys(directory))
    return directory
