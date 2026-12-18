"""Temporary folders for the tests, removed again when the test exits.

The tests put throwaway databases (a PostgreSQL data folder of ~50 MB, or
a SQLite file) in them. Removal runs at interpreter exit, after a test's
own `finally` has stopped its server. /tmp is a small tmpfs with a
per-user quota, so leftovers from earlier runs used to fill it up.
"""

import atexit
import shutil
import tempfile
from pathlib import Path


def temp_dir(prefix: str) -> Path:
    path = Path(tempfile.mkdtemp(prefix=prefix))
    atexit.register(shutil.rmtree, path, ignore_errors=True)
    return path
