"""
Encrypted client fields on the ORM models (app/services/client_crypto.py).

A model keeps its usual attribute (``client.name``) while the database
only has the encrypted column (``name_enc``):

- reading the attribute decrypts the stored value (cached per value);
- setting it keeps the plain value in memory only; just before the flush
  writes anything, it's encrypted into ``<name>_enc`` (and the blind index
  ``<name>_bidx`` for fields that have one), so plain text never reaches
  the database.

The encryption is bound to the row (its primary key). A new client or
contact therefore gets its id from the table's sequence before the INSERT,
in the same flush, so even its first INSERT carries only ciphertext.

The attribute isn't a database column: query by it doesn't work (filter by
the blind index, sort in Python after loading).
"""

from decimal import ROUND_HALF_UP, Decimal

from sqlalchemy import event, func, select, text
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.services.client_crypto import blind_index, decrypt, encrypt

_PENDING = "_encrypted_pending"
_CACHE = "_encrypted_cache"

# Same range as the old Numeric(12, 2) column.
_FEE_LIMIT = Decimal(10) ** 10
_CENTS = Decimal("0.01")


class EncryptedField:
    """A plain-looking attribute stored encrypted in ``<name>_enc``."""

    def __init__(self, kind: str = "text", *, blind_index: bool = False):
        if kind not in ("text", "decimal"):
            raise ValueError(f"unknown kind {kind}")
        self.kind = kind
        self.blind_index = blind_index

    def __set_name__(self, owner, name: str) -> None:
        self.name = name
        self.column_attr = f"{name}_enc"
        self.index_attr = f"{name}_bidx"

    # Values <-> text --------------------------------------------------

    def to_text(self, value) -> str | None:
        if value is None:
            return None
        if self.kind == "decimal":
            amount = Decimal(str(value)).quantize(_CENTS, rounding=ROUND_HALF_UP)
            if abs(amount) >= _FEE_LIMIT:
                raise ValueError(f"{self.name} is too large")
            return str(amount)
        return str(value)

    def from_text(self, value: str | None):
        if value is None:
            return None
        return Decimal(value) if self.kind == "decimal" else value

    # Descriptor -------------------------------------------------------

    def __get__(self, obj, owner=None):
        if obj is None:
            return self
        pending = obj.__dict__.get(_PENDING)
        if pending and self.name in pending:
            return pending[self.name]
        stored = getattr(obj, self.column_attr)
        if stored is None:
            return None
        cache = obj.__dict__.setdefault(_CACHE, {})
        cached = cache.get(self.name)
        if cached is not None and cached[0] == stored:
            return cached[1]
        value = self.from_text(decrypt(
            stored,
            table=obj.__tablename__,
            column=self.name,
            row=obj.encryption_row_key(),
        ))
        cache[self.name] = (stored, value)
        return value

    def __set__(self, obj, value) -> None:
        # Normalise (and validate) now, so the attribute reads back the
        # same value the database will hold.
        value = self.from_text(self.to_text(value))
        obj.__dict__.setdefault(_PENDING, {})[self.name] = value
        # A loaded row has to be marked changed so the flush sees it
        # (getattr first: flag_modified needs the column loaded).
        if getattr(obj, "_sa_instance_state", None) is not None and obj._sa_instance_state.key is not None:
            getattr(obj, self.column_attr)
            flag_modified(obj, self.column_attr)


class EncryptedRowMixin:
    """For models with EncryptedField attributes."""

    # Tables whose integer id comes from a sequence and must be known
    # before the INSERT (the encryption is bound to it).
    assign_id_before_insert = False

    def encryption_row_key(self) -> str:
        raise NotImplementedError

    @classmethod
    def encrypted_fields(cls) -> list[EncryptedField]:
        return [
            value
            for klass in cls.__mro__
            for value in vars(klass).values()
            if isinstance(value, EncryptedField)
        ]


def _next_id(session: Session, table: str) -> int:
    bind = session.get_bind()
    if bind.dialect.name == "postgresql":
        return session.execute(
            select(func.nextval(func.pg_get_serial_sequence(table, "id")))
        ).scalar_one()
    # SQLite (tests only): one writer, so the highest id so far + 1,
    # counting the ids already handed out in this session.
    highest = session.execute(text(f"SELECT COALESCE(MAX(id), 0) FROM {table}")).scalar_one()
    handed_out = session.info.setdefault("encrypted_next_ids", {})
    next_id = max(highest, handed_out.get(table, 0)) + 1
    handed_out[table] = next_id
    return next_id


@event.listens_for(Session, "before_flush")
def _encrypt_before_flush(session: Session, flush_context, instances) -> None:
    for obj in list(session.new) + list(session.dirty):
        if not isinstance(obj, EncryptedRowMixin):
            continue
        if obj in session.new and obj.assign_id_before_insert and obj.id is None:
            obj.id = _next_id(session, obj.__tablename__)
        pending = obj.__dict__.get(_PENDING)
        if not pending:
            continue
        row = obj.encryption_row_key()
        fields = {field.name: field for field in type(obj).encrypted_fields()}
        cache = obj.__dict__.setdefault(_CACHE, {})
        for name, value in pending.items():
            field = fields[name]
            plain = field.to_text(value)
            stored = encrypt(plain, table=obj.__tablename__, column=name, row=row)
            setattr(obj, field.column_attr, stored)
            if field.blind_index:
                setattr(obj, field.index_attr, blind_index(plain, table=obj.__tablename__, column=name))
            if stored is not None:
                cache[name] = (stored, value)
        pending.clear()
