from datetime import date, datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    JSON,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    CheckConstraint,
    false,
    func,
    text,
    true,
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from app.db.base import Base
from app.db.encrypted_fields import EncryptedField, EncryptedRowMixin


def utc_now() -> datetime:
    return datetime.now(
        timezone.utc
    )


# ============================================================
# Authentication + Audit
# ============================================================

class User(Base):
    __tablename__ = "users"

    __table_args__ = (
        CheckConstraint(
            "role IN ('cve', 'delivery', 'control_room')",
            name="ck_users_role",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    # Full analyst name, e.g. "Mario Rossi".
    username: Mapped[str] = mapped_column(
        String(200),
        unique=True,
        index=True,
        nullable=False,
    )

    # Argon2 hash only. Never store plaintext passwords.
    password_hash: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(
        default=True,
        nullable=False,
    )

    # "cve" (can change everything), "delivery" (read-only) or
    # "control_room" (read-only, never assigned); what each may do is in
    # app/services/roles.py.
    role: Mapped[str] = mapped_column(
        String(20),
        default="cve",
        server_default="cve",
        nullable=False,
    )

    # Consecutive wrong passwords (login or change-password) since the
    # last correct one. Kept in the database, not in memory, because the
    # API runs several worker processes that must share one count.
    failed_login_attempts: Mapped[int] = mapped_column(
        default=0,
        server_default="0",
        nullable=False,
    )

    # Set when failed_login_attempts reaches the limit; until then every
    # password check for this user fails, even with the right password.
    locked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    sessions: Mapped[
        list["UserSession"]
    ] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )

    audit_logs: Mapped[
        list["AuditLog"]
    ] = relationship(
        back_populates="user",
    )


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    # SHA-256 hash of the real session token.
    # The raw token exists only in the user's cookie.
    token_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    user: Mapped["User"] = relationship(
        back_populates="sessions",
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    # Nullable deliberately:
    # audit history must survive even if a user
    # account is ever removed.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
        index=True,
    )

    # Snapshot the name so history still says
    # who performed the action even if the
    # user's name later changes.
    username: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
        index=True,
    )

    action: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
    )

    entity_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
    )

    # String allows integer IDs as well as values
    # such as CVE-2026-19489.
    entity_id: Mapped[str | None] = mapped_column(
        String(200),
        nullable=True,
        index=True,
    )

    # Example:
    # {
    #   "is_affected": {"old": False, "new": True},
    #   "status": {
    #       "old": "REVIEWING",
    #       "new": "SCHEDULED"
    #   }
    # }
    changes: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
        index=True,
    )

    user: Mapped["User | None"] = relationship(
        back_populates="audit_logs",
    )
    

# ============================================================
# Vendor
# ============================================================

class Vendor(Base):
    __tablename__ = "vendors"

    id: Mapped[int] = mapped_column(
        primary_key=True
    )

    name: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        index=True,
        nullable=False,
    )

    advisories: Mapped[list["Advisory"]] = relationship(
        back_populates="vendor",
        cascade="all, delete-orphan",
    )

    products: Mapped[list["Product"]] = relationship(
        back_populates="vendor",
        cascade="all, delete-orphan",
    )

    client_links: Mapped[list["ClientVendor"]] = relationship(
        back_populates="vendor",
        cascade="all, delete-orphan",
    )


# ============================================================
# Advisory
# ============================================================

class Advisory(Base):
    __tablename__ = "advisories"

    __table_args__ = (
        UniqueConstraint(
            "vendor_id",
            "advisory_id",
            name="uq_advisory_vendor_advisory_id",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True
    )

    vendor_id: Mapped[int] = mapped_column(
        ForeignKey(
            "vendors.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    advisory_id: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
    )

    title: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    cvss: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )

    severity: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True,
        index=True,
    )

    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )

    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    source_url: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    source_type: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )
    source_data: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
    )

    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    vendor: Mapped["Vendor"] = relationship(
        back_populates="advisories",
    )

    cve_links: Mapped[list["AdvisoryCVE"]] = relationship(
        back_populates="advisory",
        cascade="all, delete-orphan",
    )

    product_links: Mapped[list["AdvisoryProduct"]] = relationship(
        back_populates="advisory",
        cascade="all, delete-orphan",
    )

    events: Mapped[list["AdvisoryEvent"]] = relationship(
        back_populates="advisory",
        cascade="all, delete-orphan",
    )

    tracking: Mapped["AdvisoryTracking | None"] = relationship(
            back_populates="advisory",
            cascade="all, delete-orphan",
            uselist=False,
    )
    notes: Mapped[list["AdvisoryNote"]] = relationship(
        back_populates="advisory",
        cascade="all, delete-orphan",
    )


# ============================================================
# CVE
# ============================================================

class CVE(Base):
    __tablename__ = "cves"

    id: Mapped[int] = mapped_column(
        primary_key=True
    )

    cve_id: Mapped[str] = mapped_column(
        String(30),
        unique=True,
        nullable=False,
        index=True,
    )

    # When the CVE was first collected ("detected"). Set by the database
    # on insert; before migration b9f3d7a2c6e4: its earliest advisory's.
    first_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=True,
    )

    advisory_links: Mapped[list["AdvisoryCVE"]] = relationship(
        back_populates="cve",
        cascade="all, delete-orphan",
    )

    client_tracking: Mapped[
        list["ClientCVETracking"]
    ] = relationship(
        back_populates="cve",
        cascade="all, delete-orphan",
    )


# ============================================================
# Product
# ============================================================

class Product(Base):
    __tablename__ = "products"

    __table_args__ = (
        UniqueConstraint(
            "vendor_id",
            "name",
            name="uq_product_vendor_name",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True
    )

    vendor_id: Mapped[int] = mapped_column(
        ForeignKey(
            "vendors.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
        index=True,
    )

    # Set only for products the monthly product sync added
    # (app/services/product_sync.py): when, by which job_runs row (no
    # foreign key, like collector_runs.job_run_id), and where the name
    # came from -- "vendor_list" or "advisory" (then which one).
    added_automatically_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    added_by_job_run_id: Mapped[int | None] = mapped_column(
        nullable=True,
        index=True,
    )

    added_from: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True,
    )

    added_from_advisory_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="SET NULL",
            name="fk_products_added_from_advisory_id",
        ),
        nullable=True,
    )

    vendor: Mapped["Vendor"] = relationship(
        back_populates="products",
    )

    advisory_links: Mapped[list["AdvisoryProduct"]] = relationship(
        back_populates="product",
        cascade="all, delete-orphan",
    )

    monitored_config: Mapped["MonitoredProduct | None"] = relationship(
        back_populates="product",
        cascade="all, delete-orphan",
        uselist=False,
    )




class MonitoredProduct(Base):
    __tablename__ = "monitored_products"

    id: Mapped[int] = mapped_column(
        primary_key=True
    )

    product_id: Mapped[int] = mapped_column(
        ForeignKey(
            "products.id",
            ondelete="CASCADE",
        ),
        unique=True,
        nullable=False,
        index=True,
    )

    enabled: Mapped[bool] = mapped_column(
        default=True,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    product: Mapped["Product"] = relationship(
        back_populates="monitored_config",
    )


# ============================================================
# Client
# ============================================================

class Client(EncryptedRowMixin, Base):
    __tablename__ = "clients"

    # Encrypted per row (app/db/encrypted_fields.py), so the id must be
    # known before the INSERT.
    assign_id_before_insert = True

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    # --------------------------------------------------
    # Sensitive fields: encrypted in the database. Use the
    # plain attributes (client.name, ...); the *_enc
    # columns hold "v1:<key id>:<ciphertext>".
    # --------------------------------------------------
    name = EncryptedField()
    contract_number = EncryptedField(blind_index=True)
    annual_contract_fee = EncryptedField("decimal")
    # The contract's name/label.
    contract_type = EncryptedField()
    notes = EncryptedField()

    name_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    contract_number_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Blind index (HMAC) of the contract number: exact lookups and no
    # duplicates, without storing the number.
    contract_number_bidx: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        unique=True,
    )
    annual_contract_fee_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    contract_type_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    # --------------------------------------------------
    # Readable: needed for sorting and contract expiry.
    # --------------------------------------------------
    priority: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True,
    )

    contract_start: Mapped[date | None] = mapped_column(
        Date,
        nullable=True,
    )

    contract_end: Mapped[date | None] = mapped_column(
        Date,
        nullable=True,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    vendor_links: Mapped[list["ClientVendor"]] = relationship(
        back_populates="client",
        cascade="all, delete-orphan",
    )

    # The only place a client's contacts live; one is the primary contact
    # (shown in the Clients list).
    contacts: Mapped[list["ClientContact"]] = relationship(
        back_populates="client",
        cascade="all, delete-orphan",
    )

    cve_tracking: Mapped[
        list["ClientCVETracking"]
    ] = relationship(
        back_populates="client",
        cascade="all, delete-orphan",
    )

    def encryption_row_key(self) -> str:
        if self.id is None:
            raise ValueError("client id isn't known yet")
        return str(self.id)

    @property
    def primary_contact(self) -> "ClientContact | None":
        """The contact marked primary, if any: primary is optional and
        never assumed."""
        return next(
            (contact for contact in self.contacts if contact.is_primary),
            None,
        )



class ClientContact(EncryptedRowMixin, Base):
    __tablename__ = "client_contacts"
    __table_args__ = (
        Index(
            "uq_client_contacts_one_primary",
            "client_id",
            unique=True,
            postgresql_where=text("is_primary"),
            sqlite_where=text("is_primary"),
        ),
        # A contact has at least one of name, email or phone.
        CheckConstraint(
            "name_enc IS NOT NULL OR email_enc IS NOT NULL OR phone_enc IS NOT NULL",
            name="ck_client_contacts_not_empty",
        ),
    )

    assign_id_before_insert = True

    id: Mapped[int] = mapped_column(
        primary_key=True
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    # Personal data: encrypted in the database (see Client).
    name = EncryptedField()
    email = EncryptedField()
    phone = EncryptedField()

    name_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    email_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    phone_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    # At most one per client (partial unique index below).
    is_primary: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    client: Mapped["Client"] = relationship(
        back_populates="contacts",
    )

    def encryption_row_key(self) -> str:
        if self.id is None:
            raise ValueError("contact id isn't known yet")
        return str(self.id)
# ============================================================
# Client <-> Vendor
# ============================================================

class ClientVendor(EncryptedRowMixin, Base):
    __tablename__ = "client_vendors"

    client_id: Mapped[int] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    vendor_id: Mapped[int] = mapped_column(
        ForeignKey(
            "vendors.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    analysis_enabled: Mapped[bool] = mapped_column(
        default=False,
        nullable=False,
    )

    remediation_enabled: Mapped[bool] = mapped_column(
        default=False,
        nullable=False,
    )

    # Free text: encrypted in the database (see Client).
    remediation_notes = EncryptedField()
    sla_remediation = EncryptedField()

    remediation_notes_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    sla_remediation_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    client: Mapped["Client"] = relationship(
        back_populates="vendor_links",
    )

    vendor: Mapped["Vendor"] = relationship(
        back_populates="client_links",
    )

    def encryption_row_key(self) -> str:
        if self.client_id is None or self.vendor_id is None:
            raise ValueError("client-vendor link ids aren't known yet")
        return f"{self.client_id}:{self.vendor_id}"



# ============================================================
# Client <-> CVE Tracking
# ============================================================

class ClientCVETracking(Base):
    """A client's status of one CVE in one advisory (migration
    5f2d8b3e6a1c; per client + CVE before): a CVE in two advisories has
    a status in each, and a change in one never touches the other."""

    __tablename__ = "client_cve_tracking"

    __table_args__ = (
        UniqueConstraint(
            "client_id",
            "advisory_id",
            "cve_id",
            name="uq_client_cve_tracking_client_advisory_cve",
        ),
        Index("ix_client_cve_tracking_advisory_client", "advisory_id", "client_id"),
        # Only a client marked affected has a workflow status; a
        # not-affected client has none. (IS NOT NULL: a CHECK that
        # comes out NULL passes.)
        CheckConstraint(
            "(is_affected AND status IS NOT NULL AND status IN ("
            "'REVIEWING', "
            "'SCHEDULED', "
            "'UPDATED'"
            ")) OR (NOT is_affected AND status IS NULL)",
            name="ck_client_cve_tracking_status",
        ),
        # Only a client not marked affected can be marked Not affected.
        CheckConstraint(
            "not_affected_at IS NULL OR NOT is_affected",
            name="ck_client_cve_tracking_not_affected",
        ),
        CheckConstraint(
            "NOT auto_not_affected OR not_affected_at IS NOT NULL",
            name="ck_client_cve_tracking_auto_not_affected",
        ),
        CheckConstraint(
            "NOT not_affected_backfill OR auto_not_affected",
            name="ck_client_cve_tracking_not_affected_backfill",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    cve_id: Mapped[int] = mapped_column(
        ForeignKey(
            "cves.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    status: Mapped[str | None] = mapped_column(
        String(30),
        default=None,
        nullable=True,
    )

    is_affected: Mapped[bool] = mapped_column(
        default=False,
        nullable=False,
    )

    # Three states (migration c3f6b8d1e4a9): affected (is_affected),
    # "Not affected" (checked, not affected: not_affected_at set, with
    # who), or "Not checked" (neither; also no row at all). Only Affected
    # and Not affected are decisions.
    not_affected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # NULL with not_affected_at set: unknown (marked before who was
    # recorded, or the account was removed).
    not_affected_by_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    # Marked Not affected because an analyst set the advisory to Not
    # applicable (app/services/not_applicable_clients.py, migration
    # d4f1a7c3e9b2), not by hand: put back to Not checked when the
    # advisory leaves Not applicable. A change by hand clears it.
    auto_not_affected: Mapped[bool] = mapped_column(
        Boolean,
        server_default=false(),
        default=False,
        nullable=False,
    )

    # The mark was set by the one-time backfill
    # (app/scripts/not_applicable_backfill.py, migration e7b2c9d4f6a1):
    # its --undo touches only these. Cleared with the mark.
    not_affected_backfill: Mapped[bool] = mapped_column(
        Boolean,
        server_default=false(),
        default=False,
        nullable=False,
    )

    reviewed_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Report dates, kept by a database trigger on every status change
    # (migration b9f3d7a2c6e4), whatever made it; the app never sets
    # them. first_reviewed_at: the first decision (Affected or Not affected),
    # never cleared. scheduled_at / marked_updated_at: when it last
    # became SCHEDULED / UPDATED, cleared when it goes back before that.
    # Every change is also in workflow_history.
    first_reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    scheduled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    marked_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    client: Mapped["Client"] = relationship(
        back_populates="cve_tracking",
    )

    cve: Mapped["CVE"] = relationship(
        back_populates="client_tracking",
    )


class ClientCVEVersionNote(EncryptedRowMixin, Base):
    """A client's note on one CVE of one advisory (the unit of the
    client status; "Note" in the app; migrations e4b7c2a9d5f1 and
    a6d3f8b2c5e7, app/services/version_notes.py): one free text. Client
    data: encrypted like the client's own fields. Kept when the CVE is
    no longer marked Affected (shown again when it is)."""

    __tablename__ = "client_cve_version_notes"

    __table_args__ = (
        UniqueConstraint(
            "client_id",
            "advisory_id",
            "cve_id",
            name="uq_client_cve_version_notes_client_advisory_cve",
        ),
        Index("ix_client_cve_version_notes_advisory_client", "advisory_id", "client_id"),
    )

    assign_id_before_insert = True

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    cve_id: Mapped[int] = mapped_column(
        ForeignKey(
            "cves.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    note = EncryptedField()

    note_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Who changed it last (from the session).
    updated_by_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    def encryption_row_key(self) -> str:
        if self.id is None:
            raise ValueError("version note id isn't known yet")
        return str(self.id)


# ============================================================
# Advisory <-> CVE
# ============================================================

class AdvisoryCVE(Base):
    __tablename__ = "advisory_cves"

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    cve_id: Mapped[int] = mapped_column(
        ForeignKey(
            "cves.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    cvss: Mapped[float | None] = mapped_column(
        nullable=True,
    )

    severity: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True,
    )

    advisory: Mapped["Advisory"] = relationship(
        back_populates="cve_links",
    )

    cve: Mapped["CVE"] = relationship(
        back_populates="advisory_links",
    )


# ============================================================
# Advisory <-> Product
# ============================================================

class AdvisoryProduct(Base):
    __tablename__ = "advisory_products"

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    product_id: Mapped[int] = mapped_column(
        ForeignKey(
            "products.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    affected_versions: Mapped[list[str]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    not_affected_versions: Mapped[list[str]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    remediation: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="affected",
        nullable=False,
    )

    # Linked by the monthly product sync (app/services/product_sync.py)
    # from a name the collector doesn't keep: re-collecting the advisory
    # leaves the link alone instead of removing it.
    added_by_product_sync: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )

    advisory: Mapped["Advisory"] = relationship(
        back_populates="product_links",
    )

    product: Mapped["Product"] = relationship(
        back_populates="advisory_links",
    )


ASSIGNMENT_STAGES = ("review", "update")


class ClientAssignment(Base):
    """Who works on one client for one advisory (all its CVEs), per
    stage: "review" (checking the client: Not checked / Reviewing) and
    "update" (installing the update: Scheduled). One row per advisory +
    client + stage; no row = unassigned. Who assigned it and when come
    from the logged-in user (app/services/assignments.py). Holds ids only,
    no client values.

    A deleted user's assignments become unassigned (assignee_id NULL);
    the history stays in the audit log."""

    __tablename__ = "client_assignments"

    __table_args__ = (
        UniqueConstraint(
            "advisory_id",
            "client_id",
            "stage",
            name="uq_client_assignments_advisory_client_stage",
        ),
        CheckConstraint(
            "stage IN ('review', 'update')",
            name="ck_client_assignments_stage",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    stage: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
    )

    assignee_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
        index=True,
    )

    assigned_by_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    assignee: Mapped["User | None"] = relationship(
        foreign_keys=[assignee_id],
    )

    assigned_by: Mapped["User | None"] = relationship(
        foreign_keys=[assigned_by_id],
    )


# Statuses an analyst can give a product (the vendor's data also has
# "unknown").
OVERRIDE_PRODUCT_STATUSES = (
    "affected",
    "not_affected",
    "under_investigation",
)


class AdvisoryProductOverride(Base):
    """An analyst's correction of an advisory's affected products, kept
    apart from the collected AdvisoryProduct rows so a collector run never
    overwrites it (the collector keeps updating the vendor's values
    underneath). app/services/advisory_products.py turns both into the
    effective products.

    - with a vendor row: each field that isn't NULL replaces the vendor's
      value; hidden=True drops the product (listed wrongly)
    - without one: a product the analyst added (or kept after the vendor
      stopped listing it)
    """

    __tablename__ = "advisory_product_overrides"

    __table_args__ = (
        UniqueConstraint(
            "advisory_id",
            "product_id",
            name="uq_advisory_product_overrides_advisory_product",
        ),
        CheckConstraint(
            "status IS NULL OR status IN "
            "('affected', 'not_affected', 'under_investigation')",
            name="ck_advisory_product_overrides_status",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    product_id: Mapped[int] = mapped_column(
        ForeignKey(
            "products.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    hidden: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )

    # NULL: the vendor's value.
    status: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True,
    )

    affected_versions: Mapped[list[str] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    not_affected_versions: Mapped[list[str] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    # "" = cleared by the analyst; NULL = the vendor's value.
    remediation: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    # Who made the last change, from the session; the name is kept too
    # so it still shows if the user is deleted.
    updated_by_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    updated_by: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    product: Mapped["Product"] = relationship()


class CollectorRun(Base):
    __tablename__ = "collector_runs"

    id: Mapped[int] = mapped_column(
        primary_key=True
    )

    vendor: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    fetched_count: Mapped[int] = mapped_column(
        default=0,
        nullable=False,
    )

    saved_count: Mapped[int] = mapped_column(
        default=0,
        nullable=False,
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    error_message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    # The collection window / catch-up (job_runs) this run was part of;
    # None for a run started by hand. No foreign key: the dev loader
    # copies collector_runs without job_runs.
    job_run_id: Mapped[int | None] = mapped_column(
        nullable=True,
        index=True,
    )

    # The vendor's own source failed but its fallback source read the
    # whole window (BaseCollector.fallback_complete). Such a run stays
    # "partial"; System Health counts it as having received data (not
    # overdue), the catch-up still starts from the last "success".
    fallback_complete: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )

    # The size of the vendor's whole source this run, for collectors
    # that count it (BaseCollector.source_total; HPE: bulletins in the
    # library). None for the others.
    source_total: Mapped[int | None] = mapped_column(
        nullable=True,
    )

    # The vendor's own source failed and a fallback that counts as a
    # proper source covered the run (BaseCollector.via_fallback; VMware:
    # CERT alerts while Broadcom blocks it). Such a run can be "success",
    # but the catch-up starts from the last "success" without it, so the
    # missing details are filled in once the vendor's source works again.
    via_fallback: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )

    # A short note for System Health, shown in grey, not as a problem
    # (BaseCollector.info_message, e.g. "via CERT alerts (Broadcom blocked)").
    info_message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )


# ============================================================
# Automatic jobs (System Health page)
# ============================================================

class JobRun(Base):
    """One run of an automatic job: a collection window, a catch-up or
    the nightly backup. Job metadata only -- never secrets or client
    data. The collector role may only add collection rows and finish
    them while they're running (row-level security, migration
    a7c2e4f9d1b8)."""

    __tablename__ = "job_runs"

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    # "collection-window" | "catch-up" | "backup" | "product-sync"
    job: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    # "running" | "ok" | "partial" | "failed"
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # One line, e.g. "17 vendors: 16 ok, 1 failed (hpe)".
    summary: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    # Collection: {"vendors": [{"slug", "status", "result", "seconds"}]}
    # Backup: {"restore_test_passed": bool, "backups_kept": int}
    details: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
    )

    __table_args__ = (
        Index("ix_job_runs_job_started_at", "job", "started_at"),
    )


class AdvisoryEvent(Base):
    __tablename__ = "advisory_events"

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    event_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        index=True,
    )

    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
        index=True,
    )

    changes: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
    )

    # A change people can see: a new advisory, or an update that changed
    # more than the vendor's raw source_data. Set when the event is
    # written (advisory_persistence.is_visible_change), so "Detected
    # today" doesn't have to parse every event's changes.
    visible_change: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )

    advisory: Mapped["Advisory"] = relationship(
        back_populates="events",
    )


class AdvisoryTracking(Base):
    __tablename__ = "advisory_tracking"

    __table_args__ = (
        CheckConstraint(
            "status IN ("
            "'NEW', "
            "'REVIEWING', "
            "'APPLICABLE', "
            "'NOT_APPLICABLE', "
            "'COMPLETED'"
            ")",
            name="ck_advisory_tracking_status",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        unique=True,
        nullable=False,
        index=True,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="NEW",
        nullable=False,
    )

    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Report dates, kept by a database trigger (migration b9f3d7a2c6e4);
    # the app never sets them. first_reviewed_at: when it first left NEW
    # by a person or the app (not by auto-close), never cleared.
    # completed_at: when it last became COMPLETED, cleared when it
    # leaves COMPLETED.
    first_reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Set when the one-off cleanup before go-live closed the advisory
    # (app/scripts/bulk_close_new.py): told apart from an analyst's Not
    # applicable. Any later status change clears it; a visible vendor
    # update reopens such an advisory (trigger, migration b8d2f4a6c1e9).
    bulk_closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Set when the advisory was closed automatically because no client
    # has its vendor (trigger at first collection, or the
    # auto-close-no-client apply-existing command). Any later status
    # change clears it; it reopens when a client gets the vendor
    # (triggers, migration d9e4b2c7a1f3).
    auto_closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Analyst-entered CVSS, separate from the collector-owned
    # Advisory.cvss column so a re-collection run (e.g. NVD still has no
    # score) never silently overwrites it. When set, this always takes
    # precedence over Advisory.cvss/severity for display and filtering.
    cvss_override: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )

    severity_override: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True,
    )

    cvss_override_set_by: Mapped[str | None] = mapped_column(
        String(200),
        nullable=True,
    )

    cvss_override_set_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # "CVSS N/A" set by hand (migration 1c4e7a9b3d2f): no score at all,
    # whatever was collected. cvss_override is NULL then; set_by/at above
    # say who and when. Severity: the manual one, else the vendor's own
    # rating, else "None" (app/services/advisory_tracking.py).
    cvss_na: Mapped[bool] = mapped_column(
        Boolean,
        server_default=text("false"),
        nullable=False,
    )

    # Severity set by hand: wins over everything (vendor rating, the
    # severity from the CVSS or a CVSS override). Collectors never touch
    # advisory_tracking.
    manual_severity: Mapped[str | None] = mapped_column(
        String(30),
        CheckConstraint(
            "manual_severity IN ('Critical', 'High', 'Medium', 'Low', 'None')",
            name="ck_advisory_tracking_manual_severity",
        ),
        nullable=True,
    )

    manual_severity_set_by: Mapped[str | None] = mapped_column(
        String(200),
        nullable=True,
    )

    manual_severity_set_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    advisory: Mapped["Advisory"] = relationship(
        back_populates="tracking",
    )


class AutoCloseSettings(Base):
    """The switch for "Not applicable when no client has the vendor"
    (one row, id 1). Read by the database triggers of migration
    d9e4b2c7a1f3, so it lives here, not in an env file. Changed only with
    run_as_service.sh auto-close-no-client; the collector role has no
    access."""

    __tablename__ = "auto_close_settings"

    __table_args__ = (
        CheckConstraint("id = 1", name="ck_auto_close_settings_one_row"),
        CheckConstraint("reopen_days >= 1", name="ck_auto_close_settings_reopen_days"),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=false(),
    )

    # A client getting the vendor reopens the auto-closed advisories
    # detected (created or visibly updated) in this many days.
    reopen_days: Mapped[int] = mapped_column(
        nullable=False,
        default=90,
        server_default=text("90"),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )


class AdvisoryNote(Base):
    __tablename__ = "advisory_notes"

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    text: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    created_by: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    advisory: Mapped["Advisory"] = relationship(
        back_populates="notes",
    )
# ============================================================
# Saved Search
# ============================================================

class SavedSearch(Base):
    __tablename__ = "saved_searches"

    # Saved searches are personal: names are unique per owner, so one
    # user's names never clash with (or reveal) another's.
    __table_args__ = (
        UniqueConstraint(
            "owner_id",
            "name",
            name="uq_saved_searches_owner_name",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
        index=True,
    )

    # The user who saved it, set by the server from the session. Only
    # they can list, open or delete it. NULL only for searches saved
    # before owners existed whose name matched no user (migration
    # d4a7c2e9f1b3): nobody sees those.
    owner_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="CASCADE",
        ),
        nullable=True,
        index=True,
    )

    # The owner's name when it was saved (display only; ownership is
    # owner_id).
    created_by: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
        index=True,
    )

    filters: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

# ============================================================
# Patch scheduling (TRIAL, switched by PATCH_CALENDAR_ENABLED;
# app/services/patch_schedule.py, docs/patch-calendar-trial.md)
# ============================================================

class PatchSchedule(EncryptedRowMixin, Base):
    """When one client item (advisory + client) is planned to be
    patched: set when the item moves to Scheduled, kept when it becomes
    Updated, removed when it goes back to Reviewing. Times are stored in
    UTC and entered / shown in Europe/Rome time. The note is client
    data: encrypted like the client's own fields.

    slots: the chosen slots, one bit each (1 08:30-10:30,
    2 10:30-12:30, 16 12:30-14:00 Lunch break (migration 9c4f1e7a2b8d),
    4 14:00-16:00, 8 16:00-18:00; 15 = whole day;
    app/services/patch_schedule.SLOTS); starts_at / ends_at are the first
    slot's start and the last one's end. NULL: a date from before the
    slots (migration f3b8d2a6c9e1), shown with its own start / end."""

    __tablename__ = "patch_schedules"

    __table_args__ = (
        UniqueConstraint(
            "advisory_id",
            "client_id",
            name="uq_patch_schedules_advisory_client",
        ),
        CheckConstraint(
            "slots IS NULL OR (slots >= 1 AND slots <= 31)",
            name="ck_patch_schedules_slots",
        ),
    )

    assign_id_before_insert = True

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    starts_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    slots: Mapped[int | None] = mapped_column(
        SmallInteger,
        nullable=True,
    )

    note = EncryptedField()

    note_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Who set it last (from the session).
    set_by_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    set_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    def encryption_row_key(self) -> str:
        if self.id is None:
            raise ValueError("patch schedule id isn't known yet")
        return str(self.id)


class PatchScheduleNote(EncryptedRowMixin, Base):
    """A note on a planned patch (Calendar details panel). Belongs to
    the item (advisory + client), not to one date, so it survives a
    re-schedule. The author comes from the session."""

    __tablename__ = "patch_schedule_notes"

    __table_args__ = (
        Index(
            "ix_patch_schedule_notes_item",
            "advisory_id",
            "client_id",
        ),
    )

    assign_id_before_insert = True

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    text = EncryptedField()

    text_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    author_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    # The author's name when it was written (display only).
    author_name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    def encryption_row_key(self) -> str:
        if self.id is None:
            raise ValueError("patch schedule note id isn't known yet")
        return str(self.id)


class ClientItemTime(Base):
    """Time spent, in two kinds of rows (app/services/item_time.py):

    - remediation time per client + advisory (cve_id NULL), whatever the
      number of CVEs: asked for when the client's CVEs in that advisory
      become Updated (never for an "Analysis only" client). Kept when it
      leaves Updated; replaced when it's Updated again. Up to 999h 59m
      stored (the migration's sums; entry: 99h 59m).
    - advisory work (client_id and cve_id NULL): time on the advisory
      itself, not tied to one client (e.g. analysis), 0 allowed; at most
      one per advisory.

    Migrations f2c8d4a6b9e1 (per client + CVE), 5f2d8b3e6a1c (per client
    + advisory + CVE) and e6b2d9f4a8c1 (per client + advisory: the
    per-CVE times added up; cve_id kept, always NULL now). Client work
    data: the collector role has no access. No free text."""

    __tablename__ = "client_item_times"

    __table_args__ = (
        # One remediation time per client + advisory.
        Index(
            "uq_client_item_times_client_advisory",
            "client_id",
            "advisory_id",
            unique=True,
            postgresql_where=text("client_id IS NOT NULL"),
            sqlite_where=text("client_id IS NOT NULL"),
        ),
        # One "advisory work" row per advisory.
        Index(
            "uq_client_item_times_advisory_work",
            "advisory_id",
            unique=True,
            postgresql_where=text("client_id IS NULL"),
            sqlite_where=text("client_id IS NULL"),
        ),
        CheckConstraint(
            "(client_id IS NOT NULL AND cve_id IS NULL AND advisory_id IS NOT NULL"
            " AND minutes BETWEEN 1 AND 59999)"
            " OR (client_id IS NULL AND cve_id IS NULL AND advisory_id IS NOT NULL"
            " AND minutes BETWEEN 0 AND 5999)",
            name="ck_client_item_times_kind",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    # Every row (client rows: the advisory of the client's CVE).
    advisory_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "advisories.id",
            ondelete="CASCADE",
        ),
        nullable=True,
        index=True,
    )

    # Client + CVE rows only.
    client_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "clients.id",
            ondelete="CASCADE",
        ),
        nullable=True,
        index=True,
    )

    cve_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "cves.id",
            ondelete="CASCADE",
        ),
        nullable=True,
        index=True,
    )

    # More than 0 (entry at most 99 h 59 min, stored up to 999 h 59 min);
    # advisory work: 0 to 99 h 59 min.
    minutes: Mapped[int] = mapped_column(
        nullable=False,
    )

    # Who recorded it (from the session); the name as it was then
    # (display only), kept if the account goes.
    recorded_by_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    recorded_by_name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


class ClientItemDoneOn(Base):
    """"Done on": when a client item (advisory + client) was really
    updated, entered in the Time spent popup when it becomes Updated
    without a planned date (app/services/item_done_on.py, migration
    d2a7f4c9e1b6). One per item, not per CVE: the last one entered wins.
    In the past or today, never later. Optional: without one, the moment
    the item was set Updated counts, as before.

    Like a planned date (PatchSchedule): starts_at / ends_at the first
    chosen slot's start and the last one's end (UTC), slots the SLOTS
    bits (15 = whole day); a day without a slot: slots and ends_at NULL,
    starts_at that day's 00:00 Europe/Rome. Removed when the item has no
    Updated CVE left or gets a planned date. Ids and dates only (client
    work data: the collector role has no access); every change goes to
    workflow_history (kind done_on) by a trigger."""

    __tablename__ = "client_item_done_on"

    __table_args__ = (
        UniqueConstraint("advisory_id", "client_id", name="uq_client_item_done_on_advisory_client"),
        CheckConstraint("slots IS NULL OR (slots >= 1 AND slots <= 31)", name="ck_client_item_done_on_slots"),
        # A slot has an end; a day without slot has neither.
        CheckConstraint(
            "(slots IS NULL AND ends_at IS NULL) OR (slots IS NOT NULL AND ends_at > starts_at)",
            name="ck_client_item_done_on_range",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False, index=True,
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True,
    )

    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    slots: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)

    # Who entered it last (from the session).
    set_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True,
    )

    set_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


WORKFLOW_HISTORY_KINDS = (
    "advisory_status",
    "client_cve_status",
    "time",
    "assignment",
    "planned_date",
    "version_note",
    "advisory_cvss",
    "advisory_severity",
    "done_on",
)


class WorkflowHistory(Base):
    """Permanent history of workflow changes (separate from the audit
    log, which keeps 7 days). One row per change, written by PostgreSQL
    triggers in the same transaction as the change (migration
    b9f3d7a2c6e4, app/services/workflow_history.py); the app never
    writes or deletes rows, and the audit retention job leaves it alone.

    Ids, statuses, minutes and dates only, no client values, and no
    foreign keys: rows stay when a client, advisory or user is removed.
    A NULL old value means "didn't exist" (first set), a NULL new value
    "removed". Client work data: the collector role has no access.

    kind and its value columns:
    - advisory_status: advisory_id, old/new_status (no tracking row =
      NEW)
    - client_cve_status: client_id, advisory_id, cve_id, old/new_status
      (REVIEWING / SCHEDULED / UPDATED, NOT_AFFECTED or NOT_CHECKED);
      advisory_id NULL: before migration 5f2d8b3e6a1c (per client + CVE)
    - time: old/new_minutes; client_id + advisory_id + cve_id, or
      advisory_id alone for advisory work (client rows before
      5f2d8b3e6a1c: no advisory_id)
    - assignment: advisory_id, client_id, stage, old/new_assignee_id
    - planned_date: advisory_id, client_id, old/new_starts_at and
      old/new_ends_at (UTC), old/new_slots (patch_schedules.slots; NULL
      before migration f3b8d2a6c9e1 or for a date without slots)
    - version_note: client_id, advisory_id, cve_id; old/new_status SET
      (NULL: none), so SET -> SET is a change (migration e4b7c2a9d5f1);
      never the note's text
    - advisory_cvss: advisory_id; old/new_status the analyst's CVSS
      ("9.1"), "N/A", or NULL (none: the collected score) (migration
      1c4e7a9b3d2f)
    - advisory_severity: advisory_id; old/new_status the manual severity
      (Critical / High / Medium / Low / None) or NULL (none)
    - done_on: advisory_id, client_id; old/new_starts_at, old/new_ends_at,
      old/new_slots of client_item_done_on (migration d2a7f4c9e1b6):
      changed_at = when it was recorded, new_starts_at = the Done on
    """

    __tablename__ = "workflow_history"

    __table_args__ = (
        CheckConstraint(
            "kind IN ('advisory_status', 'client_cve_status', 'time',"
            " 'assignment', 'planned_date', 'version_note', 'advisory_cvss',"
            " 'advisory_severity', 'done_on')",
            name="ck_workflow_history_kind",
        ),
        Index("ix_workflow_history_changed_at", "changed_at"),
        Index("ix_workflow_history_kind_changed_at", "kind", "changed_at"),
        Index("ix_workflow_history_client_changed_at", "client_id", "changed_at"),
        Index("ix_workflow_history_advisory_id", "advisory_id"),
        Index("ix_workflow_history_cve_id", "cve_id"),
        Index("ix_workflow_history_actor_changed_at", "actor_user_id", "changed_at"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger,
        primary_key=True,
    )

    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Who: the logged-in user, "system" (automatic), or "db:<login>"
    # (a change by hand in the database). The name as it was then.
    actor_user_id: Mapped[int | None] = mapped_column(
        nullable=True,
    )

    actor_name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    kind: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    advisory_id: Mapped[int | None] = mapped_column(nullable=True)

    client_id: Mapped[int | None] = mapped_column(nullable=True)

    cve_id: Mapped[int | None] = mapped_column(nullable=True)

    stage: Mapped[str | None] = mapped_column(String(10), nullable=True)

    old_status: Mapped[str | None] = mapped_column(String(30), nullable=True)

    new_status: Mapped[str | None] = mapped_column(String(30), nullable=True)

    old_minutes: Mapped[int | None] = mapped_column(nullable=True)

    new_minutes: Mapped[int | None] = mapped_column(nullable=True)

    old_assignee_id: Mapped[int | None] = mapped_column(nullable=True)

    new_assignee_id: Mapped[int | None] = mapped_column(nullable=True)

    old_starts_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    new_starts_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    old_ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    new_ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    old_slots: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)

    new_slots: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)


class AdvisoryBulkAction(Base):
    """One bulk workflow status change on the Advisories page, or the
    undo of one (undo_of_id) (app/services/advisory_bulk_status.py,
    migration a8c4e2f6b1d9; Completed allowed since b5e1d8a3c7f2). Ids
    and statuses only."""

    __tablename__ = "advisory_bulk_actions"

    __table_args__ = (
        CheckConstraint(
            "target_status IN ('NEW', 'REVIEWING', 'APPLICABLE', 'NOT_APPLICABLE', 'COMPLETED', 'UNDO')",
            name="ck_advisory_bulk_actions_status",
        ),
        Index("ix_advisory_bulk_actions_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)

    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # The name as it was then.
    username: Mapped[str] = mapped_column(String(200), nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # The status set; for an undo "UNDO" (each item has its own).
    target_status: Mapped[str] = mapped_column(String(30), nullable=False)

    changed_count: Mapped[int] = mapped_column(nullable=False)

    # Left out because of client work (or, for an undo, changed since).
    skipped_count: Mapped[int] = mapped_column(nullable=False)

    undo_of_id: Mapped[int | None] = mapped_column(
        ForeignKey("advisory_bulk_actions.id", ondelete="SET NULL"),
        nullable=True,
    )

    undone_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    items: Mapped[list["AdvisoryBulkActionItem"]] = relationship(
        back_populates="action",
        cascade="all, delete-orphan",
    )


class AdvisoryBulkActionItem(Base):
    """An advisory a bulk action changed: its status before and after
    (Undo sets old_status back)."""

    __tablename__ = "advisory_bulk_action_items"

    __table_args__ = (
        UniqueConstraint(
            "action_id",
            "advisory_id",
            name="uq_advisory_bulk_action_items_action_advisory",
        ),
        Index("ix_advisory_bulk_action_items_advisory_id", "advisory_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)

    action_id: Mapped[int] = mapped_column(
        ForeignKey("advisory_bulk_actions.id", ondelete="CASCADE"),
        nullable=False,
    )

    advisory_id: Mapped[int] = mapped_column(
        ForeignKey("advisories.id", ondelete="CASCADE"),
        nullable=False,
    )

    old_status: Mapped[str] = mapped_column(String(30), nullable=False)

    new_status: Mapped[str] = mapped_column(String(30), nullable=False)

    # Client work already there at the change: Undo doesn't skip it.
    had_client_work: Mapped[bool] = mapped_column(
        Boolean,
        server_default=false(),
        default=False,
        nullable=False,
    )

    action: Mapped[AdvisoryBulkAction] = relationship(back_populates="items")
