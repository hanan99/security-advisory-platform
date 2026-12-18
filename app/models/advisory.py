from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, HttpUrl, field_validator


Severity = Literal[
    "Critical",
    "High",
    "Medium",
    "Low",
    "Info",
    "None",
]


class ProductImpact(BaseModel):
    name: str

    affected_versions: list[str] = Field(
        default_factory=list
    )

    not_affected_versions: list[str] = Field(
        default_factory=list
    )

    remediation: str | None = None

    status: Literal[
        "affected",
        "under_investigation",
        "not_affected",
        "unknown",
    ] = "affected"


class CVEImpact(BaseModel):
    cve_id: str
    cvss: float | None = Field(
        default=None,
        ge=0,
        le=10,
    )
    severity: str | None = None

    @field_validator("severity", mode="after")
    @classmethod
    def _five_words(cls, value: str | None, info) -> str | None:
        """Stored as Critical / High / Medium / Low / None whatever the
        source says ("Important" -> High, "Moderate" -> Medium, "HIGH" ->
        High, "Informational" -> None); an unknown word falls back to the
        CVE's score band (app/collectors/cvss.py)."""
        from app.collectors.cvss import normalize_severity

        if value is None:
            return None
        return normalize_severity(value, info.data.get("cvss"))


class AdvisoryRecord(BaseModel):
    vendor: str
    advisory_id: str
    title: str
    description: str | None = None
    source_data: dict | None = None

    cves: list[str] = Field(
        default_factory=list
    )

    cve_details: list[CVEImpact] = Field(
        default_factory=list
    )

    products: list[ProductImpact] = Field(
        default_factory=list
    )

    # False when the products couldn't be loaded this time (e.g. Cisco's
    # CSAF document failed): saving then keeps the advisory's existing
    # product links instead of removing them.
    products_complete: bool = True

    # True for a re-fetch of an advisory already saved (Fortinet: its CVRF
    # fetched again): what changed is recorded, but it's a visible
    # "Updated" only when the vendor's updated date changed too (the
    # vendor revised it). Fortinet edits CVRF version lists without a
    # revision.
    quiet_unless_revised: bool = False

    # The advisory's earlier ID, when it was first saved under another
    # one (VMware: BROADCOM-<notificationId> before its VMSA ID was
    # known). Saving renames that advisory in place -- same row, so its
    # history, review status and client links stay -- unless one with
    # advisory_id already exists.
    replaces_advisory_id: str | None = None

    cvss: float | None = Field(
        default=None,
        ge=0,
        le=10,
    )

    severity: Severity | None = None

    published_at: datetime | None = None
    updated_at: datetime | None = None

    source_url: HttpUrl

    source_type: Literal[
        "api",
        "csaf",
        "cvrf",
        "rss",
        "html",
        "vex",
    ]

    collected_at: datetime

    @field_validator("published_at", "updated_at")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        """The vendor's dates as UTC. A time without a zone is refused:
        each collector decides what zone its vendor uses (a naive value
        would be stored as if it were UTC, whatever it really was)."""
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "published_at / updated_at must be timezone-aware"
            )
        return value.astimezone(timezone.utc)