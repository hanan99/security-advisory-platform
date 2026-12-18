"""
Shared CVSS rules for the collectors (docs/collectors.md, problems 5 and 7).

- best_cveorg_cvss / best_nvd_cvss: the score of the newest CVSS version
  found across ALL score entries of a record (v4.0 > v3.1 > v3.0 > v2.0),
  not the first entry's best version. Within one version the first entry
  wins (cve.org: the order the record lists them; NVD: the order NVD lists
  them, which the collectors used before).
- normalize_severity: the five words stored everywhere: Critical, High,
  Medium, Low, None. Vendor words are mapped ("Important" -> High,
  "Moderate" -> Medium, "Informational" -> None); anything else falls
  back to the score's CVSS band, else None.
- severity_from_score: the CVSS band (9.0+ Critical, 7.0+ High, 4.0+
  Medium, > 0 Low, 0.0 None).
"""

from typing import Any

SEVERITIES = ("Critical", "High", "Medium", "Low", "None")

_WORDS = {
    "critical": "Critical",
    "high": "High",
    "important": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "none": "None",
    "info": "None",
    "informational": "None",
}

# cve.org record keys and NVD metric keys, newest version first.
CVEORG_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
NVD_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
VERSION = {
    "cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0",
    "cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0",
}


def severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def normalize_severity(value: Any, score: float | None = None) -> str | None:
    """One of SEVERITIES: the vendor's word mapped, else the score's band,
    else None ("Being Analyzed", empty, unknown words)."""
    word = _WORDS.get(str(value or "").strip().lower())
    return word or severity_from_score(score)


def best_cveorg_cvss(metrics: list[dict] | None) -> tuple[float | None, str | None, str | None]:
    """(score, severity, version) of the newest version in any entry of a
    cve.org container's metrics list."""
    for key in CVEORG_KEYS:
        for entry in metrics or []:
            data = (entry or {}).get(key) or {}
            if data.get("baseScore") is not None:
                score = float(data["baseScore"])
                return score, normalize_severity(data.get("baseSeverity"), score), VERSION[key]
    return None, None, None


def best_nvd_cvss(metrics: dict | None) -> tuple[float | None, str | None, str | None]:
    """(score, severity, version) of the newest version in an NVD record's
    metrics (cvssMetricV40 / V31 / V30 / V2 lists). V2 keeps its rating on
    the entry, not in cvssData."""
    for key in NVD_KEYS:
        for entry in (metrics or {}).get(key) or []:
            data = (entry or {}).get("cvssData") or {}
            if data.get("baseScore") is not None:
                score = float(data["baseScore"])
                word = data.get("baseSeverity") or entry.get("baseSeverity")
                return score, normalize_severity(word, score), VERSION[key]
    return None, None, None


# --------------------------------------------------------------------------
# One severity rule for every vendor (docs/collectors.md, problem 6)
# --------------------------------------------------------------------------
# Advisory and per-CVE severity = the CVSS band of the score we store
# (0.1-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10 Critical). Without a
# score (or 0.0): the vendor's own word if it gave one, else empty. The
# vendor's word is kept in source_data[VENDOR_SEVERITY_KEY] (set by the
# collectors that read one) and shown next to ours ("Cisco: High").
# Applied in one place, save_advisory_record. Analysts' manual severity /
# CVSS overrides (advisory_tracking) still win.
VENDOR_SEVERITY_KEY = "vendor_severity"


def vendor_word(value: Any) -> str | None:
    """A vendor's rating as one of SEVERITIES, None for no / unknown word
    (no fallback to a score)."""
    return _WORDS.get(str(value or "").strip().lower())


# A vendor's "Not affected" rating (QNAP QSA-26-21: an advisory about a CVE
# none of its products have). Kept and shown as the vendor's word ("QNAP:
# Not affected"); it isn't one of SEVERITIES, so it never becomes a
# severity: the advisory gets the band of its score (else none).
NOT_AFFECTED = "Not affected"


def is_not_affected(value: Any) -> bool:
    return " ".join(str(value or "").lower().split()) == "not affected"


def stored_word(value: Any) -> str | None:
    """A vendor's rating as stored in vendor_severity: one of SEVERITIES,
    NOT_AFFECTED, else None."""
    return NOT_AFFECTED if is_not_affected(value) else vendor_word(value)


def severity_rule(score: float | None, word: Any = None) -> str | None:
    """The band of score; without a score (or 0.0) the vendor's word."""
    if score is not None and score > 0:
        return severity_from_score(score)
    return vendor_word(word)


def apply_severity_rule(record):
    """record (an AdvisoryRecord) with the one rule applied to the advisory
    and each CVE. The fallback word: the vendor's (source_data
    vendor_severity) when the collector reads one, else the severity the
    collector set (e.g. OpenCVE's word for an unscored Rubrik CVE)."""
    data = record.source_data or {}
    word = data[VENDOR_SEVERITY_KEY] if VENDOR_SEVERITY_KEY in data else record.severity
    details = [
        detail.model_copy(update={"severity": severity_rule(detail.cvss, detail.severity)})
        for detail in record.cve_details
    ]
    return record.model_copy(update={
        "severity": severity_rule(record.cvss, word),
        "cve_details": details,
    })
