
"""
Its only responsibility is:

DetectionSummary
      ↓
human-readable CVE team report

So later the same report data can feed email, logs, or another UI without mixing those concerns.
"""

from app.db.models import AdvisoryEvent
from app.services.detection_summary import DetectionSummary


def _format_event(
    event: AdvisoryEvent,
) -> str:
    advisory = event.advisory

    cves = ", ".join(
        link.cve.cve_id
        for link in advisory.cve_links
    )

    lines = [
        f"{advisory.advisory_id} - {advisory.title}",
        f"CVE: {cves or 'N/A'}",
        f"CVSS: {advisory.cvss if advisory.cvss is not None else 'N/A'}",
        f"Severity: {advisory.severity or 'N/A'}",
        f"Source: {advisory.source_url}",
    ]

    if event.event_type == "updated" and event.changes:
        lines.append("Changes:")

        for field, change in event.changes.items():
            lines.append(
                f"  - {field}: "
                f"{change.get('old')} -> {change.get('new')}"
            )

    return "\n".join(lines)


def _format_section(
    title: str,
    events: list[AdvisoryEvent],
) -> str:
    lines = [
        title,
        "-" * len(title),
    ]

    if not events:
        lines.append("None")
        return "\n".join(lines)

    for event in events:
        lines.append("")
        lines.append(
            _format_event(event)
        )

    return "\n".join(lines)



def format_detection_report(
    summary: DetectionSummary,
    *,
    vendor: str,
) -> str:
    new_priority_ids = {
        event.id
        for event in summary.new_priority
    }

    updated_priority_ids = {
        event.id
        for event in summary.updated_priority
    }

    new_other_relevant = [
        event
        for event in summary.new_relevant
        if event.id not in new_priority_ids
    ]

    updated_other_relevant = [
        event
        for event in summary.updated_relevant
        if event.id not in updated_priority_ids
    ]

    sections = [
        f"Security Advisory Daily Report - {vendor}",
        "",
        _format_section(
            "NEW PRIORITY ADVISORIES",
            summary.new_priority,
        ),
        "",
        _format_section(
            "NEW OTHER RELEVANT ADVISORIES",
            new_other_relevant,
        ),
        "",
        _format_section(
            "UPDATED PRIORITY ADVISORIES",
            summary.updated_priority,
        ),
        "",
        _format_section(
            "UPDATED OTHER RELEVANT ADVISORIES",
            updated_other_relevant,
        ),
    ]

    return "\n".join(sections)