"""
The Advisories page's "Export PDF": every advisory of the current
search, in the list's order, as an A4 landscape table.

The API route (GET /api/advisories/export.pdf) reads the same query
parameters as the list through the same dependency and runs the same
list_advisories, so the PDF and the screen always match. Advisories only:
nothing here reads client data.
"""

from collections import defaultdict
from datetime import date, datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Product
from app.services.advisory_events import LOCAL_TZ
from app.services.advisory_products import effective_products

# More matching advisories than this: the user is asked to narrow the
# filters instead (a PDF that size is unreadable and slow to build).
EXPORT_LIMIT = 5000

TITLE = "Advisories export"

# Long lists: the first few, then "+N more", so rows stay readable.
SHOWN_CVES = 3
SHOWN_PRODUCTS = 3

DATE_FORMAT = "%d-%m-%Y"
DATETIME_FORMAT = "%d-%m-%Y %H:%M"

STATUS_LABELS = {
    "NEW": "New",
    "REVIEWING": "Reviewing",
    "APPLICABLE": "Applicable",
    "NOT_APPLICABLE": "Not applicable",
    "COMPLETED": "Completed",
}

COLUMNS = (
    # (header, width)
    ("Advisory", 70 * mm),
    ("Vendor", 25 * mm),
    ("CVSS", 12 * mm),
    ("Severity", 17 * mm),
    ("CVEs", 42 * mm),
    ("Affected products", 61 * mm),
    ("Published", 21 * mm),
    ("Updated", 21 * mm),
)


def too_many_message(total: int) -> str:
    return (
        f"{total:,} advisories match; the PDF export is limited to "
        f"{EXPORT_LIMIT:,}. Narrow the filters and try again."
    )


def export_filename(generated_at: datetime) -> str:
    return f"advisories_{generated_at.date().isoformat()}.pdf"


def export_date(value: datetime | None) -> str:
    """A vendor's published / updated date as dd-mm-yyyy, the Italian day
    (UTC when it has no zone). Date-only vendor dates, stored at midnight
    UTC, stay on their day."""
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(LOCAL_TZ).strftime(DATE_FORMAT)


def short_list(values: list[str], shown: int) -> str:
    """"a, b, c +2 more"; "" for none."""
    text = ", ".join(values[:shown])
    if len(values) > shown:
        text += f" +{len(values) - shown} more"
    return text


def _day(value: date | None) -> str:
    return value.strftime(DATE_FORMAT) if value else ""


def _range(date_from: date | None, date_to: date | None) -> str:
    if date_from and date_to:
        return f"{_day(date_from)} to {_day(date_to)}"
    if date_from:
        return f"from {_day(date_from)}"
    return f"until {_day(date_to)}"


def describe_filters(
    filters: dict,
    *,
    last_days: int | None = None,
    detected_days: int | None = None,
) -> str:
    """The search in words, e.g. "Vendor: Cisco · Severity: Critical ·
    Published 01-10-2026 to 22-10-2026"; filters as list_advisories
    takes them."""
    parts = []

    search = (filters.get("search") or "").strip()
    if search:
        parts.append(f'Search: "{search}"')

    vendor = filters.get("vendor") or []
    vendors = [
        name.strip()
        for name in ([vendor] if isinstance(vendor, str) else vendor)
        if name and name.strip()
    ]
    if vendors:
        parts.append("Vendor: " + ", ".join(vendors))

    severity = (filters.get("severity") or "").strip()
    if severity:
        parts.append(f"Severity: {severity}")

    if filters.get("min_cvss") is not None:
        parts.append(f"Min CVSS: {filters['min_cvss']:g}")

    status = filters.get("workflow_status")
    if status:
        parts.append(f"Status: {STATUS_LABELS.get(status, status)}")

    if filters.get("reviewed") is not None:
        parts.append(f"Reviewed: {'yes' if filters['reviewed'] else 'no'}")

    if filters.get("relevant_only"):
        parts.append("Monitored products only")

    product = (filters.get("product") or "").strip()
    if product:
        parts.append(f"Product: {product}")

    if filters.get("priority"):
        parts.append("Priority queue")

    if filters.get("potential_clients"):
        parts.append("Has potentially affected clients")

    published = (filters.get("published_from"), filters.get("published_to"))
    updated = (filters.get("updated_from"), filters.get("updated_to"))
    if last_days:
        parts.append(
            f"Published or updated in the last {last_days} days "
            f"({_range(*published)})"
        )
    elif any(published) and any(updated):
        parts.append(
            f"Published {_range(*published)} or updated {_range(*updated)}"
        )
    elif any(published):
        parts.append(f"Published {_range(*published)}")
    elif any(updated):
        parts.append(f"Updated {_range(*updated)}")

    if detected_days:
        parts.append(f"Detected by our system in the last {detected_days} days")
    elif filters.get("detected_between") is not None:
        parts.append("Detected by our system today")

    return " · ".join(parts) or "None (all advisories)"


def affected_products(db: Session, advisory_ids: list[int]) -> dict[int, list[str]]:
    """advisory id -> its effective products (analysts' changes applied,
    hidden ones left out) except those marked not affected, by name."""
    products = effective_products()
    names: dict[int, list[str]] = defaultdict(list)

    # In chunks: one IN list per 1,000 advisories.
    for start in range(0, len(advisory_ids), 1000):
        rows = db.execute(
            select(products.c.advisory_id, Product.name)
            .join(Product, Product.id == products.c.product_id)
            .where(
                products.c.advisory_id.in_(advisory_ids[start:start + 1000]),
                products.c.status != "not_affected",
            )
            .order_by(Product.name)
        ).all()
        for advisory_id, name in rows:
            if name not in names[advisory_id]:
                names[advisory_id].append(name)

    return names


class _NumberedCanvas(canvas.Canvas):
    """Draws "Page X of Y" on every page (Y is known only at the end)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for state in self._pages:
            self.__dict__.update(state)
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.grey)
            width, _ = self._pagesize
            self.drawString(12 * mm, 7 * mm, TITLE)
            self.drawRightString(
                width - 12 * mm, 7 * mm, f"Page {self._pageNumber} of {total}"
            )
            super().showPage()
        super().save()


def render_advisories_pdf(
    db: Session,
    items: list,
    *,
    filters_text: str,
    generated_at: datetime,
    generated_by: str,
) -> bytes:
    """items: the advisories as the list shows them
    (AdvisorySummaryResponse), in its order."""
    products = affected_products(db, [item.id for item in items])

    styles = getSampleStyleSheet()
    title_style = styles["Title"]
    title_style.alignment = 0
    info = ParagraphStyle("info", parent=styles["Normal"], fontSize=9, leading=12)
    cell = ParagraphStyle("cell", parent=styles["Normal"], fontSize=7.5, leading=9)
    head = ParagraphStyle(
        "head", parent=cell, fontName="Helvetica-Bold", textColor=colors.white
    )

    def p(text: str, style=cell) -> Paragraph:
        return Paragraph(escape(text), style)

    story = [
        Paragraph(TITLE, title_style),
        Paragraph(f"<b>Filters:</b> {escape(filters_text)}", info),
        Paragraph(f"<b>Results:</b> {len(items):,}", info),
        Paragraph(
            f"<b>Generated on</b> {generated_at.astimezone(LOCAL_TZ).strftime(DATETIME_FORMAT)}"
            f" <b>by</b> {escape(generated_by)}",
            info,
        ),
        Spacer(1, 5 * mm),
    ]

    if items:
        rows = [[Paragraph(header, head) for header, _ in COLUMNS]]
        for item in items:
            rows.append([
                Paragraph(
                    f"<b>{escape(item.advisory_id)}</b><br/>{escape(item.title or '')}",
                    cell,
                ),
                p(item.vendor),
                # As the list shows it: "10.0", "N/A" (set by hand),
                # "—" for none.
                p(
                    "N/A" if item.cvss_na
                    else "—" if item.cvss is None
                    else str(item.cvss)
                ),
                p(item.severity or "Unknown"),
                p(short_list(item.cves, SHOWN_CVES)),
                p(short_list(products.get(item.id, []), SHOWN_PRODUCTS)),
                p(export_date(item.published_at)),
                p(export_date(item.updated_at)),
            ])

        table = LongTable(
            rows,
            colWidths=[width for _, width in COLUMNS],
            # The header row again at the top of every page.
            repeatRows=1,
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2f3e4e")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f4f7")]),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8ccd2")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 2.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("No advisories match these filters.", info))

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=12 * mm,
        rightMargin=12 * mm,
        topMargin=12 * mm,
        bottomMargin=14 * mm,
        title=TITLE,
        author=generated_by,
    )
    document.build(story, canvasmaker=_NumberedCanvas)
    return buffer.getvalue()
