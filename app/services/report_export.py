"""
Reports as files (app/services/reports.py builds the content): PDF with
reportlab, Excel (.xlsx) with XlsxWriter. Built in memory on request and
returned; never written to disk on the server.

- PDF (A4 landscape): title, base and what was chosen, date range and
  which date it filters on, factors, generation date and user, then the
  tables and the chosen charts (pie for shares, bar for comparisons, bar
  + line for the CVE trend: one bar per month, the total as a line).
- Excel: a "Report" sheet with the same header, one sheet per table
  (numbers as numbers: times in hours, days with one decimal), and the
  chosen charts as real Excel charts on a "Charts" sheet (their numbers
  on "Chart data").
Dates are dd-mm-yyyy.
"""

import math
import re
from io import BytesIO
from xml.sax.saxutils import escape

import xlsxwriter
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.charts.linecharts import HorizontalLineChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.widgets.markers import makeMarker
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle

from app.services.reports import REMEDIATION_NOTE, hours_label, slice_labels

# Categorical colours, in this fixed order (validated set: dataviz
# reference palette, light steps). A series keeps its slot.
PALETTE = ("#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948")
# CVE trend: one colour per month (the palette + 4, 12 = a year; a longer
# range repeats them, the legend names every month). The total line: ink.
MONTH_PALETTE = PALETTE + ("#0b8fa3", "#a0612b", "#8a8986", "#b0368f")
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#d9d8d4"
LINE = "#3d3c39"


def series_color(chart: dict, i: int) -> str:
    """A series' colour: the months' palette for the CVE trend, else the
    categorical one."""
    palette = MONTH_PALETTE if chart["type"] == "combo" else PALETTE
    return palette[i % len(palette)]


def cell_text(value, kind: str) -> str:
    """A table value as the screen and the PDF show it."""
    if kind == "minutes":
        return "" if value is None else hours_label(value)
    if kind == "days":
        return "–" if value is None else f"{value:.1f}"
    if kind == "cvss":
        return "N/A" if value is None else f"{float(value):.1f}"
    return "" if value is None else str(value)


def filename(report: dict, extension: str) -> str:
    meta = report["meta"]
    stamp = re.sub(r"[^0-9]", "", meta["generated_at"])
    return f"{meta['base']}-report-{stamp}.{extension}"


def header_lines(report: dict) -> list[tuple[str, str]]:
    meta = report["meta"]
    return [
        ("Base", "Client based" if meta["base"] == "client" else "Vendor based"),
        ("Clients" if meta["base"] == "client" else "Vendors", meta["selection"]),
        ("Date range", f"{meta['date_from']} – {meta['date_to']} ({meta['basis_label']})"),
        ("Status filter", meta["status_filter"]),
        ("Factors", ", ".join(meta["factors"])),
        ("Charts", ", ".join(meta["charts"]) or "none"),
        ("Analysis time", f"{hours_label(meta['analysis_minutes'])} per client + advisory with an Affected CVE"),
        ("Remediation time", REMEDIATION_NOTE),
        ("Generated", f"{meta['generated_at']} by {meta['generated_by']}"),
    ]


# ------------------------------------------------------------------
# PDF
# ------------------------------------------------------------------

def integer_step(chart: dict) -> int | None:
    """A count chart's whole-number axis step (about 5 steps); None for a
    chart of hours (decimals allowed)."""
    if not chart.get("integer", True):
        return None
    return max(1, math.ceil(chart_top(chart) / 5))


def chart_top(chart: dict) -> float:
    """The highest value of the bars (and the line, if any)."""
    values = [v for s in chart["series"] for v in s["values"]] + list((chart.get("line") or {}).get("values", ()))
    return max(values, default=0)


def _pdf_chart(chart: dict, width: float) -> Drawing:
    height = 70 * mm
    combo = chart["type"] == "combo"
    # CVE trend: a legend entry per month (+ Total) in two columns; a long
    # range makes the chart taller rather than the legend spill over.
    legend_rows = math.ceil((len(chart["series"]) + 1) / 2) if combo else 9
    if combo:
        height = max(height, legend_rows * 9 + 40)
    drawing = Drawing(width, height)
    drawing.add(String(0, height - 12, chart["title"], fontName="Helvetica-Bold", fontSize=10,
                       fillColor=colors.HexColor(INK)))
    legend = Legend()
    legend.fontName, legend.fontSize = "Helvetica", 7
    legend.alignment = "right"
    legend.columnMaximum = max(9, legend_rows)
    legend.boxAnchor = "nw"
    legend.dxTextSpace = 4
    legend.deltay = 9
    if combo:
        legend.deltax = 62
    if chart["type"] == "pie":
        values = chart["series"][0]["values"]
        total = sum(values) or 1
        pie = Pie()
        size = height - 36
        # Slice labels ("Fortinet 29%") sit beside the pie: room on the left.
        offset = 90 if chart.get("slice_labels") else 10
        pie.x, pie.y, pie.width, pie.height = offset, 8, size, size
        pie.data = values or [1]
        pie.labels = None
        if chart.get("slice_labels") and values:
            pie.labels = slice_labels(chart)
            pie.sideLabels = True
            pie.slices.fontName, pie.slices.fontSize = "Helvetica", 7
            pie.slices.fontColor = colors.HexColor(INK)
            pie.slices.labelRadius = 1.15
        pie.strokeColor, pie.strokeWidth = colors.white, 1.5
        for i in range(len(values)):
            pie.slices[i].fillColor = colors.HexColor(PALETTE[i % len(PALETTE)])
        drawing.add(pie)
        legend.x, legend.y = offset + size + (90 if chart.get("slice_labels") else 0) + 20, height - 24
        legend.colorNamePairs = [
            (colors.HexColor(PALETTE[i % len(PALETTE)]), f"{label}: {value:g} ({value * 100 / total:.0f}%)")
            for i, (label, value) in enumerate(zip(chart["labels"], values))
        ]
    else:
        bar = VerticalBarChart()
        bar.x, bar.y, bar.width, bar.height = 30, 34, width - (230 if combo else 170), height - 62
        bar.data = [s["values"] or [0] for s in chart["series"]]
        labels = chart["labels"] or [""]
        bar.categoryAxis.categoryNames = [label if len(label) <= 14 else label[:13] + "…" for label in labels]
        bar.categoryAxis.labels.fontSize = 6
        bar.categoryAxis.labels.fontName = "Helvetica"
        bar.valueAxis.labels.fontName = "Helvetica"
        bar.categoryAxis.labels.angle = 30 if len(labels) > 6 else 0
        bar.categoryAxis.labels.boxAnchor = "ne" if len(labels) > 6 else "n"
        bar.valueAxis.labels.fontSize = 7
        bar.valueAxis.valueMin = 0
        step = integer_step(chart)
        if step:
            # Whole numbers only: 0, step, 2·step ... above the highest bar (or line).
            bar.valueAxis.valueStep = step
            bar.valueAxis.valueMax = step * max(1, math.ceil(chart_top(chart) / step))
            bar.valueAxis.labelTextFormat = "%d"
        bar.valueAxis.gridStrokeColor = colors.HexColor(GRID)
        bar.valueAxis.visibleGrid = True
        bar.barSpacing, bar.groupSpacing = (0, 8) if chart["type"] == "combo" else (1, 6)
        for i in range(len(chart["series"])):
            bar.bars[i].fillColor = colors.HexColor(series_color(chart, i))
            bar.bars[i].strokeColor = None
        drawing.add(bar)
        legend.x, legend.y = width - (190 if combo else 130), height - 24
        legend.colorNamePairs = [(colors.HexColor(series_color(chart, i)), s["name"])
                                 for i, s in enumerate(chart["series"])]
        if chart.get("line"):
            # The total line over the same plot area and value scale; a point
            # at the middle of each vendor's group of bars.
            line = HorizontalLineChart()
            line.x, line.y, line.width, line.height = bar.x, bar.y, bar.width, bar.height
            line.data = [chart["line"]["values"] or [0]]
            line.categoryAxis.categoryNames = bar.categoryAxis.categoryNames
            line.categoryAxis.visible = False
            line.valueAxis.visible = False
            line.valueAxis.valueMin = 0
            line.valueAxis.valueMax = bar.valueAxis.valueMax if step else max(1, chart_top(chart))
            if step:
                line.valueAxis.valueStep = step
            line.lines[0].strokeColor = colors.HexColor(LINE)
            line.lines[0].strokeWidth = 1.5
            line.lines[0].symbol = makeMarker("FilledCircle", size=3, fillColor=colors.HexColor(LINE),
                                              strokeColor=colors.HexColor(LINE))
            drawing.add(line)
            legend.colorNamePairs.append((colors.HexColor(LINE), chart["line"]["name"]))
    drawing.add(legend)
    return drawing


def render_pdf(report: dict) -> bytes:
    buffer = BytesIO()
    page = landscape(A4)
    doc = SimpleDocTemplate(buffer, pagesize=page, leftMargin=12 * mm, rightMargin=12 * mm, topMargin=12 * mm,
                            bottomMargin=12 * mm, title=report["meta"]["title"],
                            author=report["meta"]["generated_by"])
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=7, leading=8.5)
    head = ParagraphStyle("head", parent=small, fontName="Helvetica-Bold")
    note = ParagraphStyle("note", parent=styles["Normal"], fontSize=8, textColor=colors.HexColor(MUTED))
    story = [Paragraph(escape(report["meta"]["title"]), styles["Title"])]
    for label, value in header_lines(report):
        story.append(Paragraph(f"<b>{escape(label)}:</b> {escape(value)}", styles["Normal"]))
    story.append(Spacer(1, 6 * mm))

    width = page[0] - 24 * mm
    for table in report["tables"]:
        columns = table["columns"]
        weights = [3 if c["kind"] == "text" else 1.2 for c in columns]
        if columns and columns[0]["kind"] == "text":
            weights[0] = 3.5
        widths = [width * w / sum(weights) for w in weights]
        data = [[Paragraph(escape(c["label"]), head) for c in columns]]
        for row in table["rows"]:
            data.append([Paragraph(escape(cell_text(v, c["kind"])), small) for v, c in zip(row, columns)])
        grid = LongTable(data, colWidths=widths, repeatRows=1)
        grid.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor(GRID)),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeec")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f5")]),
        ]))
        story.append(Paragraph(escape(table["title"]), styles["Heading3"]))
        if table.get("note"):
            story.append(Paragraph(escape(table["note"]), note))
        story.append(grid if table["rows"] else Paragraph("No data in this range.", note))
        story.append(Spacer(1, 5 * mm))

    if report["charts"]:
        story.append(Paragraph("Charts", styles["Heading2"]))
        for chart in report["charts"]:
            story.append(KeepTogether([_pdf_chart(chart, width), Spacer(1, 4 * mm)]))

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.drawString(12 * mm, 7 * mm, f"{report['meta']['title']} · generated {report['meta']['generated_at']}")
        canvas.drawRightString(page[0] - 12 * mm, 7 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


# ------------------------------------------------------------------
# Excel
# ------------------------------------------------------------------

def _sheet_name(title: str, used: set[str]) -> str:
    name = re.sub(r"[\[\]:*?/\\]", "", title)[:31] or "Sheet"
    base, n = name, 2
    while name.lower() in used:
        suffix = f" {n}"
        name, n = base[:31 - len(suffix)] + suffix, n + 1
    used.add(name.lower())
    return name


def render_xlsx(report: dict) -> bytes:
    buffer = BytesIO()
    book = xlsxwriter.Workbook(buffer, {"in_memory": True, "strings_to_formulas": False, "strings_to_urls": False})
    bold = book.add_format({"bold": True})
    title = book.add_format({"bold": True, "font_size": 14})
    header = book.add_format({"bold": True, "bg_color": "#eeeeec", "border": 1, "border_color": GRID,
                              "text_wrap": True, "valign": "top"})
    formats = {"minutes": book.add_format({"num_format": "0.00"}), "days": book.add_format({"num_format": "0.0"}),
               "cvss": book.add_format({"num_format": "0.0"}), "int": book.add_format({"num_format": "0"}),
               "text": book.add_format({})}
    used: set[str] = set()

    sheet = book.add_worksheet(_sheet_name("Report", used))
    sheet.write(0, 0, report["meta"]["title"], title)
    for i, (label, value) in enumerate(header_lines(report), start=2):
        sheet.write(i, 0, label, bold)
        sheet.write(i, 1, value)
    sheet.set_column(0, 0, 16)
    sheet.set_column(1, 1, 90)

    for table in report["tables"]:
        sheet = book.add_worksheet(_sheet_name(table["title"], used))
        columns = table["columns"]
        row0 = 0
        if table.get("note"):
            sheet.write(0, 0, table["note"])
            row0 = 2
        for c, column in enumerate(columns):
            label = column["label"] + (" (hours)" if column["kind"] == "minutes" else "")
            sheet.write(row0, c, label, header)
            width = 34 if column["kind"] == "text" else 14
            sheet.set_column(c, c, width)
        for r, row in enumerate(table["rows"], start=row0 + 1):
            for c, (value, column) in enumerate(zip(row, columns)):
                kind = column["kind"]
                if value is None or value == "":
                    continue
                if kind == "minutes":
                    sheet.write_number(r, c, round(value / 60, 2), formats["minutes"])
                elif kind in ("days", "cvss", "int") and isinstance(value, (int, float)):
                    sheet.write_number(r, c, value, formats[kind])
                else:
                    sheet.write_string(r, c, str(value))
        sheet.freeze_panes(row0 + 1, 1)
        if table["rows"]:
            sheet.autofilter(row0, 0, row0 + len(table["rows"]), len(columns) - 1)

    if report["charts"]:
        charts_sheet = book.add_worksheet(_sheet_name("Charts", used))
        data_sheet = book.add_worksheet(_sheet_name("Chart data", used))
        data_name = data_sheet.get_name()
        row = 0
        for n, chart in enumerate(report["charts"]):
            labels = chart["labels"]
            # The bars' series, then (CVE trend) the total line's column.
            columns = list(chart["series"]) + ([chart["line"]] if chart.get("line") else [])
            data_sheet.write(row, 0, chart["title"], bold)
            for c, series in enumerate(columns, start=1):
                data_sheet.write(row + 1, c, series["name"], bold)
            for i, label in enumerate(labels):
                data_sheet.write_string(row + 2 + i, 0, str(label))
                for c, series in enumerate(columns, start=1):
                    data_sheet.write_number(row + 2 + i, c, series["values"][i])
            first, last = row + 2, row + 1 + max(len(labels), 1)
            if chart["type"] == "pie":
                xl = book.add_chart({"type": "pie"})
                # Total CVEs per vendor: "Fortinet 29%" on each slice.
                data_labels = ({"category": True, "percentage": True, "separator": " ", "position": "outside_end"}
                               if chart.get("slice_labels") else {"percentage": True})
                xl.add_series({
                    "name": chart["title"],
                    "categories": [data_name, first, 0, last, 0],
                    "values": [data_name, first, 1, last, 1],
                    "points": [{"fill": {"color": PALETTE[i % len(PALETTE)]}, "border": {"color": "#ffffff"}}
                               for i in range(len(labels))],
                    "data_labels": data_labels,
                })
            else:
                xl = book.add_chart({"type": "column"})
                for c, series in enumerate(chart["series"], start=1):
                    xl.add_series({
                        "name": [data_name, row + 1, c],
                        "categories": [data_name, first, 0, last, 0],
                        "values": [data_name, first, c, last, c],
                        "fill": {"color": series_color(chart, c - 1)},
                        "border": {"none": True},
                        "gap": 80,
                        **({"overlap": 0} if chart["type"] == "combo" else {}),
                    })
                if chart.get("line"):
                    # Bar + line: the vendor's total over its month bars, same axis.
                    c = len(chart["series"]) + 1
                    line = book.add_chart({"type": "line"})
                    line.add_series({
                        "name": [data_name, row + 1, c],
                        "categories": [data_name, first, 0, last, 0],
                        "values": [data_name, first, c, last, c],
                        "line": {"color": LINE, "width": 2},
                        "marker": {"type": "circle", "size": 5, "fill": {"color": LINE},
                                   "border": {"color": LINE}},
                    })
                    xl.combine(line)
                axis = {"min": 0, "major_gridlines": {"visible": True, "line": {"color": GRID}}}
                step = integer_step(chart)
                if step:
                    # Whole numbers only.
                    axis.update({"major_unit": step, "num_format": "0"})
                xl.set_y_axis(axis)
                xl.set_legend({"position": "right" if chart["type"] == "combo" else "bottom"})
            xl.set_title({"name": chart["title"]})
            xl.set_size({"width": 720, "height": 360})
            charts_sheet.insert_chart(n * 19, 0, xl)
            row = last + 2
        data_sheet.set_column(0, 0, 30)

    book.close()
    return buffer.getvalue()
