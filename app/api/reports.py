"""
Reports (app/services/reports.py): GET only, for every logged-in user
(CVE, Delivery, Control room). Fully read-only: nothing here writes,
exports included (no audit entry since 2026-11-19). Exports are built
in memory and sent; nothing is stored on the server.

Query parameters (run and exports): base (client / vendor), id
(repeated; none = all), date_from / date_to (YYYY-MM-DD), basis
(published / work), factor (repeated, at least one), chart (repeated),
advisory_status (repeated: NEW, REVIEWING, APPLICABLE, NOT_APPLICABLE,
COMPLETED) and client_status (repeated: NOT_CHECKED, REVIEWING,
SCHEDULED, UPDATED, NOT_AFFECTED); none in a group = all. hide_summary /
hide_detail (repeated column labels): columns left out of the summary /
detail table (the first, client / vendor, column always stays).
hide_vendor (repeated vendor names, client based only): vendors left out
of the detail list (its Vendor header filter); nothing else changes.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.services import reports
from app.services.report_export import filename, render_pdf, render_xlsx

router = APIRouter(
    prefix="/api/reports",
    tags=["reports"],
    # Returns client data: every route needs a logged-in user.
    dependencies=[Depends(get_current_user)],
)

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def report_request(
    base: str = Query(...),
    id: list[int] = Query(default=[]),
    date_from: str = Query(...),
    date_to: str = Query(...),
    basis: str | None = Query(default=None),
    factor: list[str] = Query(default=[]),
    chart: list[str] = Query(default=[]),
    advisory_status: list[str] = Query(default=[]),
    client_status: list[str] = Query(default=[]),
    hide_summary: list[str] = Query(default=[]),
    hide_detail: list[str] = Query(default=[]),
    hide_vendor: list[str] = Query(default=[]),
) -> reports.ReportRequest:
    try:
        return reports.parse_request(base, id, date_from, date_to, basis, factor, chart,
                                     advisory_status, client_status, hide_summary, hide_detail, hide_vendor)
    except reports.ReportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


def _build(db: Session, request: reports.ReportRequest, user: User, limit: int | None) -> dict:
    try:
        return reports.build(db, request, user=user, detail_limit=limit)
    except reports.ReportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.get("/options")
def get_options(base: str = Query(...), db: Session = Depends(get_db)):
    try:
        return reports.options(db, base)
    except reports.ReportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.get("/run")
def run_report(
    request: reports.ReportRequest = Depends(report_request),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return _build(db, request, current_user, reports.SCREEN_DETAIL_ROWS)


def _export(db: Session, request: reports.ReportRequest, user: User, kind: str) -> Response:
    limit = reports.PDF_DETAIL_ROWS if kind == "pdf" else reports.XLSX_DETAIL_ROWS
    report = _build(db, request, user, limit)
    content = render_pdf(report) if kind == "pdf" else render_xlsx(report)
    # Nothing is written: no audit entry, no file.
    return Response(
        content=content,
        media_type="application/pdf" if kind == "pdf" else XLSX,
        headers={"Content-Disposition": f'attachment; filename="{filename(report, kind)}"',
                 "Cache-Control": "no-store"},
    )


@router.get("/export.pdf", response_class=Response)
def export_pdf(
    request: reports.ReportRequest = Depends(report_request),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return _export(db, request, current_user, "pdf")


@router.get("/export.xlsx", response_class=Response)
def export_xlsx(
    request: reports.ReportRequest = Depends(report_request),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return _export(db, request, current_user, "xlsx")
