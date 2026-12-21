"""PDF security report generation route."""

from datetime import datetime, timezone

from flask import Blueprint, Response, current_app, request

from backend.services.pdf_report_service import (
    generate_security_pdf,
    parse_report_filters,
)

report_bp = Blueprint("reports", __name__)


@report_bp.post("/api/reports/generate")
def generate_report():
    payload = request.get_json(silent=True) or {}
    filters = parse_report_filters(payload)
    settings = current_app.extensions["settings"]
    db = current_app.extensions["db"]
    pdf_bytes, _meta = generate_security_pdf(
        db=db,
        filters=filters,
        sns_enabled=settings.sns_enabled,
    )
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    filename = "CC0502_Security_Report_%s.pdf" % today
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="%s"' % filename,
            "Cache-Control": "no-store",
        },
    )
