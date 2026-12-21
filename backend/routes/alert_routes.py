"""Alert history routes."""

from flask import Blueprint, current_app, jsonify, request

from backend.errors import AppError
from backend.routes.event_routes import _limit, _optional_choice, _optional_time

alert_bp = Blueprint("alerts", __name__)


@alert_bp.get("/api/alerts")
def list_alerts():
    severity = _optional_choice(
        request.args.get("severity"),
        {"HIGH", "CRITICAL", "LOW", "MEDIUM"},
        "severity",
    )
    start = _optional_time(request.args.get("start"), is_end=False)
    end = _optional_time(request.args.get("end"), is_end=True)
    if start and end and start > end:
        raise AppError("The start of the date range is after the end.")
    settings = current_app.extensions["settings"]
    try:
        page = current_app.extensions["db"].query_alerts(
            severity=severity,
            start=start,
            end=end,
            limit=_limit(request.args.get("limit"), settings.page_size),
            cursor=request.args.get("cursor") or None,
        )
    except ValueError as exc:
        raise AppError(str(exc)) from exc
    return jsonify(page)
