"""REST API routes for Incident Correlation, User Behaviour Analytics, and Explainable ML."""

from flask import Blueprint, current_app, jsonify, request

from backend.errors import AppError
from backend.routes.event_routes import _optional_choice, _optional_time, _optional_user
from backend.services.analytics_service import get_analytics_snapshot
from backend.services.ip_geolocation_service import build_geo_map
from backend.services.security_heatmap_service import build_heatmap
from backend.utils.validators import ALLOWED_EVENT_TYPES

analytics_bp = Blueprint("analytics", __name__)


def _paginate(items, default_limit=25):
    try:
        limit = int(request.args.get("limit", default_limit))
        offset = int(request.args.get("offset", 0))
    except ValueError as exc:
        raise AppError("Pagination parameters must be integers.") from exc
    limit = max(1, min(100, limit))
    offset = max(0, offset)
    sliced = items[offset : offset + limit]
    return {
        "items": sliced,
        "total": len(items),
        "limit": limit,
        "offset": offset,
        "has_more": (offset + limit) < len(items),
    }


@analytics_bp.get("/api/incidents")
def list_incidents():
    snapshot = get_analytics_snapshot(
        current_app.extensions["db"], current_app.extensions["settings"]
    )
    user_id = str(request.args.get("user_id", "")).strip().lower()
    severity = str(request.args.get("severity", "")).strip().upper()
    risk_level = str(request.args.get("risk_level", "")).strip()
    search = str(request.args.get("q", "")).strip().lower()

    items = []
    for inc in snapshot["incidents"]:
        if user_id and inc["user_id"] != user_id:
            continue
        if severity and inc["severity"] != severity:
            continue
        if risk_level and inc["risk_level"] != risk_level:
            continue
        if search:
            hay = " ".join(
                [inc["incident_id"], inc["user_id"], inc["title"], inc["pattern"], inc["summary"]]
            ).lower()
            if search not in hay:
                continue
        items.append(inc)

    return jsonify(_paginate(items))


@analytics_bp.get("/api/incidents/<incident_id>")
def get_incident(incident_id):
    snapshot = get_analytics_snapshot(
        current_app.extensions["db"], current_app.extensions["settings"]
    )
    inc = snapshot["incidents_by_id"].get(incident_id.strip().upper())
    if not inc:
        raise AppError("Correlated incident not found.", 404)
    return jsonify(inc)


@analytics_bp.get("/api/behavior/users")
def list_user_behavior():
    snapshot = get_analytics_snapshot(
        current_app.extensions["db"], current_app.extensions["settings"]
    )
    search = str(request.args.get("q", "")).strip().lower()
    risk_level = str(request.args.get("risk_level", "")).strip()
    suspicious_only = str(request.args.get("suspicious_only", "")).strip().lower() == "true"

    items = []
    for profile in snapshot["user_profiles"]:
        if risk_level and profile["risk_level"] != risk_level:
            continue
        if suspicious_only and not profile["is_suspicious"]:
            continue
        if search:
            hay = " ".join([profile["user_id"], profile["display_name"]]).lower()
            if search not in hay:
                continue
        items.append(profile)

    return jsonify(_paginate(items))


@analytics_bp.get("/api/behavior/users/<user_id>")
def get_user_behavior(user_id):
    snapshot = get_analytics_snapshot(
        current_app.extensions["db"], current_app.extensions["settings"]
    )
    profile = snapshot["profiles_by_id"].get(user_id.strip().lower())
    if not profile:
        raise AppError("User behavior profile not found.", 404)
    return jsonify(profile)


@analytics_bp.get("/api/ml/predictions")
def list_ml_predictions():
    snapshot = get_analytics_snapshot(
        current_app.extensions["db"], current_app.extensions["settings"]
    )
    user_id = str(request.args.get("user_id", "")).strip().lower()
    prediction = str(request.args.get("prediction", "")).strip().upper()
    severity = str(request.args.get("severity", "")).strip().upper()
    search = str(request.args.get("q", "")).strip().lower()

    items = []
    for pred in snapshot["ml_predictions"]:
        if user_id and pred["user_id"] != user_id:
            continue
        if prediction and pred["ml_prediction"] != prediction:
            continue
        if severity and pred["ground_truth_severity"] != severity:
            continue
        if search:
            hay = " ".join(
                [pred["event_id"], pred["user_id"], pred["event_type"], pred["ip_address"]]
            ).lower()
            if search not in hay:
                continue
        items.append(pred)

    result = _paginate(items)
    result["feature_importances"] = snapshot["feature_importances"]
    result["model_summary"] = snapshot["model_summary"]
    return jsonify(result)


@analytics_bp.get("/api/analytics/heatmap")
def security_heatmap():
    args = request.args
    user_id = _optional_user(args.get("user_id"))
    severity = _optional_choice(
        args.get("severity"), {"LOW", "MEDIUM", "HIGH", "CRITICAL"}, "severity"
    )
    event_type = _optional_choice(
        args.get("event_type"), set(ALLOWED_EVENT_TYPES), "event_type"
    )
    start = _optional_time(args.get("start"), is_end=False)
    end = _optional_time(args.get("end"), is_end=True)
    if start and end and start > end:
        raise AppError("The start of the date range is after the end.")

    day_raw = args.get("day")
    hour_raw = args.get("hour")
    selected_day = None
    selected_hour = None
    if day_raw is not None and str(day_raw).strip() != "":
        try:
            selected_day = int(day_raw)
        except ValueError as exc:
            raise AppError("Day must be an integer between 0 and 6.") from exc
        if selected_day < 0 or selected_day > 6:
            raise AppError("Day must be between 0 (Mon) and 6 (Sun).")
    if hour_raw is not None and str(hour_raw).strip() != "":
        try:
            selected_hour = int(hour_raw)
        except ValueError as exc:
            raise AppError("Hour must be an integer between 0 and 23.") from exc
        if selected_hour < 0 or selected_hour > 23:
            raise AppError("Hour must be between 0 and 23.")

    return jsonify(
        build_heatmap(
            current_app.extensions["db"],
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            start=start,
            end=end,
            selected_day=selected_day,
            selected_hour=selected_hour,
        )
    )


@analytics_bp.get("/api/analytics/geo-map")
def ip_geo_map():
    args = request.args
    user_id = _optional_user(args.get("user_id"))
    severity = _optional_choice(
        args.get("severity"), {"LOW", "MEDIUM", "HIGH", "CRITICAL"}, "severity"
    )
    start = _optional_time(args.get("start"), is_end=False)
    end = _optional_time(args.get("end"), is_end=True)
    if start and end and start > end:
        raise AppError("The start of the date range is after the end.")

    return jsonify(
        build_geo_map(
            current_app.extensions["db"],
            current_app.extensions["settings"],
            user_id=user_id,
            severity=severity,
            start=start,
            end=end,
        )
    )
