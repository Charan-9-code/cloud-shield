"""Event timeline and event-detail routes."""

from flask import Blueprint, current_app, jsonify, request

from backend.errors import AppError
from backend.utils.validators import (
    ALLOWED_EVENT_TYPES,
    normalize_event_id,
    normalize_timestamp,
    normalize_user_id,
)

event_bp = Blueprint("events", __name__)


@event_bp.get("/api/events")
def list_events():
    return jsonify(_query_from_request(user_id=_optional_user(request.args.get("user_id"))))


@event_bp.get("/api/events/<user_id>")
def list_user_events(user_id):
    return jsonify(_query_from_request(user_id=_required_user(user_id)))


@event_bp.get("/api/events/<user_id>/<event_id>")
def event_detail(user_id, event_id):
    user = _required_user(user_id)
    event_key = normalize_event_id(event_id)
    if not event_key:
        raise AppError("The event id is not valid.")
    item = current_app.extensions["db"].get_event(user, event_key)
    if item is None:
        raise AppError("That event was not found.", 404)
    return jsonify(item)


@event_bp.get("/api/users")
def list_users():
    prefix = str(request.args.get("q", "")).strip().lower()
    if prefix and normalize_user_id(prefix) is None and not prefix.replace(".", "").replace("_", "").replace("-", "").isalnum():
        raise AppError("The user search is not valid.")
    users = current_app.extensions["db"].list_users(prefix=prefix)
    return jsonify({"users": users})


def _query_from_request(user_id):
    args = request.args
    severity = _optional_choice(
        args.get("severity"),
        {"LOW", "MEDIUM", "HIGH", "CRITICAL"},
        "severity",
    )
    event_type = _optional_choice(args.get("event_type"), set(ALLOWED_EVENT_TYPES), "event_type")
    start = _optional_time(args.get("start"), is_end=False)
    end = _optional_time(args.get("end"), is_end=True)
    if start and end and start > end:
        raise AppError("The start of the date range is after the end.")

    settings = current_app.extensions["settings"]
    limit = _limit(args.get("limit"), settings.page_size)
    order = str(args.get("order", "asc")).lower()
    if order not in {"asc", "desc"}:
        raise AppError("Order must be asc or desc.")

    try:
        return current_app.extensions["db"].query_events(
            user_id=user_id,
            severity=severity,
            event_type=event_type,
            start=start,
            end=end,
            limit=limit,
            cursor=args.get("cursor") or None,
            ascending=order == "asc",
        )
    except ValueError as exc:
        raise AppError(str(exc)) from exc


def _optional_user(value):
    if value is None or str(value).strip() == "":
        return None
    return _required_user(value)


def _required_user(value):
    user_id = normalize_user_id(value)
    if not user_id:
        raise AppError("The user id is not valid.")
    return user_id


def _optional_choice(value, allowed, label):
    if value is None or str(value).strip() == "":
        return None
    choice = str(value).strip().upper()
    if choice not in allowed:
        raise AppError("%s is not a supported %s." % (choice, label))
    return choice


def _optional_time(value, is_end):
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip()
    if len(text) == 10:
        text = text + ("T23:59:59Z" if is_end else "T00:00:00Z")
    parsed = normalize_timestamp(text)
    if not parsed:
        raise AppError("A date filter is not a supported timestamp.")
    return parsed


def _limit(value, default):
    if value is None or str(value).strip() == "":
        return default
    try:
        number = int(value)
    except ValueError as exc:
        raise AppError("Limit must be a whole number.") from exc
    if number < 1 or number > 100:
        raise AppError("Limit must be between 1 and 100.")
    return number
