"""Normalize one uploaded record into the common security-event schema.

Invalid records return a clear error. They are not silently dropped.
The original record is kept for the event-details page.
"""

from backend.utils.validators import (
    ALLOWED_EVENT_TYPES,
    normalize_description,
    normalize_event_id,
    normalize_event_type,
    normalize_ip_address,
    normalize_timestamp,
    normalize_user_id,
)


def normalize_record(raw):
    """Return (event, error_message). One of the two values is None."""
    if not isinstance(raw, dict):
        return None, "The record is not an object."

    original = {}
    for key, value in raw.items():
        if key == "_extra" and isinstance(value, dict):
            original.update(value)
        elif key != "_extra":
            original[key] = value

    event_id = normalize_event_id(raw.get("event_id"))
    user_id = normalize_user_id(raw.get("user_id"))
    timestamp = normalize_timestamp(raw.get("timestamp"))
    event_type = normalize_event_type(raw.get("event_type"))
    ip_address = normalize_ip_address(raw.get("ip_address"))
    description = normalize_description(raw.get("description"))

    problems = []
    if not event_id:
        problems.append("event_id is missing or uses unsupported characters")
    if not user_id:
        problems.append("user_id is missing or uses unsupported characters")
    if not timestamp:
        problems.append("timestamp is missing or is not a supported date")
    if not event_type:
        problems.append(
            "event_type must be one of: %s" % ", ".join(ALLOWED_EVENT_TYPES)
        )
    if not ip_address:
        problems.append("ip_address is missing or is not a valid IP address")
    if not description:
        problems.append("description is missing")

    if problems:
        return None, "; ".join(problems)

    event = {
        "event_id": event_id,
        "user_id": user_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "ip_address": ip_address,
        "description": description,
        "original_event": original,
    }
    return event, None
