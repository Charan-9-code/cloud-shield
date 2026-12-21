"""Field validation for uploaded security logs and API parameters."""

import ipaddress
import re
from datetime import datetime, timezone

EVENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
USER_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

ALLOWED_EVENT_TYPES = (
    "LOGIN_SUCCESS",
    "LOGIN_FAILED",
    "PASSWORD_CHANGED",
    "UNAUTHORIZED_ACCESS",
    "SUSPICIOUS_IP_ACTIVITY",
    "MULTIPLE_FAILED_LOGINS",
)

EVENT_TYPE_ALIASES = {
    "login_success": "LOGIN_SUCCESS",
    "successful login": "LOGIN_SUCCESS",
    "successful_login": "LOGIN_SUCCESS",
    "login success": "LOGIN_SUCCESS",
    "login_failed": "LOGIN_FAILED",
    "failed login": "LOGIN_FAILED",
    "failed_login": "LOGIN_FAILED",
    "login failure": "LOGIN_FAILED",
    "login_failure": "LOGIN_FAILED",
    "unsuccessful login": "LOGIN_FAILED",
    "unsuccessful_login": "LOGIN_FAILED",
    "password_changed": "PASSWORD_CHANGED",
    "password change": "PASSWORD_CHANGED",
    "password changed": "PASSWORD_CHANGED",
    "password_change": "PASSWORD_CHANGED",
    "unauthorized_access": "UNAUTHORIZED_ACCESS",
    "unauthorized access": "UNAUTHORIZED_ACCESS",
    "access denied": "UNAUTHORIZED_ACCESS",
    "access_denied": "UNAUTHORIZED_ACCESS",
    "suspicious_ip_activity": "SUSPICIOUS_IP_ACTIVITY",
    "suspicious ip activity": "SUSPICIOUS_IP_ACTIVITY",
    "suspicious ip": "SUSPICIOUS_IP_ACTIVITY",
    "suspicious_ip": "SUSPICIOUS_IP_ACTIVITY",
    "multiple_failed_logins": "MULTIPLE_FAILED_LOGINS",
    "multiple failed logins": "MULTIPLE_FAILED_LOGINS",
    "multiple failed login attempts": "MULTIPLE_FAILED_LOGINS",
    "suspicious login attempt": "SUSPICIOUS_IP_ACTIVITY",
    "suspicious_login_attempt": "SUSPICIOUS_IP_ACTIVITY",
    "unusual access activity": "UNAUTHORIZED_ACCESS",
    "unusual_access_activity": "UNAUTHORIZED_ACCESS",
    "privilege escalation alert": "UNAUTHORIZED_ACCESS",
    "privilege_escalation_alert": "UNAUTHORIZED_ACCESS",
}


def normalize_event_type(value):
    """Map common event names onto the standard event type."""
    if value is None:
        return None
    text = " ".join(str(value).strip().replace("-", " ").split())
    if not text:
        return None
    compact = text.lower().replace(" ", "_")
    if compact in EVENT_TYPE_ALIASES:
        return EVENT_TYPE_ALIASES[compact]
    lowered = text.lower()
    if lowered in EVENT_TYPE_ALIASES:
        return EVENT_TYPE_ALIASES[lowered]
    upper = text.upper().replace(" ", "_")
    if upper in ALLOWED_EVENT_TYPES:
        return upper
    return None


def normalize_user_id(value):
    """Return a lowercase user id, or None when the value is unusable."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if USER_ID_PATTERN.match(text):
        return text
    return None


def normalize_event_id(value):
    """Return an event id, or None when the value is unusable."""
    if value is None:
        return None
    text = str(value).strip()
    if EVENT_ID_PATTERN.match(text):
        return text
    return None


def normalize_ip_address(value):
    """Return the canonical IP address, or None when it is invalid."""
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def normalize_timestamp(value):
    """Convert a supported timestamp into UTC ISO 8601, or return None.

    Naive datetimes are treated as UTC. Values that already include an
    offset are converted to UTC. The result always looks like
    2026-12-21T09:30:00Z so DynamoDB sort keys stay in chronological order.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    parsed = None
    iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError:
        parsed = None

    if parsed is None:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue

    if parsed is None and text.isdigit() and len(text) in (10, 13):
        seconds = int(text)
        if len(text) == 13:
            seconds = seconds / 1000
        parsed = datetime.fromtimestamp(seconds, tz=timezone.utc)

    if parsed is None:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc).replace(microsecond=0)
    if parsed.year < 2000 or parsed.year > 2100:
        return None
    return parsed.strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def normalize_description(value):
    """Collapse whitespace and limit description length."""
    if value is None:
        return None
    text = " ".join(str(value).replace("\x00", " ").split())
    if not text:
        return None
    return text[:500]
