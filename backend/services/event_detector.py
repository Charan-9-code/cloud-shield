"""Rule-based security event detection.

This module assigns severity for the six teaching rules used by CC0502.
It is not a general intrusion-detection system and it does not claim to
recognise every real-world attack.

Rule 1  LOGIN_SUCCESS            -> LOW
Rule 2  LOGIN_FAILED             -> MEDIUM
Rule 3  MULTIPLE_FAILED_LOGINS   -> HIGH
        Five or more LOGIN_FAILED events for the same user inside the
        configured window (default 10 minutes). The pipeline asks
        DynamoDB for earlier events, so the rule works across uploads.
Rule 4  UNAUTHORIZED_ACCESS      -> CRITICAL
Rule 5  PASSWORD_CHANGED         -> LOW
Rule 6  SUSPICIOUS_IP_ACTIVITY   -> HIGH
        Any event whose IP is on the configured watchlist is raised to
        at least HIGH. A CRITICAL event stays CRITICAL.

Uploaded severity values are kept inside original_event. The severity
stored on the event is the severity produced by these rules.
"""

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

BASE_SEVERITY = {
    "LOGIN_SUCCESS": "LOW",
    "LOGIN_FAILED": "MEDIUM",
    "PASSWORD_CHANGED": "LOW",
    "UNAUTHORIZED_ACCESS": "CRITICAL",
    "SUSPICIOUS_IP_ACTIVITY": "HIGH",
    "MULTIPLE_FAILED_LOGINS": "HIGH",
}

BASE_REASON = {
    "LOGIN_SUCCESS": "Rule 1: a successful login was recorded. Severity is LOW.",
    "LOGIN_FAILED": "Rule 2: a failed login was recorded. Severity is MEDIUM.",
    "PASSWORD_CHANGED": "Rule 5: a password change was recorded. Severity is LOW.",
    "UNAUTHORIZED_ACCESS": "Rule 4: unauthorized access was recorded. Severity is CRITICAL.",
    "SUSPICIOUS_IP_ACTIVITY": "Rule 6: suspicious IP activity was recorded. Severity is HIGH.",
    "MULTIPLE_FAILED_LOGINS": (
        "Rule 3: repeated failed logins were recorded for this user. Severity is HIGH."
    ),
}


def _raise_to(current, minimum):
    if SEVERITY_RANK[minimum] > SEVERITY_RANK[current]:
        return minimum
    return current


def apply_rules(event, suspicious_ips):
    """Return a copy of the event with severity and detection_reason set."""
    event_type = event["event_type"]
    severity = BASE_SEVERITY[event_type]
    reasons = [BASE_REASON[event_type]]
    address = event["ip_address"]

    if address in set(suspicious_ips):
        if severity == "CRITICAL":
            reasons.append(
                "Rule 6 also matched: %s is on the suspicious IP list. Severity stays CRITICAL."
                % address
            )
        else:
            severity = _raise_to(severity, "HIGH")
            reasons.append(
                "Rule 6: %s is on the suspicious IP list, so severity is at least HIGH."
                % address
            )

    result = dict(event)
    result["severity"] = severity
    result["detection_reason"] = " ".join(reasons)
    return result


def burst_is_triggered(failed_count, already_reported, threshold):
    """Return True when a new multiple-failed-login event should be created.

    already_reported is True when this user already has a
    MULTIPLE_FAILED_LOGINS event inside the same time window. That stops
    one burst from creating a new alert for every extra failure.
    """
    return failed_count >= threshold and not already_reported


def build_multiple_failed_event(trigger, attempt_count, threshold, window_minutes):
    """Build the derived HIGH event that represents one failed-login burst."""
    compact_time = (
        trigger["timestamp"].replace("-", "").replace(":", "")
    )
    event_id = ("MFL" + trigger["user_id"] + compact_time)[:64]
    derived = {
        "event_id": event_id,
        "user_id": trigger["user_id"],
        "timestamp": trigger["timestamp"],
        "event_type": "MULTIPLE_FAILED_LOGINS",
        "ip_address": trigger["ip_address"],
        "description": (
            "%d failed login attempts for %s within %d minutes (threshold %d)."
            % (attempt_count, trigger["user_id"], window_minutes, threshold)
        ),
        "original_event": {
            "derived": True,
            "derived_from": trigger["event_id"],
            "attempt_count": attempt_count,
            "window_minutes": window_minutes,
            "threshold": threshold,
        },
        "source": "detector",
    }
    return derived
