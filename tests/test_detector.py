from backend.services.event_detector import (
    apply_rules,
    build_multiple_failed_event,
    burst_is_triggered,
)


def _event(**overrides):
    base = {
        "event_id": "EVT1",
        "user_id": "alice",
        "timestamp": "2026-12-18T14:00:00Z",
        "event_type": "LOGIN_SUCCESS",
        "ip_address": "10.0.0.8",
        "description": "User signed in",
    }
    base.update(overrides)
    return base


def test_base_severities():
    assert apply_rules(_event(event_type="LOGIN_SUCCESS"), [])["severity"] == "LOW"
    assert apply_rules(_event(event_type="LOGIN_FAILED"), [])["severity"] == "MEDIUM"
    assert apply_rules(_event(event_type="PASSWORD_CHANGED"), [])["severity"] == "LOW"
    assert apply_rules(_event(event_type="UNAUTHORIZED_ACCESS"), [])["severity"] == "CRITICAL"
    assert apply_rules(_event(event_type="SUSPICIOUS_IP_ACTIVITY"), [])["severity"] == "HIGH"
    assert apply_rules(_event(event_type="MULTIPLE_FAILED_LOGINS"), [])["severity"] == "HIGH"


def test_suspicious_ip_raises_severity_but_not_above_critical():
    watched = apply_rules(_event(ip_address="203.0.113.50"), ["203.0.113.50"])
    assert watched["severity"] == "HIGH"
    assert "Rule 6" in watched["detection_reason"]

    critical = apply_rules(
        _event(event_type="UNAUTHORIZED_ACCESS", ip_address="203.0.113.50"),
        ["203.0.113.50"],
    )
    assert critical["severity"] == "CRITICAL"


def test_burst_threshold_and_derived_event():
    assert burst_is_triggered(4, False, 5) is False
    assert burst_is_triggered(5, False, 5) is True
    assert burst_is_triggered(6, True, 5) is False
    derived = build_multiple_failed_event(_event(event_type="LOGIN_FAILED"), 5, 5, 10)
    assert derived["event_type"] == "MULTIPLE_FAILED_LOGINS"
    assert derived["user_id"] == "alice"
