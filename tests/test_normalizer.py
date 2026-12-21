from backend.services.normalizer import normalize_record


def test_aliases_and_timezone_are_normalized():
    event, error = normalize_record(
        {
            "event_id": "EVT9",
            "user_id": "John",
            "timestamp": "2026-12-21T15:00:00+05:30",
            "event_type": "Login Failure",
            "ip_address": "192.168.001.010".replace("001", "1").replace("010", "10"),
            "description": "Incorrect password entered",
        }
    )
    assert error is None
    assert event["user_id"] == "john"
    assert event["event_type"] == "LOGIN_FAILED"
    assert event["timestamp"] == "2026-12-21T09:30:00Z"
    assert event["original_event"]["user_id"] == "John"


def test_invalid_ip_and_timestamp_are_reported():
    event, error = normalize_record(
        {
            "event_id": "EVT10",
            "user_id": "john",
            "timestamp": "not-a-date",
            "event_type": "LOGIN_SUCCESS",
            "ip_address": "999.1.1.1",
            "description": "User signed in",
        }
    )
    assert event is None
    assert "timestamp" in error
    assert "ip_address" in error
