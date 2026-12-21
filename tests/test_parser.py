import pytest

from backend.errors import AppError
from backend.services.log_parser import parse_upload


CSV = """event_id,user_id,timestamp,event_type,ip_address,severity,description
EVT1,john,2026-12-21T09:30:00Z,LOGIN_SUCCESS,192.168.1.10,LOW,User signed in
""".encode("utf-8")


def test_parse_csv_maps_headers():
    parsed = parse_upload(CSV, "csv", 100)
    assert parsed["errors"] == []
    assert parsed["records"][0]["record"] == 2
    assert parsed["records"][0]["data"]["user_id"] == "john"


def test_parse_json_events_object():
    content = b'{"events":[{"event_id":"EVT2","user":"alice","timestamp":"2026-12-21T09:30:00Z","event":"Failed Login","ip":"10.0.0.8","description":"Incorrect password entered"}]}'
    parsed = parse_upload(content, "json", 100)
    assert parsed["records"][0]["data"]["event_type"] == "Failed Login"
    assert parsed["records"][0]["data"]["user_id"] == "alice"


def test_reject_non_utf8_and_bad_extension():
    with pytest.raises(AppError):
        parse_upload(b"\xff", "csv", 100)
    with pytest.raises(AppError):
        parse_upload(b"{}", "txt", 100)


def test_csv_missing_header():
    with pytest.raises(AppError) as caught:
        parse_upload(b"name,note\nalice,hello\n", "csv", 100)
    assert "missing" in caught.value.message
