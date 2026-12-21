import io
import os
import shutil

import pytest

from backend.app import create_app
from backend.services.synthetic_data import generate_raw_events
from backend.utils.security import hash_password
from tests.conftest import AuthedClient


@pytest.fixture
def csv_app(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    sample_src = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "sample_logs.csv")
    shutil.copy(sample_src, data_dir / "sample_logs.csv")

    os.environ["SECRET_KEY"] = "test-secret-key-for-cc0502"
    os.environ["DATA_SOURCE"] = "csv"
    os.environ["CSV_DATA_DIR"] = str(data_dir)
    os.environ["DYNAMODB_ENDPOINT_URL"] = ""
    os.environ["USE_SNS"] = "false"
    os.environ["SNS_TOPIC_ARN"] = ""
    os.environ["ADMIN_USERNAME"] = "admin"
    os.environ["ADMIN_PASSWORD_HASH"] = hash_password("ChangeMe123!")
    os.environ["FAILED_LOGIN_THRESHOLD"] = "5"
    os.environ["FAILED_LOGIN_WINDOW_MINUTES"] = "10"
    os.environ["SUSPICIOUS_IPS"] = "203.0.113.50,198.51.100.23,192.0.2.77"

    application = create_app()
    application.config["TESTING"] = True
    yield application


@pytest.fixture
def csv_auth(csv_app):
    client = csv_app.test_client()
    response = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "ChangeMe123!"},
    )
    assert response.status_code == 200
    return AuthedClient(client, response.get_json()["csrf_token"])


def test_csv_health_and_dashboard_without_dynamodb(csv_auth):
    health = csv_auth.get("/api/health").get_json()
    assert health["status"] == "ok"
    assert health["data_source"] == "csv"
    assert health["dynamodb"] == "disabled"
    assert health["loaded_events"] >= 120
    assert health["sns"] == "disabled"

    stats = csv_auth.get("/api/dashboard/stats").get_json()
    assert stats["total_events"] >= 120
    assert stats["login_success"] > 0
    assert stats["login_failed"] > 0
    assert stats["high"] > 0
    assert stats["critical"] > 0
    assert stats["total_alerts"] == len(stats["recent_alerts"]) or stats["total_alerts"] >= len(stats["recent_alerts"])
    assert len(stats["recent_events"]) == 10
    assert len(stats["over_time"]) >= 1
    assert stats["recent_alerts"][0]["notification_status"] == "DISABLED"


def test_csv_timeline_filters_and_user_search(csv_auth):
    timeline = csv_auth.get("/api/events?order=asc").get_json()
    stamps = [item["timestamp"] for item in timeline["items"]]
    assert stamps == sorted(stamps)

    alice = csv_auth.get("/api/events/alice?order=asc").get_json()
    assert all(item["user_id"] == "alice" for item in alice["items"])
    assert any(item["event_type"] == "MULTIPLE_FAILED_LOGINS" for item in alice["items"])

    critical = csv_auth.get("/api/events?severity=CRITICAL").get_json()
    assert critical["items"]
    assert all(item["severity"] == "CRITICAL" for item in critical["items"])

    alerts = csv_auth.get("/api/alerts?severity=HIGH").get_json()
    assert alerts["items"]
    assert all(item["severity"] == "HIGH" for item in alerts["items"])


def test_csv_upload_persists_and_prevents_duplicates(csv_auth, tmp_path):
    csv_body = (
        "event_id,user_id,timestamp,event_type,ip_address,severity,description\n"
        "EVT9001,zoe,2026-12-21T10:00:00Z,UNAUTHORIZED_ACCESS,198.51.100.10,LOW,Restricted panel access\n"
        "EVT9002,zoe,bad-ts,LOGIN_SUCCESS,192.168.1.5,LOW,Bad timestamp\n"
    ).encode("utf-8")

    res = csv_auth.post(
        "/api/logs/upload",
        data={"file": (io.BytesIO(csv_body), "extra.csv")},
        content_type="multipart/form-data",
    )
    assert res.status_code == 200
    report = res.get_json()
    assert report["stored"] == 1
    assert report["invalid"] == 1
    assert report["duplicates"] == 0

    dup = csv_auth.post(
        "/api/logs/upload",
        data={"file": (io.BytesIO(csv_body), "extra.csv")},
        content_type="multipart/form-data",
    )
    assert dup.get_json()["stored"] == 0
    assert dup.get_json()["duplicates"] == 1

    # Restart app pointing to the same CSV_DATA_DIR and confirm persistence
    restarted = create_app()
    restarted.config["TESTING"] = True
    detail = restarted.extensions["db"].get_event("zoe", "EVT9001")
    assert detail is not None
    assert detail["severity"] == "CRITICAL"


def test_missing_csv_reports_clear_error(tmp_path):
    empty_dir = tmp_path / "empty_data"
    empty_dir.mkdir()
    os.environ["SECRET_KEY"] = "test-secret-key-for-cc0502"
    os.environ["DATA_SOURCE"] = "csv"
    os.environ["CSV_DATA_DIR"] = str(empty_dir)
    os.environ["ADMIN_USERNAME"] = "admin"
    os.environ["ADMIN_PASSWORD_HASH"] = hash_password("ChangeMe123!")

    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()
    login = client.post("/api/auth/login", json={"username": "admin", "password": "ChangeMe123!"})
    authed = AuthedClient(client, login.get_json()["csrf_token"])

    health = authed.get("/api/health").get_json()
    assert health["status"] == "degraded"
    assert "No CSV data files" in health["data_error"]

    stats_res = authed.get("/api/dashboard/stats")
    assert stats_res.status_code == 503
    assert "No CSV data files" in stats_res.get_json()["error"]


def test_csv_replace_dataset_and_reset_updates_dashboard(csv_auth):
    new_csv = (
        "event_id,user_id,timestamp,event_type,ip_address,severity,description\n"
        "REP1,kavya.menon,2026-12-21T11:00:00Z,LOGIN_SUCCESS,10.0.0.12,LOW,Signed in\n"
        "REP2,kavya.menon,2026-12-21T11:05:00Z,UNAUTHORIZED_ACCESS,10.0.0.12,CRITICAL,Denied\n"
    ).encode("utf-8")

    res = csv_auth.post(
        "/api/logs/upload",
        data={"file": (io.BytesIO(new_csv), "custom.csv"), "replace": "true"},
        content_type="multipart/form-data",
    )
    assert res.status_code == 200
    assert res.get_json()["stored"] == 2

    stats = csv_auth.get("/api/dashboard/stats").get_json()
    assert stats["total_events"] == 2
    assert stats["login_success"] == 1
    assert stats["critical"] == 1
    assert stats["recent_events"][0]["user_id"] == "kavya.menon"

    reset = csv_auth.post("/api/logs/reset")
    assert reset.status_code == 200
    restored_stats = csv_auth.get("/api/dashboard/stats").get_json()
    assert restored_stats["total_events"] >= 120
