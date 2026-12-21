import os
import shutil
from datetime import datetime, timedelta, timezone

import pytest

from backend.app import create_app
from backend.services.pdf_report_service import fetch_report_data, parse_report_filters
from backend.utils.security import hash_password
from tests.conftest import AuthedClient


@pytest.fixture
def report_app(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    sample_src = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "sample_logs.csv")
    shutil.copy(sample_src, data_dir / "sample_logs.csv")

    now = datetime.now(timezone.utc)
    recent_ts = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    week_ts = (now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    extra_csv = data_dir / "recent_logs.csv"
    extra_csv.write_text(
        "event_id,user_id,timestamp,event_type,ip_address,severity,description\n"
        f"EVTREC1,alice,{recent_ts},LOGIN_FAILED,10.0.0.8,MEDIUM,Recent failed login\n"
        f"EVTWK1,bob,{week_ts},UNAUTHORIZED_ACCESS,203.0.113.50,CRITICAL,Recent unauthorized access\n",
        encoding="utf-8",
    )

    os.environ["SECRET_KEY"] = "test-secret-key-for-cc0502"
    os.environ["DATA_SOURCE"] = "csv"
    os.environ["CSV_DATA_DIR"] = str(data_dir)
    os.environ["DYNAMODB_ENDPOINT_URL"] = ""
    os.environ["USE_SNS"] = "false"
    os.environ["SNS_TOPIC_ARN"] = ""
    os.environ["ADMIN_USERNAME"] = "admin"
    os.environ["ADMIN_PASSWORD_HASH"] = hash_password("ChangeMe123!")

    application = create_app()
    application.config["TESTING"] = True
    yield application


@pytest.fixture
def report_auth(report_app):
    client = report_app.test_client()
    res = client.post("/api/auth/login", json={"username": "admin", "password": "ChangeMe123!"})
    assert res.status_code == 200
    return AuthedClient(client, res.get_json()["csrf_token"])


def test_report_page_and_full_multipage_pdf_download(report_auth):
    page = report_auth.get("/reports")
    assert page.status_code == 200

    res = report_auth.post("/api/reports/generate", json={"period": "all"})
    assert res.status_code == 200
    assert res.mimetype == "application/pdf"
    assert "attachment;" in res.headers.get("Content-Disposition", "")
    assert "CC0502_Security_Report_" in res.headers.get("Content-Disposition", "")
    assert res.data.startswith(b"%PDF-")
    assert b"%%EOF" in res.data
    assert len(res.data) > 5000


def test_report_periods_24h_7d_30d_and_custom(report_auth):
    for period in ("24h", "7d", "30d"):
        res = report_auth.post("/api/reports/generate", json={"period": period})
        assert res.status_code == 200
        assert res.data.startswith(b"%PDF-")

    custom = report_auth.post(
        "/api/reports/generate",
        json={"period": "custom", "start": "2026-12-16", "end": "2026-12-21"},
    )
    assert custom.status_code == 200
    assert custom.data.startswith(b"%PDF-")


def test_report_user_and_severity_filters(report_auth):
    for payload in (
        {"period": "all", "user_id": "alice"},
        {"period": "all", "severity": "HIGH"},
        {"period": "all", "severity": "CRITICAL"},
    ):
        res = report_auth.post("/api/reports/generate", json=payload)
        assert res.status_code == 200
        assert res.data.startswith(b"%PDF-")


def test_report_statistics_and_ordering_match_csv(report_app):
    db = report_app.extensions["db"]
    filters = parse_report_filters({"period": "all"})
    data = fetch_report_data(db, filters)
    stats = data["stats"]
    dashboard_stats = db.dashboard()

    assert stats["total_events"] == dashboard_stats["total_events"]
    assert stats["login_success"] == dashboard_stats["login_success"]
    assert stats["login_failed"] == dashboard_stats["login_failed"]
    assert stats["high"] == dashboard_stats["high"]
    assert stats["critical"] == dashboard_stats["critical"]

    stamps = [e["timestamp"] for e in data["events"]]
    assert stamps == sorted(stamps, reverse=True)


def test_report_empty_range_and_invalid_dates(report_auth):
    empty = report_auth.post(
        "/api/reports/generate",
        json={"period": "custom", "start": "2020-01-01", "end": "2020-01-02"},
    )
    assert empty.status_code == 404
    assert "No security events matched" in empty.get_json()["error"]

    bad_range = report_auth.post(
        "/api/reports/generate",
        json={"period": "custom", "start": "2026-12-21", "end": "2026-12-01"},
    )
    assert bad_range.status_code == 400
