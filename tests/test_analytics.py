import os
import shutil

import pytest

from backend.app import create_app
from backend.services.risk_scoring_service import classify_risk, score_incident
from backend.utils.security import hash_password
from tests.conftest import AuthedClient


@pytest.fixture
def analytics_app(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    sample_src = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "sample_logs.csv")
    shutil.copy(sample_src, data_dir / "sample_logs.csv")

    # Add an Indian-named user with a correlated multi-stage chain and off-hours/rare IP activity
    chain_csv = data_dir / "indian_users.csv"
    chain_csv.write_text(
        "event_id,user_id,timestamp,event_type,ip_address,severity,description\n"
        "IND101,arjun.sharma,2026-12-20T09:00:00Z,LOGIN_SUCCESS,10.10.1.5,LOW,Routine morning login\n"
        "IND102,arjun.sharma,2026-12-20T09:30:00Z,LOGIN_SUCCESS,10.10.1.5,LOW,Routine morning login\n"
        "IND103,arjun.sharma,2026-12-20T10:00:00Z,LOGIN_SUCCESS,10.10.1.5,LOW,Routine morning login\n"
        "IND104,arjun.sharma,2026-12-20T10:30:00Z,LOGIN_SUCCESS,10.10.1.5,LOW,Routine morning login\n"
        "IND105,arjun.sharma,2026-12-21T02:00:00Z,LOGIN_FAILED,198.51.100.99,MEDIUM,Failed login from new IP\n"
        "IND106,arjun.sharma,2026-12-21T02:02:00Z,LOGIN_FAILED,198.51.100.99,MEDIUM,Failed login from new IP\n"
        "IND107,arjun.sharma,2026-12-21T02:04:00Z,LOGIN_SUCCESS,198.51.100.99,LOW,Successful login after failures\n"
        "IND108,arjun.sharma,2026-12-21T02:06:00Z,UNAUTHORIZED_ACCESS,198.51.100.99,CRITICAL,Unauthorized payroll file access\n",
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
def analytics_auth(analytics_app):
    client = analytics_app.test_client()
    res = client.post("/api/auth/login", json={"username": "admin", "password": "ChangeMe123!"})
    assert res.status_code == 200
    return AuthedClient(client, res.get_json()["csrf_token"])


def test_dashboard_includes_new_kpis_in_csv_mode(analytics_auth):
    stats = analytics_auth.get("/api/dashboard/stats").get_json()
    assert stats["total_incidents"] >= 1
    assert stats["high_risk_incidents"] >= 1
    assert stats["suspicious_users"] >= 1
    assert stats["ml_anomalies"] >= 1


def test_incident_correlation_and_timeline(analytics_auth):
    assert analytics_auth.get("/incidents").status_code == 200

    res = analytics_auth.get("/api/incidents?user_id=arjun.sharma").get_json()
    assert res["total"] >= 1
    inc = res["items"][0]
    assert inc["pattern"] == "MULTI_STAGE_COMPROMISE_CHAIN"
    assert inc["severity"] == "CRITICAL"
    assert 80 <= inc["risk_score"] <= 100
    assert inc["risk_level"] == "Critical Risk"

    stamps = [e["timestamp"] for e in inc["events"]]
    assert stamps == sorted(stamps)

    detail = analytics_auth.get("/api/incidents/" + inc["incident_id"])
    assert detail.status_code == 200
    assert detail.get_json()["incident_id"] == inc["incident_id"]


def test_user_behavior_analytics_and_deviations(analytics_auth):
    assert analytics_auth.get("/behavior").status_code == 200

    res = analytics_auth.get("/api/behavior/users?q=arjun").get_json()
    assert res["total"] == 1
    profile = res["items"][0]
    assert profile["user_id"] == "arjun.sharma"
    assert profile["login_success"] == 5
    assert profile["login_failed"] == 2
    assert profile["is_suspicious"] is True
    assert profile["deviations"]
    assert 0 <= profile["risk_score"] <= 100


def test_ml_predictions_and_explanations(analytics_auth):
    assert analytics_auth.get("/ml").status_code == 200

    res = analytics_auth.get("/api/ml/predictions?prediction=SUSPICIOUS&user_id=arjun.sharma").get_json()
    assert res["total"] >= 1
    assert res["feature_importances"]
    pred = res["items"][0]
    assert pred["ml_prediction"] == "SUSPICIOUS"
    assert 50.0 <= pred["ml_confidence"] <= 100.0
    assert pred["ground_truth_severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert pred["explanations"]
    assert 0 <= pred["risk_score"] <= 100


def test_risk_scoring_bands_and_no_double_counting():
    assert classify_risk(0) == "Low Risk"
    assert classify_risk(29) == "Low Risk"
    assert classify_risk(30) == "Medium Risk"
    assert classify_risk(59) == "Medium Risk"
    assert classify_risk(60) == "High Risk"
    assert classify_risk(79) == "High Risk"
    assert classify_risk(80) == "Critical Risk"
    assert classify_risk(100) == "Critical Risk"

    inc = {"pattern": "REPEATED_FAILED_LOGINS", "severity": "HIGH", "event_ids": ["E1", "E2", "E3", "E4", "E5"]}
    scores = {"E1": 30, "E2": 30, "E3": 30, "E4": 30, "E5": 65}
    total_score, band = score_incident(inc, scores)
    assert total_score == 73
    assert band == "High Risk"
