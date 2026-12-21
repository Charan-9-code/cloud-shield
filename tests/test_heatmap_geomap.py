import io
import os
import shutil

import pytest
from moto import mock_aws

from backend.app import create_app
from backend.services.ip_geolocation_service import resolve_ip_location
from backend.utils.security import hash_password
from tests.conftest import AuthedClient


@pytest.fixture
def hm_csv_app(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    sample_src = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "sample_logs.csv")
    shutil.copy(sample_src, data_dir / "sample_logs.csv")

    indian_csv = data_dir / "indian_logs.csv"
    indian_csv.write_text(
        "event_id,user_id,timestamp,event_type,ip_address,severity,description\n"
        "HM101,priya.nair,2026-12-21T14:15:00+05:30,LOGIN_SUCCESS,10.0.1.25,LOW,Morning login\n"
        "HM102,rohan.verma,2026-12-21T08:45:00Z,UNAUTHORIZED_ACCESS,203.0.113.50,CRITICAL,Restricted access\n"
        "HM103,priya.nair,2026-12-20T22:00:00Z,LOGIN_FAILED,192.168.10.5,MEDIUM,Failed password\n",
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
def hm_auth(hm_csv_app):
    client = hm_csv_app.test_client()
    res = client.post("/api/auth/login", json={"username": "admin", "password": "ChangeMe123!"})
    assert res.status_code == 200
    return AuthedClient(client, res.get_json()["csrf_token"])


def test_heatmap_utc_aggregation_filters_and_cell_events(hm_auth):
    assert hm_auth.get("/heatmap").status_code == 200

    res = hm_auth.get("/api/analytics/heatmap").get_json()
    assert len(res["grid"]) == 7
    assert len(res["grid"][0]) == 24
    s = res["summary"]
    assert s["total_events"] == s["normal_events"] + s["suspicious_events"]
    assert s["total_events"] >= 123

    # 2026-12-21 is Monday (day=0); 14:15+05:30 normalizes to 08:45 UTC (hour=8)
    cell_res = hm_auth.get("/api/analytics/heatmap?user_id=priya.nair&day=0&hour=8").get_json()
    assert cell_res["cell_events_total"] == 1
    assert cell_res["cell_events"][0]["event_id"] == "HM101"
    assert cell_res["cell_events"][0]["timestamp"] == "2026-12-21T08:45:00Z"

    crit = hm_auth.get("/api/analytics/heatmap?severity=CRITICAL&user_id=rohan.verma").get_json()
    assert crit["summary"]["suspicious_events"] == 1
    assert crit["summary"]["normal_events"] == 0


def test_geo_map_simulated_indian_locations_and_private_ips(hm_auth):
    assert hm_auth.get("/geo-map").status_code == 200

    res = hm_auth.get("/api/analytics/geo-map").get_json()
    assert res["summary"]["mapped_events"] >= 123
    assert res["summary"]["simulated_events"] == res["summary"]["mapped_events"]
    assert res["summary"]["geolite2_events"] == 0

    indian_cities = {"Hyderabad", "Mumbai", "Bengaluru", "Chennai", "Delhi"}
    for marker in res["markers"]:
        assert marker["is_simulated"] is True
        assert marker["location_source"] == "SIMULATED"
        assert marker["city"] in indian_cities
        assert "Simulated" in marker["label"]


def test_geo_invalid_and_public_ip_without_geolite2():
    invalid = resolve_ip_location("not-an-ip")
    assert invalid["location_source"] == "INVALID"
    assert invalid["latitude"] is None

    pub = resolve_ip_location("8.8.8.8", geolite2_db_path="")
    assert pub["location_source"] == "GEOLITE2_UNAVAILABLE"
    assert pub["is_simulated"] is False


def test_heatmap_and_geomap_work_in_dynamodb_mode():
    os.environ["SECRET_KEY"] = "test-secret-key-for-cc0502"
    os.environ["DATA_SOURCE"] = "dynamodb"
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_SESSION_TOKEN"] = "testing"
    os.environ["AWS_REGION"] = "ap-south-1"
    os.environ["DYNAMODB_TABLE"] = "SecurityEvents"
    os.environ["DYNAMODB_ENDPOINT_URL"] = ""
    os.environ["CC0502_ALLOW_CREATE_TABLE"] = "true"
    os.environ["ADMIN_USERNAME"] = "admin"
    os.environ["ADMIN_PASSWORD_HASH"] = hash_password("ChangeMe123!")

    with mock_aws():
        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()
        login = client.post("/api/auth/login", json={"username": "admin", "password": "ChangeMe123!"})
        authed = AuthedClient(client, login.get_json()["csrf_token"])

        csv_bytes = (
            "event_id,user_id,timestamp,event_type,ip_address,severity,description\n"
            "DY101,ananya.rao,2026-12-21T10:00:00Z,UNAUTHORIZED_ACCESS,10.0.0.5,CRITICAL,Denied\n"
        ).encode("utf-8")
        up = authed.post(
            "/api/logs/upload",
            data={"file": (io.BytesIO(csv_bytes), "dy.csv")},
            content_type="multipart/form-data",
        )
        assert up.status_code == 200

        hm = authed.get("/api/analytics/heatmap").get_json()
        assert hm["summary"]["total_events"] == 1
        assert hm["summary"]["suspicious_events"] == 1

        geo = authed.get("/api/analytics/geo-map").get_json()
        assert geo["summary"]["mapped_events"] == 1
        assert geo["markers"][0]["is_simulated"] is True

        # Verify DynamoDB IP geo cache put/get works without scans
        db = app.extensions["db"]
        db.put_ip_geo(
            "1.1.1.1",
            {
                "city": "Mumbai",
                "country": "India",
                "latitude": 19.076,
                "longitude": 72.8777,
                "location_source": "GEOLITE2_APPROXIMATE",
                "is_simulated": False,
                "label": "Mumbai, India (Approximate GeoLite2 IP Location)",
            },
        )
        cached = db.get_ip_geo("1.1.1.1")
        assert cached["city"] == "Mumbai"
