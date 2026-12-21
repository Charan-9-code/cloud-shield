import os
import shutil

import pytest

from backend.app import create_app
from backend.utils.security import hash_password
from scripts.security_event_generator import (
    acquire_lock,
    append_event_to_csv,
    build_simulated_event,
    release_lock,
)
from tests.conftest import AuthedClient


def test_generator_event_structure_and_consistent_ip_city():
    ev = build_simulated_event()
    for key in ("event_id", "user_id", "timestamp", "event_type", "ip_address", "severity", "status", "city", "country", "description"):
        assert ev[key]
    assert "[Simulated" in ev["description"]
    assert ev["city"] in {"Hyderabad", "Mumbai", "Bengaluru", "Chennai", "Delhi"}


def test_generator_lock_prevents_concurrent_runs(tmp_path):
    lock_file = tmp_path / ".generator.lock"
    acquire_lock(lock_file)
    try:
        with pytest.raises(RuntimeError):
            # Simulate a different live PID in the lockfile
            lock_file.write_text(str(os.getpid()), encoding="utf-8")
            # Same PID is allowed; test a separate PID by checking current parent PID
            ppid = os.getppid()
            if ppid > 0 and ppid != os.getpid():
                lock_file.write_text(str(ppid), encoding="utf-8")
                acquire_lock(lock_file)
            else:
                raise RuntimeError("Parent PID unavailable")
    finally:
        lock_file.write_text(str(os.getpid()), encoding="utf-8")
        release_lock(lock_file)
    assert not lock_file.exists()


def test_generator_append_updates_dashboard_heatmap_and_geomap(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    sample_src = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "sample_logs.csv")
    shutil.copy(sample_src, data_dir / "sample_logs.csv")

    os.environ["SECRET_KEY"] = "test-secret-key-for-cc0502"
    os.environ["DATA_SOURCE"] = "csv"
    os.environ["CSV_DATA_DIR"] = str(data_dir)
    os.environ["ADMIN_USERNAME"] = "admin"
    os.environ["ADMIN_PASSWORD_HASH"] = hash_password("ChangeMe123!")

    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()
    login = client.post("/api/auth/login", json={"username": "admin", "password": "ChangeMe123!"})
    authed = AuthedClient(client, login.get_json()["csrf_token"])

    dash_html = authed.get("/dashboard").data.decode("utf-8")
    assert "liveIndicator" in dash_html
    assert "lastUpdated" in dash_html
    assert "toggleLiveButton" in dash_html

    before = authed.get("/api/dashboard/stats").get_json()
    ev = build_simulated_event()
    append_event_to_csv(data_dir, ev)

    after = authed.get("/api/dashboard/stats").get_json()
    assert after["total_events"] == before["total_events"] + 1
    assert "suspicious_activity" in after
    assert "generated_at" in after

    hm = authed.get("/api/analytics/heatmap").get_json()
    assert hm["summary"]["total_events"] == after["total_events"]

    geo = authed.get("/api/analytics/geo-map").get_json()
    assert geo["summary"]["mapped_events"] == after["total_events"]
