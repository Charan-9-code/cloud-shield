import io


def _csv(rows):
    header = "event_id,user_id,timestamp,event_type,ip_address,severity,description\n"
    return io.BytesIO((header + "\n".join(rows) + "\n").encode("utf-8"))


def _upload(auth, rows, name="logs.csv"):
    return auth.post(
        "/api/logs/upload",
        data={"file": (_csv(rows), name)},
        content_type="multipart/form-data",
    )


def test_login_and_health(client):
    rejected = client.get("/api/dashboard/stats")
    assert rejected.status_code == 401
    bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert bad.status_code == 401
    health = client.get("/api/health")
    body = health.get_json()
    assert body["service"] == "cc0502"
    assert body["dynamodb"] == "ok"
    assert body["sns"] == "disabled"


def test_upload_detects_burst_across_batches_and_blocks_duplicates(auth):
    first = _upload(
        auth,
        [
            "EVT2001,alice,2026-12-18T14:00:00Z,Failed Login,10.0.0.8,LOW,Incorrect password entered",
            "EVT2002,alice,2026-12-18T14:01:00Z,Login Failure,10.0.0.8,LOW,Incorrect password entered",
            "EVT2003,alice,2026-12-18T14:02:00Z,LOGIN_FAILED,10.0.0.8,LOW,Incorrect password entered",
        ],
    )
    assert first.status_code == 200
    assert first.get_json()["stored"] == 3
    assert first.get_json()["derived_events"] == 0

    second = _upload(
        auth,
        [
            "EVT2004,alice,2026-12-18T14:03:00Z,LOGIN_FAILED,10.0.0.8,LOW,Incorrect password entered",
            "EVT2005,alice,2026-12-18T14:04:00Z,LOGIN_FAILED,10.0.0.8,LOW,Incorrect password entered",
            "EVT2001,alice,2026-12-18T14:00:00Z,LOGIN_FAILED,10.0.0.8,LOW,Incorrect password entered",
        ],
    )
    report = second.get_json()
    assert report["stored"] == 2
    assert report["duplicates"] == 1
    assert report["derived_events"] == 1
    assert report["notifications"]["disabled"] >= 1
    assert report["notifications"]["sent"] == 0

    timeline = auth.get("/api/events/alice?order=asc").get_json()
    types = [item["event_type"] for item in timeline["items"]]
    stamps = [item["timestamp"] for item in timeline["items"]]
    assert stamps == sorted(stamps)
    assert types.count("LOGIN_FAILED") == 5
    assert "MULTIPLE_FAILED_LOGINS" in types

    high = auth.get("/api/events?severity=HIGH").get_json()
    assert any(item["event_type"] == "MULTIPLE_FAILED_LOGINS" for item in high["items"])
    alerts = auth.get("/api/alerts").get_json()
    assert alerts["items"]
    assert alerts["items"][0]["notification_status"] == "DISABLED"


def test_invalid_records_and_critical_event(auth):
    response = _upload(
        auth,
        [
            "EVT3001,bob,2026-12-19T02:14:00Z,UNAUTHORIZED_ACCESS,203.0.113.10,LOW,Access to a restricted admin page was denied",
            "EVT3002,bob,not-a-time,LOGIN_SUCCESS,192.168.1.10,LOW,User signed in",
            "EVT3003,bob,2026-12-19T03:00:00Z,LOGIN_SUCCESS,999.1.1.1,LOW,User signed in",
        ],
    )
    report = response.get_json()
    assert report["stored"] == 1
    assert report["invalid"] == 2
    detail = auth.get("/api/events/bob/EVT3001")
    assert detail.status_code == 200
    assert detail.get_json()["severity"] == "CRITICAL"
    assert "Rule 4" in detail.get_json()["detection_reason"]


def test_spaced_failures_do_not_trigger_burst(auth):
    response = _upload(
        auth,
        [
            "EVT4001,david,2026-12-16T10:00:00Z,LOGIN_FAILED,192.168.1.42,MEDIUM,Incorrect password entered",
            "EVT4002,david,2026-12-16T10:20:00Z,LOGIN_FAILED,192.168.1.42,MEDIUM,Incorrect password entered",
            "EVT4003,david,2026-12-16T10:40:00Z,LOGIN_FAILED,192.168.1.42,MEDIUM,Incorrect password entered",
            "EVT4004,david,2026-12-16T11:00:00Z,LOGIN_FAILED,192.168.1.42,MEDIUM,Incorrect password entered",
        ],
    )
    assert response.get_json()["derived_events"] == 0
    stats = auth.get("/api/dashboard/stats").get_json()
    assert stats["login_failed"] == 4
    assert stats["critical"] == 0


def test_suspicious_ip_and_synthetic_seed_are_repeatable(auth):
    response = _upload(
        auth,
        ["EVT5001,carol,2026-12-17T11:05:00Z,LOGIN_SUCCESS,203.0.113.50,LOW,User signed in from a new address"],
    )
    assert response.get_json()["alerts_created"] == 1
    event = auth.get("/api/events/carol/EVT5001").get_json()
    assert event["severity"] == "HIGH"

    generated = auth.post("/api/synthetic/generate", json={"count": 20, "seed": 42})
    assert generated.status_code == 200
    again = auth.post("/api/synthetic/generate", json={"count": 20, "seed": 42})
    assert again.get_json()["duplicates"] == 20
    assert again.get_json()["stored"] == 0
    assert again.get_json()["notifications"]["sent"] == 0


def test_sns_failure_does_not_stop_the_upload(app, auth):
    app.extensions["sns"].enabled = True

    def fail_publish(alert):
        return "FAILED"

    app.extensions["sns"].publish_alert = fail_publish
    response = _upload(
        auth,
        ["EVT6001,irene,2026-12-20T23:11:00Z,UNAUTHORIZED_ACCESS,192.0.2.10,LOW,Access to a restricted report was denied"],
    )
    report = response.get_json()
    assert response.status_code == 200
    assert report["stored"] == 1
    assert report["notifications"]["failed"] == 1
    assert report["notifications"]["sent"] == 0
