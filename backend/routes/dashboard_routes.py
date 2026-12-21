"""Dashboard statistics and synthetic-data generation."""

from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.errors import AppError
from backend.services.analytics_service import get_analytics_snapshot
from backend.services.pipeline import ingest_records
from backend.services.synthetic_data import generate_raw_events

dashboard_bp = Blueprint("dashboard", __name__)


def _generator_running(settings):
    lock_path = Path(settings.csv_data_dir) / ".generator.lock"
    if not lock_path.is_file():
        return False
    try:
        import os

        pid = int(lock_path.read_text(encoding="utf-8").strip())
        os.kill(pid, 0)
        return True
    except (ValueError, OSError):
        return False


@dashboard_bp.get("/api/dashboard/stats")
def stats():
    db = current_app.extensions["db"]
    settings = current_app.extensions["settings"]
    data = db.dashboard()
    snapshot = get_analytics_snapshot(db, settings)
    data.update(snapshot["kpis"])
    by_type = data.get("by_type", {})
    data["suspicious_activity"] = (
        int(by_type.get("UNAUTHORIZED_ACCESS", 0))
        + int(by_type.get("SUSPICIOUS_IP_ACTIVITY", 0))
        + int(by_type.get("MULTIPLE_FAILED_LOGINS", 0))
    )
    data["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    data["generator_running"] = _generator_running(settings)
    return jsonify(data)


@dashboard_bp.post("/api/synthetic/generate")
def generate_synthetic():
    payload = request.get_json(silent=True) or {}
    try:
        count = int(payload.get("count", 100))
        seed = int(payload.get("seed", 42))
    except (TypeError, ValueError) as exc:
        raise AppError("Count and seed must be whole numbers.") from exc
    if count < 1 or count > 500:
        raise AppError("Count must be between 1 and 500.")
    if seed < 0 or seed > 2000000000:
        raise AppError("Seed must be between 0 and 2000000000.")

    raw_events = generate_raw_events(count=count, seed=seed)
    records = [
        {"record": index, "data": event}
        for index, event in enumerate(raw_events, start=1)
    ]
    settings = current_app.extensions["settings"]
    report = ingest_records(
        records,
        source="synthetic",
        db=current_app.extensions["db"],
        sns=current_app.extensions["sns"],
        settings=settings,
    )
    report["seed"] = seed
    report["requested"] = count
    return jsonify(report)


@dashboard_bp.get("/api/health")
def health():
    settings = current_app.extensions["settings"]
    db = current_app.extensions["db"]
    if settings.data_source == "csv":
        summary = db.status_summary()
        return jsonify(
            {
                "status": "ok" if summary["ok"] else "degraded",
                "service": "cc0502",
                "data_source": "csv",
                "database_mode": "csv",
                "dynamodb": "disabled",
                "loaded_events": summary["loaded_events"],
                "data_error": summary["error"],
                "sns": "enabled" if settings.sns_enabled else "disabled",
                "table": settings.dynamodb_table,
                "region": settings.aws_region,
            }
        )
    database_ok = db.health()
    return jsonify(
        {
            "status": "ok" if database_ok else "degraded",
            "service": "cc0502",
            "data_source": "dynamodb",
            "database_mode": settings.database_mode,
            "dynamodb": "ok" if database_ok else "unavailable",
            "sns": "enabled" if settings.sns_enabled else "disabled",
            "table": settings.dynamodb_table,
            "region": settings.aws_region,
        }
    )
