"""Log upload and sample-file routes."""

from pathlib import Path

from flask import Blueprint, current_app, jsonify, request, send_file
from werkzeug.utils import secure_filename

from backend.errors import AppError
from backend.services.csv_service import CsvService
from backend.services.log_parser import parse_upload
from backend.services.pipeline import ingest_records

log_bp = Blueprint("logs", __name__)

ROOT_DIR = Path(__file__).resolve().parents[2]
SAMPLE_FILES = {
    "csv": ROOT_DIR / "data" / "sample_logs.csv",
    "json": ROOT_DIR / "data" / "sample_logs.json",
}


@log_bp.post("/api/logs/upload")
def upload_logs():
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        raise AppError("Choose a CSV or JSON file to upload.")

    filename = secure_filename(upload.filename)
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension not in {"csv", "json"}:
        raise AppError("Only .csv and .json files are accepted.")

    settings = current_app.extensions["settings"]
    content = upload.read(settings.max_upload_bytes + 1)
    if len(content) > settings.max_upload_bytes:
        raise AppError("The file is larger than the configured upload limit.")

    parsed = parse_upload(content, extension, settings.max_records)
    db = current_app.extensions["db"]
    replace_mode = str(request.form.get("replace", "")).strip().lower() == "true"
    if replace_mode and isinstance(db, CsvService):
        db.reset_dataset(mode="replace")

    report = ingest_records(
        parsed["records"],
        source="upload-%s" % extension,
        db=db,
        sns=current_app.extensions["sns"],
        settings=settings,
        initial_errors=parsed["errors"],
    )
    return jsonify(report)


@log_bp.post("/api/logs/reset")
def reset_logs():
    db = current_app.extensions["db"]
    if not isinstance(db, CsvService):
        raise AppError("Dataset reset is only available in CSV mode.", 400)
    db.reset_dataset(mode="sample")
    summary = db.status_summary()
    return jsonify({"status": "ok", "loaded_events": summary["loaded_events"]})


@log_bp.get("/api/logs/sample.<extension>")
def download_sample(extension):
    path = SAMPLE_FILES.get(extension)
    if path is None or not path.is_file():
        raise AppError("The sample file is not available. Generate it first.", 404)
    mime = "text/csv" if extension == "csv" else "application/json"
    return send_file(path, mimetype=mime, as_attachment=True, download_name=path.name)
