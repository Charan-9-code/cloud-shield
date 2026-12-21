"""Flask application for the CC0502 security log viewer.

The same process serves the HTML pages and the JSON API. Run it from the
project root with:

    python -m backend.app
"""

import logging
import secrets
from datetime import timedelta
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from flask import Flask, jsonify, redirect, render_template, request, session
from werkzeug.exceptions import HTTPException

from backend.config import load_settings
from backend.errors import AppError
from backend.routes.alert_routes import alert_bp
from backend.routes.analytics_routes import analytics_bp
from backend.routes.auth_routes import auth_bp
from backend.routes.dashboard_routes import dashboard_bp
from backend.routes.event_routes import event_bp
from backend.routes.log_routes import log_bp
from backend.routes.report_routes import report_bp
from backend.services.csv_service import CsvService
from backend.services.dynamodb_service import DynamoDBService, ensure_table
from backend.services.sns_service import SnsService
from backend.utils.security import KNOWN_SAMPLE_HASH

logger = logging.getLogger("cc0502")
ROOT_DIR = Path(__file__).resolve().parents[1]
OPEN_ENDPOINTS = {"/login", "/api/auth/login", "/api/health"}


def create_app(settings=None):
    """Build the Flask application and connect DynamoDB and SNS."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    settings = settings or load_settings()
    if (
        settings.database_mode == "aws-dynamodb"
        and settings.admin_password_hash == KNOWN_SAMPLE_HASH
    ):
        raise RuntimeError(
            "The sample administrator password cannot be used with Amazon DynamoDB. "
            "Run python scripts/hash_password.py and update ADMIN_PASSWORD_HASH."
        )

    app = Flask(
        __name__,
        template_folder=str(ROOT_DIR / "frontend" / "templates"),
        static_folder=str(ROOT_DIR / "frontend" / "static"),
    )
    app.config["SECRET_KEY"] = settings.secret_key
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = settings.cookie_secure
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
    app.config["MAX_CONTENT_LENGTH"] = settings.max_upload_bytes + 8192
    app.config["JSON_SORT_KEYS"] = False
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

    app.extensions["settings"] = settings
    if settings.data_source == "csv":
        app.extensions["db"] = CsvService(settings)
    else:
        app.extensions["db"] = DynamoDBService(settings)
    app.extensions["sns"] = SnsService(settings)
    _prepare_database(app, settings)

    app.register_blueprint(auth_bp)
    app.register_blueprint(log_bp)
    app.register_blueprint(event_bp)
    app.register_blueprint(alert_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(analytics_bp)
    _register_pages(app)
    _register_guards(app)
    _register_errors(app)
    return app


def _prepare_database(app, settings):
    if settings.data_source == "csv":
        summary = app.extensions["db"].status_summary()
        if summary["ok"]:
            logger.info("Using CSV data mode from %s (%d events)", settings.csv_data_dir, summary["loaded_events"])
        else:
            logger.warning("CSV data mode not ready: %s", summary["error"])
        return
    try:
        if settings.allow_create_table:
            ensure_table(settings, create_if_missing=True)
            logger.info(
                "Using %s table %s in %s",
                settings.database_mode,
                settings.dynamodb_table,
                settings.aws_region,
            )
        elif not app.extensions["db"].health():
            app.extensions["db_error"] = (
                "DynamoDB table %s is not available." % settings.dynamodb_table
            )
    except (ClientError, BotoCoreError, NoCredentialsError, RuntimeError, OSError) as exc:
        logger.error("DynamoDB is not ready: %s", exc)
        app.extensions["db_error"] = "DynamoDB is not available."


def _register_pages(app):
    @app.get("/")
    def home():
        if "user" not in session:
            return redirect("/login")
        return redirect("/dashboard")

    @app.get("/login")
    def login_page():
        if session.get("user"):
            return redirect("/dashboard")
        return render_template("login.html")

    @app.get("/dashboard")
    def dashboard_page():
        return render_template("dashboard.html", active="dashboard")

    @app.get("/upload")
    def upload_page():
        return render_template("upload.html", active="upload")

    @app.get("/timeline")
    def timeline_page():
        return render_template("timeline.html", active="timeline")

    @app.get("/alerts")
    def alerts_page():
        return render_template("alerts.html", active="alerts")

    @app.get("/reports")
    def reports_page():
        return render_template("reports.html", active="reports")

    @app.get("/incidents")
    def incidents_page():
        return render_template("incidents.html", active="incidents")

    @app.get("/behavior")
    def behavior_page():
        return render_template("behavior.html", active="behavior")

    @app.get("/ml")
    def ml_page():
        return render_template("ml.html", active="ml")

    @app.get("/heatmap")
    def heatmap_page():
        return render_template("heatmap.html", active="heatmap")

    @app.get("/geo-map")
    def geomap_page():
        return render_template("geomap.html", active="geomap")

    @app.get("/events/<user_id>/<event_id>")
    def event_page(user_id, event_id):
        return render_template(
            "event-details.html",
            active="timeline",
            user_id=user_id,
            event_id=event_id,
        )

    @app.context_processor
    def inject_template_values():
        if "user" in session and "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {
            "current_user": session.get("user", ""),
            "csrf_token": session.get("csrf_token", ""),
        }


def _register_guards(app):
    @app.before_request
    def require_login_and_csrf():
        if request.path.startswith("/static/"):
            return None
        if request.path not in OPEN_ENDPOINTS and "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect("/login")
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.path != "/api/auth/login":
            expected = session.get("csrf_token", "")
            supplied = request.headers.get("X-CSRF-Token", "")
            if not expected or not supplied or not secrets.compare_digest(supplied, expected):
                return jsonify(
                    {
                        "error": "The security token is missing or expired. Refresh the page and try again."
                    }
                ), 403
        if request.path.startswith("/api/") and request.path not in {"/api/health", "/api/auth/login", "/api/auth/logout", "/api/auth/me"}:
            if app.extensions.get("db_error") and request.method != "GET":
                return jsonify({"error": app.extensions["db_error"]}), 503
            if app.extensions.get("db_error") and request.path != "/api/health":
                return jsonify({"error": app.extensions["db_error"]}), 503
        return None


def _register_errors(app):
    @app.errorhandler(AppError)
    def handle_app_error(exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": exc.message}), exc.status_code
        return render_template("error.html", message=exc.message), exc.status_code

    @app.errorhandler(404)
    def handle_not_found(exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "The requested resource was not found."}), 404
        return render_template("error.html", message="That page does not exist."), 404

    @app.errorhandler(413)
    def handle_too_large(exc):
        return jsonify({"error": "The file is larger than the configured upload limit."}), 413

    @app.errorhandler(ClientError)
    def handle_client_error(exc):
        logger.exception("AWS request failed")
        code = exc.response.get("Error", {}).get("Code", "")
        if code in {"ResourceNotFoundException", "UnrecognizedClientException", "AccessDeniedException"}:
            return jsonify({"error": "The database request was rejected. Check the table and IAM permissions."}), 503
        if code == "ValidationException":
            return jsonify({"error": "The request could not be queried. Check the filters and try again."}), 400
        return jsonify({"error": "The request could not be completed."}), 500

    @app.errorhandler(BotoCoreError)
    @app.errorhandler(NoCredentialsError)
    def handle_aws_connection(exc):
        logger.exception("AWS connection failed")
        return jsonify({"error": "The database is not available."}), 503

    @app.errorhandler(Exception)
    def handle_unexpected(exc):
        if isinstance(exc, HTTPException):
            return exc
        logger.exception("Unhandled error")
        if request.path.startswith("/api/"):
            return jsonify({"error": "The request could not be completed."}), 500
        return render_template("error.html", message="The request could not be completed."), 500


def main():
    application = create_app()
    port = int(__import__("os").environ.get("PORT", "5000"))
    application.run(host="127.0.0.1", port=port, debug=False)


if __name__ == "__main__":
    main()
