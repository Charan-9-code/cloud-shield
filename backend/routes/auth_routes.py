"""Administrator session routes."""

import time

from flask import Blueprint, current_app, jsonify, request, session

from backend.utils.security import verify_password

auth_bp = Blueprint("auth", __name__)

# Short in-memory lockout for repeated password failures from one address.
# This resets when the process restarts, which is acceptable for this prototype.
_FAILURES = {}
_LOCK_WINDOW_SECONDS = 600
_LOCK_LIMIT = 5


def _client_key():
    return request.remote_addr or "unknown"


def _recent_failures(key):
    now = time.time()
    recent = [stamp for stamp in _FAILURES.get(key, []) if now - stamp < _LOCK_WINDOW_SECONDS]
    _FAILURES[key] = recent
    return recent


@auth_bp.post("/api/auth/login")
def login():
    key = _client_key()
    if len(_recent_failures(key)) >= _LOCK_LIMIT:
        return jsonify(
            {"error": "Too many login attempts. Try again in a few minutes."}
        ), 429

    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip().lower()
    password = str(payload.get("password", ""))
    settings = current_app.extensions["settings"]
    password_ok = verify_password(password, settings.admin_password_hash)
    if username != settings.admin_username or not password_ok:
        _FAILURES.setdefault(key, []).append(time.time())
        return jsonify({"error": "Invalid username or password."}), 401

    _FAILURES.pop(key, None)
    session.clear()
    session.permanent = True
    session["user"] = settings.admin_username
    session["csrf_token"] = _new_csrf()
    return jsonify({"username": settings.admin_username, "csrf_token": session["csrf_token"]})


@auth_bp.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify({"status": "signed_out"})


@auth_bp.get("/api/auth/me")
def me():
    return jsonify({"username": session.get("user", "")})


def _new_csrf():
    import secrets

    return secrets.token_urlsafe(32)
