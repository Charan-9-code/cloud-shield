"""Cached analytics orchestrator combining correlation, UBA, ML, and risk scoring."""

import threading
from collections import defaultdict

from backend.services.incident_correlation_service import correlate_incidents
from backend.services.ml_service import run_ml_detection
from backend.services.risk_scoring_service import (
    score_event,
    score_incident,
    score_user,
)
from backend.services.user_behavior_service import analyze_user_behavior

_CACHE_LOCK = threading.Lock()
_CACHE = {
    "signature": None,
    "data": None,
}


def _fetch_all_events(db):
    if hasattr(db, "_ensure_loaded") and hasattr(db, "_events"):
        db._ensure_loaded(raise_on_error=True)
        return list(db._events)

    events = []
    cursor = None
    while True:
        page = db.query_events(limit=100, cursor=cursor, ascending=True)
        events.extend(page.get("items", []))
        cursor = page.get("next_cursor")
        if not cursor:
            break
    return events


def _events_signature(db, events):
    if hasattr(db, "_dir_signature"):
        return (db._dir_signature(), len(events))
    if not events:
        return ("empty", 0)
    return (len(events), events[0]["event_id"], events[-1]["event_id"])


def get_analytics_snapshot(db, settings):
    """Compute and cache incidents, user behavior, ML predictions, and risk scores."""
    events = _fetch_all_events(db)
    sig = _events_signature(db, events)

    with _CACHE_LOCK:
        if _CACHE["signature"] == sig and _CACHE["data"] is not None:
            return _CACHE["data"]

    ml_result = run_ml_detection(events, suspicious_ips=settings.suspicious_ips)
    preds_by_id = {p["event_id"]: p for p in ml_result["predictions"]}

    event_scores_by_id = {}
    user_event_scores = defaultdict(list)
    for event in events:
        eid = event["event_id"]
        pred = preds_by_id.get(eid)
        ev_score, ev_band = score_event(
            event, ml_prediction=pred, suspicious_ips=settings.suspicious_ips
        )
        event_scores_by_id[eid] = ev_score
        user_event_scores[event["user_id"]].append(ev_score)
        if pred is not None:
            pred["risk_score"] = ev_score
            pred["risk_level"] = ev_band

    incidents = correlate_incidents(
        events,
        window_minutes=30,
        suspicious_ips=settings.suspicious_ips,
    )
    incidents_by_user = defaultdict(list)
    for incident in incidents:
        inc_score, inc_band = score_incident(incident, event_scores_by_id)
        incident["risk_score"] = inc_score
        incident["risk_level"] = inc_band
        for ev in incident["events"]:
            ev["risk_score"] = event_scores_by_id.get(ev["event_id"], 10)
        incidents_by_user[incident["user_id"]].append(incident)

    profiles = analyze_user_behavior(events, suspicious_ips=settings.suspicious_ips)
    for profile in profiles:
        uid = profile["user_id"]
        u_score, u_band = score_user(
            profile,
            incidents_by_user.get(uid, []),
            user_event_scores.get(uid, []),
        )
        profile["risk_score"] = u_score
        profile["risk_level"] = u_band
        profile["incident_count"] = len(incidents_by_user.get(uid, []))

    profiles.sort(key=lambda p: (-p["risk_score"], -p["suspicious_events"], p["user_id"]))

    high_risk_incidents = sum(1 for inc in incidents if inc["risk_score"] >= 60)
    suspicious_users = sum(
        1 for p in profiles if p["is_suspicious"] or p["risk_score"] >= 30
    )
    ml_anomalies = sum(
        1 for p in ml_result["predictions"] if p["ml_prediction"] == "SUSPICIOUS"
    )

    snapshot = {
        "incidents": incidents,
        "incidents_by_id": {inc["incident_id"]: inc for inc in incidents},
        "user_profiles": profiles,
        "profiles_by_id": {p["user_id"]: p for p in profiles},
        "ml_predictions": ml_result["predictions"],
        "feature_importances": ml_result["feature_importances"],
        "model_summary": ml_result["model_summary"],
        "kpis": {
            "total_incidents": len(incidents),
            "high_risk_incidents": high_risk_incidents,
            "suspicious_users": suspicious_users,
            "ml_anomalies": ml_anomalies,
        },
    }

    with _CACHE_LOCK:
        _CACHE["signature"] = sig
        _CACHE["data"] = snapshot

    return snapshot
