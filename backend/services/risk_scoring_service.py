"""Risk scoring service (0–100) for events, correlated incidents, and users.

Classification bands:
    0–29   : Low Risk
    30–59  : Medium Risk
    60–79  : High Risk
    80–100 : Critical Risk

Double-counting prevention:
    Incident risk uses the maximum individual event score in the cluster plus a
    single pattern-escalation bonus rather than summing repeated events.
    User risk weights the user's peak incident/event risk once alongside unique
    failed-login, high/critical, and behavioral-deviation factors.
"""

SEVERITY_BASE_SCORE = {
    "LOW": 10,
    "MEDIUM": 30,
    "HIGH": 65,
    "CRITICAL": 85,
}

PATTERN_BONUS = {
    "MULTI_STAGE_COMPROMISE_CHAIN": 15,
    "SUSPICIOUS_AUTH_TO_UNAUTHORIZED": 12,
    "FAILED_THEN_SUCCESS_LOGIN": 10,
    "REPEATED_FAILED_LOGINS": 8,
    "SUSPICIOUS_IP_SEQUENCE": 8,
}


def classify_risk(score):
    """Map a 0–100 numeric score to a risk band label."""
    if score >= 80:
        return "Critical Risk"
    if score >= 60:
        return "High Risk"
    if score >= 30:
        return "Medium Risk"
    return "Low Risk"


def score_event(event, ml_prediction=None, suspicious_ips=()):
    """Compute a 0–100 risk score for a single security event."""
    score = SEVERITY_BASE_SCORE.get(event.get("severity", "LOW"), 10)

    if ml_prediction and ml_prediction.get("ml_prediction") == "SUSPICIOUS":
        conf = float(ml_prediction.get("ml_confidence", 50.0))
        score += 12 if conf >= 75.0 else 6

    if event.get("event_type") == "UNAUTHORIZED_ACCESS":
        score += 8
    elif event.get("ip_address") in set(suspicious_ips or ()):
        score += 8

    score = max(0, min(100, int(round(score))))
    return score, classify_risk(score)


def score_incident(incident, event_scores_by_id):
    """Compute a 0–100 risk score for a correlated incident without double-counting."""
    member_scores = [event_scores_by_id.get(eid, 10) for eid in incident.get("event_ids", [])]
    peak = max(member_scores) if member_scores else SEVERITY_BASE_SCORE.get(incident.get("severity", "LOW"), 10)
    bonus = PATTERN_BONUS.get(incident.get("pattern"), 5)
    score = max(0, min(100, int(round(peak + bonus))))
    return score, classify_risk(score)


def score_user(profile, user_incidents, user_event_scores):
    """Compute a 0–100 user risk score without double-counting correlated events."""
    peak_incident = max((inc["risk_score"] for inc in user_incidents), default=0)
    peak_event = max(user_event_scores, default=0)
    peak_component = max(peak_incident, peak_event) * 0.50

    failed_component = min(20.0, profile.get("login_failed", 0) * 3.0)
    suspicious_component = min(20.0, profile.get("suspicious_events", 0) * 5.0)
    deviation_component = min(10.0, len(profile.get("deviations", [])) * 4.0)

    score = max(
        0,
        min(100, int(round(peak_component + failed_component + suspicious_component + deviation_component))),
    )
    return score, classify_risk(score)
