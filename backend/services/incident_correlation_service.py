"""Incident correlation service for grouping related suspicious events.

Groups chronological events per user (and per IP for multi-user brute-force
bursts) within a configurable time window into single correlated incidents.
"""

from collections import defaultdict
from datetime import datetime, timedelta

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SUSPICIOUS_TYPES = {
    "LOGIN_FAILED",
    "MULTIPLE_FAILED_LOGINS",
    "UNAUTHORIZED_ACCESS",
    "SUSPICIOUS_IP_ACTIVITY",
}


def _parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _max_severity(events):
    best = "LOW"
    for event in events:
        sev = event.get("severity", "LOW")
        if SEVERITY_RANK.get(sev, 1) > SEVERITY_RANK.get(best, 1):
            best = sev
    return best


def _classify_cluster(cluster, suspicious_ips):
    """Return (pattern, title, severity, summary) or None if not a correlated incident."""
    types = [e["event_type"] for e in cluster]
    failed_count = types.count("LOGIN_FAILED")
    has_burst = "MULTIPLE_FAILED_LOGINS" in types
    has_success = "LOGIN_SUCCESS" in types
    has_unauth = "UNAUTHORIZED_ACCESS" in types
    has_susp_ip = "SUSPICIOUS_IP_ACTIVITY" in types or any(
        e["ip_address"] in suspicious_ips for e in cluster
    )

    first_fail_idx = next((i for i, t in enumerate(types) if t == "LOGIN_FAILED"), None)
    success_after_fail = (
        first_fail_idx is not None
        and any(t == "LOGIN_SUCCESS" for t in types[first_fail_idx + 1 :])
    )
    unauth_after_auth = has_unauth and (
        first_fail_idx is not None or has_susp_ip or has_burst
    )

    if unauth_after_auth and success_after_fail:
        return (
            "MULTI_STAGE_COMPROMISE_CHAIN",
            "Failed logins followed by login and unauthorized access",
            "CRITICAL",
            "Repeated failed login attempts were followed by a successful login and unauthorized access within the correlation window.",
        )
    if unauth_after_auth:
        return (
            "SUSPICIOUS_AUTH_TO_UNAUTHORIZED",
            "Suspicious authentication followed by unauthorized access",
            "CRITICAL",
            "Suspicious authentication activity was followed by an unauthorized access attempt.",
        )
    if success_after_fail and (failed_count >= 2 or has_burst or has_susp_ip):
        return (
            "FAILED_THEN_SUCCESS_LOGIN",
            "Multiple failed logins followed by successful login",
            "HIGH",
            "%d failed login attempt(s) preceded a successful login for the same user." % failed_count,
        )
    if failed_count >= 3 or has_burst:
        sev = _max_severity(cluster)
        if SEVERITY_RANK.get(sev, 1) < SEVERITY_RANK["HIGH"]:
            sev = "HIGH"
        return (
            "REPEATED_FAILED_LOGINS",
            "Repeated failed login attempts",
            sev,
            "%d failed login attempts occurred within the correlation window." % failed_count,
        )
    if has_susp_ip and len(cluster) >= 2:
        sev = _max_severity(cluster)
        if SEVERITY_RANK.get(sev, 1) < SEVERITY_RANK["HIGH"]:
            sev = "HIGH"
        return (
            "SUSPICIOUS_IP_SEQUENCE",
            "Correlated activity from suspicious IP",
            sev,
            "Multiple events were recorded from a watchlisted or suspicious IP address.",
        )
    return None


def correlate_incidents(events, window_minutes=30, suspicious_ips=()):
    """Identify and group related suspicious events into chronological incidents."""
    if not events:
        return []

    watch = set(suspicious_ips or ())
    sorted_events = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
    by_user = defaultdict(list)
    for event in sorted_events:
        by_user[event["user_id"]].append(event)

    incidents = []
    delta = timedelta(minutes=window_minutes)
    seq = 1

    for user_id, user_events in sorted(by_user.items()):
        clusters = []
        current = []
        last_time = None

        for event in user_events:
            is_relevant = (
                event["event_type"] in SUSPICIOUS_TYPES
                or event["severity"] in {"HIGH", "CRITICAL"}
                or event["ip_address"] in watch
                or (current and event["event_type"] == "LOGIN_SUCCESS")
            )
            if not is_relevant:
                continue

            ev_time = _parse_iso(event["timestamp"])
            if not current:
                if event["event_type"] == "LOGIN_SUCCESS" and event["severity"] == "LOW" and event["ip_address"] not in watch:
                    continue
                current = [event]
                last_time = ev_time
            elif ev_time - last_time <= delta:
                current.append(event)
                last_time = ev_time
            else:
                clusters.append(current)
                current = (
                    []
                    if (event["event_type"] == "LOGIN_SUCCESS" and event["severity"] == "LOW" and event["ip_address"] not in watch)
                    else [event]
                )
                last_time = ev_time if current else None

        if current:
            clusters.append(current)

        for cluster in clusters:
            if len(cluster) < 2:
                continue
            classified = _classify_cluster(cluster, watch)
            if not classified:
                continue
            pattern, title, severity, summary = classified
            ips = sorted({e["ip_address"] for e in cluster})
            incident_id = "INC-%04d" % seq
            seq += 1
            incidents.append(
                {
                    "incident_id": incident_id,
                    "user_id": user_id,
                    "title": title,
                    "pattern": pattern,
                    "severity": severity,
                    "summary": summary,
                    "ip_addresses": ips,
                    "start_time": cluster[0]["timestamp"],
                    "end_time": cluster[-1]["timestamp"],
                    "event_count": len(cluster),
                    "event_ids": [e["event_id"] for e in cluster],
                    "events": cluster,
                }
            )

    incidents.sort(key=lambda inc: (inc["end_time"], inc["incident_id"]), reverse=True)
    return incidents
