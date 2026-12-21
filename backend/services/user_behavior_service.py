"""User Behaviour Analytics (UBA) service.

Builds per-user activity baselines from historical CSV events and highlights
deviations such as unusual login hours, rare/watchlisted IPs, and repeated
authentication failures.
"""

from collections import Counter, defaultdict
from datetime import datetime


def _parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _display_name(user_id, events):
    for event in events:
        orig = event.get("original_event") or {}
        if isinstance(orig, dict):
            for key in ("user_name", "name", "full_name", "employee_name"):
                val = str(orig.get(key, "")).strip()
                if val:
                    return val
    return user_id.replace("_", " ").replace(".", " ").title()


def _format_hour_range(hours):
    if not hours:
        return "Insufficient login history"
    sorted_h = sorted(hours)
    low = sorted_h[len(sorted_h) // 4]
    high = sorted_h[(len(sorted_h) * 3) // 4]
    return "%02d:00–%02d:59 UTC" % (low, high)


def analyze_user_behavior(events, suspicious_ips=()):
    """Return a list of user behavior profiles with normal patterns and deviations."""
    if not events:
        return []

    watch = set(suspicious_ips or ())
    by_user = defaultdict(list)
    for event in events:
        by_user[event["user_id"]].append(event)

    profiles = []
    for user_id, user_events in sorted(by_user.items()):
        user_events_sorted = sorted(user_events, key=lambda e: e["timestamp"])
        login_events = [
            e for e in user_events_sorted if e["event_type"] in {"LOGIN_SUCCESS", "LOGIN_FAILED"}
        ]
        login_success = sum(1 for e in user_events_sorted if e["event_type"] == "LOGIN_SUCCESS")
        login_failed = sum(1 for e in user_events_sorted if e["event_type"] == "LOGIN_FAILED")
        suspicious_count = sum(
            1
            for e in user_events_sorted
            if e["severity"] in {"HIGH", "CRITICAL"}
            or e["event_type"] in {"UNAUTHORIZED_ACCESS", "SUSPICIOUS_IP_ACTIVITY", "MULTIPLE_FAILED_LOGINS"}
        )

        # Normal activity pattern
        login_hours = [_parse_iso(e["timestamp"]).hour for e in login_events]
        all_hours = [_parse_iso(e["timestamp"]).hour for e in user_events_sorted]
        baseline_hours = login_hours if login_hours else all_hours
        normal_hours_label = _format_hour_range(baseline_hours)

        ip_counts = Counter(e["ip_address"] for e in user_events_sorted)
        primary_ips = [ip for ip, count in ip_counts.most_common(2)]
        days = {e["timestamp"][:10] for e in user_events_sorted}
        avg_per_day = round(len(user_events_sorted) / max(len(days), 1), 2)

        # Detect behavioral deviations
        deviations = []

        # 1. Repeated failed login attempts
        has_burst = any(e["event_type"] == "MULTIPLE_FAILED_LOGINS" for e in user_events_sorted)
        if has_burst or login_failed >= 5:
            deviations.append(
                "Repeated failed login attempts detected (%d failed logins)." % login_failed
            )
        elif login_failed >= 3 and login_events and (login_failed / len(login_events)) >= 0.4:
            deviations.append(
                "Elevated failed login ratio (%.0f%% of %d login attempts failed)."
                % ((login_failed / len(login_events)) * 100, len(login_events))
            )

        # 2. Unusual login times compared to user's own baseline
        if len(baseline_hours) >= 4:
            sorted_h = sorted(baseline_hours)
            q1 = sorted_h[len(sorted_h) // 4]
            q3 = sorted_h[(len(sorted_h) * 3) // 4]
            unusual_time_events = [
                e for e in login_events
                if (_parse_iso(e["timestamp"]).hour < max(0, q1 - 3))
                or (_parse_iso(e["timestamp"]).hour > min(23, q3 + 3))
            ]
            if unusual_time_events:
                sample_hours = sorted({_parse_iso(e["timestamp"]).strftime("%H:%M") for e in unusual_time_events})[:3]
                deviations.append(
                    "%d login(s) outside normal hours (%s): %s UTC."
                    % (len(unusual_time_events), normal_hours_label, ", ".join(sample_hours))
                )

        # 3. Unusual IP addresses vs historical primary IPs
        rare_ips = [
            ip for ip, count in ip_counts.items()
            if (ip in watch) or (len(ip_counts) >= 3 and count == 1 and ip not in primary_ips)
        ]
        if rare_ips:
            watch_hits = [ip for ip in rare_ips if ip in watch]
            if watch_hits:
                deviations.append(
                    "Activity from watchlisted suspicious IP(s): %s." % ", ".join(sorted(watch_hits))
                )
            else:
                deviations.append(
                    "%d unusual/one-off IP address(es) compared to primary IPs (%s)."
                    % (len(rare_ips), ", ".join(primary_ips))
                )

        # 4. Unauthorized access
        unauth_count = sum(1 for e in user_events_sorted if e["event_type"] == "UNAUTHORIZED_ACCESS")
        if unauth_count:
            deviations.append("%d unauthorized access attempt(s) recorded." % unauth_count)

        profiles.append(
            {
                "user_id": user_id,
                "display_name": _display_name(user_id, user_events_sorted),
                "total_events": len(user_events_sorted),
                "total_logins": len(login_events),
                "login_success": login_success,
                "login_failed": login_failed,
                "suspicious_events": suspicious_count,
                "active_days": len(days),
                "avg_events_per_day": avg_per_day,
                "normal_hours": normal_hours_label,
                "primary_ips": primary_ips,
                "unique_ips": len(ip_counts),
                "deviations": deviations,
                "is_suspicious": bool(deviations or suspicious_count > 0),
                "last_seen": user_events_sorted[-1]["timestamp"],
            }
        )

    return profiles
