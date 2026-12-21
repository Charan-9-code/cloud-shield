"""Security activity heatmap service (7 days x 24 UTC hourly intervals).

Works identically with CsvService and DynamoDBService. Normalizes timestamps
to UTC before aggregation, distinguishes normal vs suspicious events, caches
the 7x24 grid per filter signature, and returns cell-level events on selection.
"""

import threading
from datetime import datetime, timezone

from backend.utils.validators import normalize_timestamp

DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
SUSPICIOUS_TYPES = {
    "MULTIPLE_FAILED_LOGINS",
    "UNAUTHORIZED_ACCESS",
    "SUSPICIOUS_IP_ACTIVITY",
}

_HEATMAP_LOCK = threading.Lock()
_HEATMAP_CACHE = {}


def _parse_utc(ts):
    normalized = normalize_timestamp(ts)
    if not normalized:
        return None
    return datetime.strptime(normalized, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _is_suspicious_event(event):
    return (
        event.get("severity") in {"HIGH", "CRITICAL"}
        or event.get("event_type") in SUSPICIOUS_TYPES
    )


def _fetch_filtered_events(db, user_id=None, event_type=None, severity=None, start=None, end=None):
    events = []
    cursor = None
    while True:
        page = db.query_events(
            user_id=user_id,
            severity=severity,
            event_type=event_type,
            start=start,
            end=end,
            limit=100,
            cursor=cursor,
            ascending=True,
        )
        events.extend(page.get("items", []))
        cursor = page.get("next_cursor")
        if not cursor:
            break
    return events


def build_heatmap(
    db,
    user_id=None,
    event_type=None,
    severity=None,
    start=None,
    end=None,
    selected_day=None,
    selected_hour=None,
):
    """Build a 7x24 UTC security activity heatmap and optional cell event list."""
    db_sig = db._dir_signature() if hasattr(db, "_dir_signature") else None
    cache_key = (db_sig, user_id, event_type, severity, start, end)

    with _HEATMAP_LOCK:
        cached = _HEATMAP_CACHE.get(cache_key) if db_sig is not None else None

    if cached is not None:
        events = cached["events"]
        grid = cached["grid"]
        summary = cached["summary"]
    else:
        events = _fetch_filtered_events(
            db,
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            start=start,
            end=end,
        )
        grid = [
            [
                {
                    "day_index": d,
                    "day": DAYS[d],
                    "hour": h,
                    "total": 0,
                    "normal": 0,
                    "suspicious": 0,
                }
                for h in range(24)
            ]
            for d in range(7)
        ]

        total_events = 0
        normal_events = 0
        suspicious_events = 0
        for event in events:
            dt = _parse_utc(event.get("timestamp"))
            if dt is None:
                continue
            d = dt.weekday()
            h = dt.hour
            cell = grid[d][h]
            cell["total"] += 1
            total_events += 1
            if _is_suspicious_event(event):
                cell["suspicious"] += 1
                suspicious_events += 1
            else:
                cell["normal"] += 1
                normal_events += 1

        max_total = max((cell["total"] for row in grid for cell in row), default=0)
        summary = {
            "total_events": total_events,
            "normal_events": normal_events,
            "suspicious_events": suspicious_events,
            "max_cell_total": max_total,
        }

        if db_sig is not None:
            with _HEATMAP_LOCK:
                if len(_HEATMAP_CACHE) > 32:
                    _HEATMAP_CACHE.clear()
                _HEATMAP_CACHE[cache_key] = {
                    "events": events,
                    "grid": grid,
                    "summary": summary,
                }

    cell_events = []
    if selected_day is not None and selected_hour is not None:
        for event in reversed(events):
            dt = _parse_utc(event.get("timestamp"))
            if dt and dt.weekday() == selected_day and dt.hour == selected_hour:
                cell_events.append(event)

    return {
        "days": DAYS,
        "hours": list(range(24)),
        "grid": grid,
        "summary": summary,
        "selected_cell": (
            {"day_index": selected_day, "day": DAYS[selected_day], "hour": selected_hour}
            if selected_day is not None and selected_hour is not None
            else None
        ),
        "cell_events": cell_events[:200],
        "cell_events_total": len(cell_events),
    }
