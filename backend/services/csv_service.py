"""CSV-backed data store for CC0502.

Provides a drop-in alternative to DynamoDBService when DATA_SOURCE=csv.
Reads synthetic and uploaded CSV files from the configured data directory,
normalizes records using normalizer.py, applies rule-based detection from
event_detector.py, caches the result in memory until files change on disk,
and persists newly uploaded or generated events to uploaded_logs.csv.
"""

import base64
import csv
import json
import logging
import threading
from collections import defaultdict
from pathlib import Path

from backend.errors import AppError, DuplicateEventError
from backend.services.dynamodb_service import window_start_iso
from backend.services.event_detector import (
    apply_rules,
    build_multiple_failed_event,
    burst_is_triggered,
)
from backend.services.log_parser import HEADER_MAP, REQUIRED_HEADERS
from backend.services.normalizer import normalize_record

logger = logging.getLogger("cc0502.csv")

CSV_FIELDS = [
    "event_id",
    "user_id",
    "timestamp",
    "event_type",
    "ip_address",
    "severity",
    "description",
]
HIGH_SEVERITIES = {"HIGH", "CRITICAL"}
UPLOADED_FILENAME = "uploaded_logs.csv"
ACTIVE_DATASET_FILENAME = "active_dataset.csv"


def _encode_offset(offset):
    if offset is None:
        return None
    raw = json.dumps({"offset": offset}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_offset(cursor):
    if not cursor:
        return 0
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        data = json.loads(raw)
        offset = int(data.get("offset", 0))
        if offset < 0:
            raise ValueError("negative offset")
        return offset
    except Exception as exc:
        raise ValueError("The page cursor is not valid.") from exc


def _map_row(row):
    mapped = {}
    for header, value in row.items():
        if header is None:
            continue
        clean_header = header.strip().lower().replace(" ", "_")
        target = HEADER_MAP.get(clean_header, clean_header)
        mapped[target] = value
    return mapped


def load_csv_data(data_dir):
    """Read and validate all CSV files in data_dir.

    Returns a list of {"record": int, "source": str, "data": dict} entries.
    Raises AppError when no CSV files exist, a file is empty, or required
    headers are missing.
    """
    directory = Path(data_dir)
    if not directory.exists():
        raise AppError(
            "CSV data directory '%s' does not exist. Generate synthetic data or upload a CSV file."
            % directory.name,
            503,
        )

    active_file = directory / ACTIVE_DATASET_FILENAME
    if active_file.is_file():
        csv_files = [active_file]
    else:
        csv_files = sorted(
            path for path in directory.iterdir()
            if path.is_file() and path.suffix.lower() == ".csv"
        )
    if not csv_files:
        raise AppError(
            "No CSV data files found in '%s'. Generate synthetic data or upload a CSV file."
            % directory.name,
            503,
        )

    raw_rows = []
    for path in csv_files:
        try:
            text = path.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            raise AppError("CSV file '%s' must be UTF-8 encoded." % path.name, 400) from exc
        except OSError as exc:
            raise AppError("Could not read CSV file '%s'." % path.name, 503) from exc

        if not text.strip():
            raise AppError("CSV file '%s' is empty." % path.name, 400)

        reader = csv.DictReader(text.splitlines())
        if not reader.fieldnames:
            raise AppError("CSV file '%s' is missing a header row." % path.name, 400)

        normalized_headers = set()
        for header in reader.fieldnames:
            clean = header.strip().lower().replace(" ", "_")
            normalized_headers.add(HEADER_MAP.get(clean, clean))

        missing = set(REQUIRED_HEADERS) - normalized_headers
        if missing:
            raise AppError(
                "CSV file '%s' is missing required columns: %s"
                % (path.name, ", ".join(sorted(missing))),
                400,
            )

        for row_number, row in enumerate(reader, start=2):
            if not any(str(v or "").strip() for v in row.values()):
                continue
            raw_rows.append(
                {
                    "record": row_number,
                    "source": "csv:%s" % path.name,
                    "data": _map_row(row),
                }
            )

    if not raw_rows:
        raise AppError("CSV files contain no event records.", 400)

    return raw_rows


def _build_alert_for_event(event, sns_enabled):
    status = "PENDING" if sns_enabled else "DISABLED"
    return {
        "alert_id": "ALR-%s" % event["event_id"],
        "event_id": event["event_id"],
        "user_id": event["user_id"],
        "severity": event["severity"],
        "event_type": event["event_type"],
        "timestamp": event["timestamp"],
        "notification_status": status,
        "message": "%s %s for user %s from %s. %s"
        % (
            event["severity"],
            event["event_type"],
            event["user_id"],
            event["ip_address"],
            event["description"],
        ),
    }


def normalize_csv_data(raw_rows, settings, sns_enabled=False):
    """Normalize raw CSV rows, apply detection rules, and build alerts.

    Returns (events, alerts, warnings) where events are sorted chronologically
    (oldest to newest) and deduplicated by event_id.
    """
    prepared = []
    seen_ids = set()
    warnings = []

    for entry in raw_rows:
        event, problem = normalize_record(entry.get("data"))
        if problem:
            warnings.append(
                {
                    "record": entry.get("record"),
                    "source": entry.get("source"),
                    "message": problem,
                }
            )
            continue
        if event["event_id"] in seen_ids:
            continue
        seen_ids.add(event["event_id"])
        event["source"] = entry.get("source", "csv")
        prepared.append(event)

    prepared.sort(key=lambda item: (item["timestamp"], item["event_id"]))

    events = []
    alerts = []
    user_events = defaultdict(list)

    for raw_event in prepared:
        detected = apply_rules(raw_event, settings.suspicious_ips)
        _attach_alert(detected, alerts, sns_enabled)
        events.append(detected)
        user_events[detected["user_id"]].append(detected)

        if detected["event_type"] != "LOGIN_FAILED":
            continue

        start = window_start_iso(detected["timestamp"], settings.failed_login_window_minutes)
        in_window = [
            item
            for item in user_events[detected["user_id"]]
            if start <= item["timestamp"] <= detected["timestamp"]
        ]
        failed_count = sum(1 for item in in_window if item["event_type"] == "LOGIN_FAILED")
        already = any(item["event_type"] == "MULTIPLE_FAILED_LOGINS" for item in in_window)
        if not burst_is_triggered(failed_count, already, settings.failed_login_threshold):
            continue

        derived = build_multiple_failed_event(
            detected,
            failed_count,
            settings.failed_login_threshold,
            settings.failed_login_window_minutes,
        )
        if derived["event_id"] in seen_ids:
            continue
        seen_ids.add(derived["event_id"])
        derived = apply_rules(derived, settings.suspicious_ips)
        _attach_alert(derived, alerts, sns_enabled)
        events.append(derived)
        user_events[derived["user_id"]].append(derived)

    events.sort(key=lambda item: (item["timestamp"], item["event_id"]))
    alerts.sort(key=lambda item: (item["timestamp"], item["alert_id"]), reverse=True)
    return events, alerts, warnings


def _attach_alert(event, alerts, sns_enabled):
    if event["severity"] in HIGH_SEVERITIES:
        alert = _build_alert_for_event(event, sns_enabled)
        event["alert_id"] = alert["alert_id"]
        event["notification_status"] = alert["notification_status"]
        alerts.append(alert)
    else:
        event["notification_status"] = "NOT_REQUIRED"


def get_all_events(events):
    """Return all valid normalized events."""
    return list(events)


def get_user_events(events, user_id):
    """Return events belonging to a specific user."""
    target = str(user_id).strip().lower()
    return [event for event in events if event["user_id"] == target]


def get_alerts(alerts, severity=None, start=None, end=None, limit=25, cursor=None):
    """Filter and paginate HIGH and CRITICAL alerts (newest first)."""
    filtered = []
    for alert in alerts:
        if severity and alert["severity"] != severity:
            continue
        if start and alert["timestamp"] < start:
            continue
        if end and alert["timestamp"] > end:
            continue
        filtered.append(alert)

    offset = _decode_offset(cursor)
    page_items = filtered[offset : offset + limit]
    next_cursor = _encode_offset(offset + limit) if (offset + limit) < len(filtered) else None
    return {"items": page_items, "next_cursor": next_cursor}


def get_filtered_events(
    events,
    user_id=None,
    severity=None,
    event_type=None,
    start=None,
    end=None,
    limit=25,
    cursor=None,
    ascending=True,
):
    """Filter and paginate events chronologically."""
    filtered = []
    for event in events:
        if user_id and event["user_id"] != user_id:
            continue
        if severity and event["severity"] != severity:
            continue
        if event_type and event["event_type"] != event_type:
            continue
        if start and event["timestamp"] < start:
            continue
        if end and event["timestamp"] > end:
            continue
        filtered.append(event)

    ordered = filtered if ascending else list(reversed(filtered))
    offset = _decode_offset(cursor)
    page_items = ordered[offset : offset + limit]
    next_cursor = _encode_offset(offset + limit) if (offset + limit) < len(ordered) else None
    return {"items": page_items, "next_cursor": next_cursor}


def get_dashboard_statistics(events, alerts, recent_events=10, recent_alerts=10):
    """Calculate all dashboard statistics directly from CSV records."""
    by_severity = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    by_type = {
        "LOGIN_SUCCESS": 0,
        "LOGIN_FAILED": 0,
        "PASSWORD_CHANGED": 0,
        "UNAUTHORIZED_ACCESS": 0,
        "SUSPICIOUS_IP_ACTIVITY": 0,
        "MULTIPLE_FAILED_LOGINS": 0,
    }
    daily = defaultdict(lambda: {"total": 0, "login_success": 0, "login_failed": 0})

    for event in events:
        sev = event["severity"]
        if sev in by_severity:
            by_severity[sev] += 1
        etype = event["event_type"]
        if etype in by_type:
            by_type[etype] += 1
        day = event["timestamp"][:10]
        daily[day]["total"] += 1
        if etype == "LOGIN_SUCCESS":
            daily[day]["login_success"] += 1
        elif etype == "LOGIN_FAILED":
            daily[day]["login_failed"] += 1

    over_time = [
        {
            "date": day,
            "total": counts["total"],
            "login_success": counts["login_success"],
            "login_failed": counts["login_failed"],
        }
        for day, counts in sorted(daily.items())
    ]

    alert_status_counts = {"sent": 0, "failed": 0, "disabled": 0, "pending": 0}
    for alert in alerts:
        key = str(alert.get("notification_status", "DISABLED")).lower()
        if key in alert_status_counts:
            alert_status_counts[key] += 1

    newest_events = list(reversed(events))[:recent_events]
    newest_alerts = alerts[:recent_alerts]

    return {
        "total_events": len(events),
        "login_success": by_type["LOGIN_SUCCESS"],
        "login_failed": by_type["LOGIN_FAILED"],
        "high": by_severity["HIGH"],
        "critical": by_severity["CRITICAL"],
        "total_alerts": len(alerts),
        "alerts_sent": alert_status_counts["sent"],
        "alerts_failed": alert_status_counts["failed"],
        "alerts_disabled": alert_status_counts["disabled"],
        "alerts_pending": alert_status_counts["pending"],
        "by_severity": by_severity,
        "by_type": by_type,
        "over_time": over_time,
        "recent_events": newest_events,
        "recent_alerts": newest_alerts,
    }


class CsvService:
    """Thread-safe CSV-backed repository matching DynamoDBService's interface."""

    def __init__(self, settings):
        self.settings = settings
        self.data_dir = Path(settings.csv_data_dir)
        self._lock = threading.Lock()
        self._signature = None
        self._events = []
        self._events_by_id = {}
        self._alerts = []
        self._warnings = []
        self._last_error = None

    def _dir_signature(self):
        if not self.data_dir.exists():
            return ()
        active_file = self.data_dir / ACTIVE_DATASET_FILENAME
        if active_file.is_file():
            stat = active_file.stat()
            return ((active_file.name, stat.st_mtime_ns, stat.st_size),)
        items = []
        for path in sorted(self.data_dir.iterdir()):
            if path.is_file() and path.suffix.lower() == ".csv":
                stat = path.stat()
                items.append((path.name, stat.st_mtime_ns, stat.st_size))
        return tuple(items)

    def _ensure_loaded(self, raise_on_error=True):
        with self._lock:
            sig = self._dir_signature()
            if sig and sig == self._signature and self._last_error is None:
                return
            try:
                raw_rows = load_csv_data(self.data_dir)
                events, alerts, warnings = normalize_csv_data(
                    raw_rows, self.settings, sns_enabled=self.settings.sns_enabled
                )
                if not events and warnings:
                    raise AppError(
                        "CSV files contained no valid events (%d invalid records)."
                        % len(warnings),
                        400,
                    )
                self._events = events
                self._events_by_id = {e["event_id"]: e for e in events}
                self._alerts = alerts
                self._warnings = warnings
                self._signature = sig
                self._last_error = None
            except AppError as exc:
                self._last_error = exc.message
                if raise_on_error:
                    raise

    def health(self):
        """Return True when CSV data loaded cleanly."""
        try:
            self._ensure_loaded(raise_on_error=True)
            return True
        except AppError as exc:
            self._last_error = exc.message
            return False
        except Exception:
            logger.exception("CSV health check failed")
            self._last_error = "CSV data could not be loaded."
            return False

    def status_summary(self):
        """Return status metadata for /api/health and the sidebar badge."""
        ok = self.health()
        return {
            "ok": ok,
            "loaded_events": len(self._events) if ok else 0,
            "error": None if ok else self._last_error,
            "warnings": len(self._warnings) if ok else 0,
        }

    def dashboard(self, recent_events=10, recent_alerts=10):
        self._ensure_loaded(raise_on_error=True)
        return get_dashboard_statistics(
            self._events,
            self._alerts,
            recent_events=recent_events,
            recent_alerts=recent_alerts,
        )

    def query_events(
        self,
        user_id=None,
        severity=None,
        event_type=None,
        start=None,
        end=None,
        limit=25,
        cursor=None,
        ascending=True,
    ):
        self._ensure_loaded(raise_on_error=True)
        return get_filtered_events(
            self._events,
            user_id=user_id,
            severity=severity,
            event_type=event_type,
            start=start,
            end=end,
            limit=limit,
            cursor=cursor,
            ascending=ascending,
        )

    def get_event(self, user_id, event_id):
        self._ensure_loaded(raise_on_error=True)
        event = self._events_by_id.get(event_id)
        if event and event["user_id"] == user_id:
            return event
        return None

    def list_users(self, prefix=""):
        self._ensure_loaded(raise_on_error=True)
        counts = defaultdict(int)
        for event in self._events:
            counts[event["user_id"]] += 1
        users = [
            {"user_id": uid, "event_count": count}
            for uid, count in sorted(counts.items())
            if not prefix or uid.startswith(prefix)
        ]
        return users

    def query_alerts(self, severity=None, start=None, end=None, limit=25, cursor=None):
        self._ensure_loaded(raise_on_error=True)
        return get_alerts(
            self._alerts,
            severity=severity,
            start=start,
            end=end,
            limit=limit,
            cursor=cursor,
        )

    def list_user_events_between(self, user_id, start, end):
        self._ensure_loaded(raise_on_error=False)
        return [
            event
            for event in self._events
            if event["user_id"] == user_id and start <= event["timestamp"] <= end
        ]

    def reset_dataset(self, mode="sample"):
        """Reset CSV store: 'replace' clears for a new active dataset; 'sample' restores sample_logs.csv."""
        with self._lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            active_file = self.data_dir / ACTIVE_DATASET_FILENAME
            uploaded_file = self.data_dir / UPLOADED_FILENAME
            if uploaded_file.exists():
                uploaded_file.unlink()
            if mode == "replace":
                with active_file.open("w", encoding="utf-8", newline="") as handle:
                    writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
                    writer.writeheader()
            elif active_file.exists():
                active_file.unlink()
            self._events = []
            self._events_by_id = {}
            self._alerts = []
            self._warnings = []
            self._signature = None
            self._last_error = None

    def put_event_with_alert(self, event, alert):
        """Persist a new event to active_dataset.csv or uploaded_logs.csv and update the cache."""
        self._ensure_loaded(raise_on_error=False)
        with self._lock:
            if event["event_id"] in self._events_by_id:
                raise DuplicateEventError(event["event_id"])

            self.data_dir.mkdir(parents=True, exist_ok=True)
            active_file = self.data_dir / ACTIVE_DATASET_FILENAME
            target_file = active_file if active_file.exists() else (self.data_dir / UPLOADED_FILENAME)
            write_header = not target_file.exists() or target_file.stat().st_size == 0

            with target_file.open("a", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
                if write_header:
                    writer.writeheader()
                writer.writerow({field: event.get(field, "") for field in CSV_FIELDS})

            stored_event = dict(event)
            self._events.append(stored_event)
            self._events.sort(key=lambda item: (item["timestamp"], item["event_id"]))
            self._events_by_id[stored_event["event_id"]] = stored_event

            if alert:
                self._alerts.append(dict(alert))
                self._alerts.sort(
                    key=lambda item: (item["timestamp"], item["alert_id"]), reverse=True
                )

            self._signature = self._dir_signature()
            self._last_error = None

    def record_event_stats(self, event):
        """Statistics are computed dynamically from cached CSV events."""
        return None

    def record_alert_created(self, status):
        """Alert counters are computed dynamically from cached CSV alerts."""
        return None

    def update_notification_status(self, event, alert, final_status):
        with self._lock:
            event["notification_status"] = final_status
            alert["notification_status"] = final_status
            if event["event_id"] in self._events_by_id:
                self._events_by_id[event["event_id"]]["notification_status"] = final_status
            for item in self._alerts:
                if item["alert_id"] == alert["alert_id"]:
                    item["notification_status"] = final_status

    def record_alert_transition(self, old_status, new_status):
        return None
