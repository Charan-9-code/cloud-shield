"""Ingestion pipeline shared by uploads and synthetic generation.

File upload or generated records
    -> validation and normalization
    -> rule-based detection
    -> duplicate check
    -> DynamoDB storage
    -> alert and optional SNS notification

Events are processed oldest first so a failed-login burst inside one file
is detected in order. Earlier batches are visible because the burst rule
reads events that are already stored.
"""

import logging

from backend.errors import DuplicateEventError
from backend.services.dynamodb_service import window_start_iso
from backend.services.event_detector import (
    apply_rules,
    build_multiple_failed_event,
    burst_is_triggered,
)
from backend.services.normalizer import normalize_record

logger = logging.getLogger("cc0502.pipeline")

HIGH_SEVERITIES = {"HIGH", "CRITICAL"}


def ingest_records(records, source, db, sns, settings, initial_errors=None):
    """Normalize, detect, store, and notify. Return a processing report."""
    errors = list(initial_errors or [])
    invalid = len(errors)
    prepared = []
    seen_ids = set()
    duplicates = 0

    for entry in records:
        record_number = entry.get("record")
        event, problem = normalize_record(entry.get("data"))
        if problem:
            invalid += 1
            errors.append(
                {
                    "record": record_number,
                    "event_id": _raw_id(entry.get("data")),
                    "message": problem,
                }
            )
            continue
        if event["event_id"] in seen_ids:
            duplicates += 1
            errors.append(
                {
                    "record": record_number,
                    "event_id": event["event_id"],
                    "message": "Duplicate event_id in this upload.",
                }
            )
            continue
        seen_ids.add(event["event_id"])
        event["source"] = source
        event["_record"] = record_number
        prepared.append(event)

    prepared.sort(key=lambda item: (item["timestamp"], item["event_id"]))

    stored = 0
    derived_events = 0
    alerts_created = 0
    notifications = {"sent": 0, "failed": 0, "disabled": 0, "pending": 0}

    for event in prepared:
        detected = apply_rules(event, settings.suspicious_ips)
        stored_ok, alert_status = _store_one(
            detected, db, sns, settings, notifications
        )
        if not stored_ok:
            duplicates += 1
            errors.append(
                {
                    "record": detected.get("_record"),
                    "event_id": detected["event_id"],
                    "message": "Duplicate event_id. The event is already stored.",
                }
            )
            continue
        stored += 1
        if alert_status:
            alerts_created += 1

        if detected["event_type"] != "LOGIN_FAILED":
            continue

        burst = _maybe_derive_burst(detected, db, sns, settings, notifications)
        if burst:
            derived_events += 1
            alerts_created += 1

    valid = stored + duplicates
    return {
        "total": valid + invalid,
        "valid": valid,
        "invalid": invalid,
        "duplicates": duplicates,
        "stored": stored,
        "derived_events": derived_events,
        "alerts_created": alerts_created,
        "notifications": notifications,
        "errors": errors[:50],
        "error_count": len(errors),
    }


def _store_one(event, db, sns, settings, notifications):
    """Store one event. Return (stored, alert_was_created)."""
    alert = None
    if event["severity"] in HIGH_SEVERITIES:
        status = "PENDING" if sns.enabled else "DISABLED"
        alert = _build_alert(event, status)
        event["alert_id"] = alert["alert_id"]
        event["notification_status"] = status
    else:
        event["notification_status"] = "NOT_REQUIRED"

    try:
        db.put_event_with_alert(event, alert)
    except DuplicateEventError:
        return False, False

    db.record_event_stats(event)
    if not alert:
        return True, False

    db.record_alert_created(alert["notification_status"])
    final_status = alert["notification_status"]
    if sns.enabled:
        final_status = sns.publish_alert(alert)
        if final_status != alert["notification_status"]:
            db.update_notification_status(event, alert, final_status)
            db.record_alert_transition(alert["notification_status"], final_status)
    _count_notification(notifications, final_status)
    return True, True


def _maybe_derive_burst(event, db, sns, settings, notifications):
    start = window_start_iso(event["timestamp"], settings.failed_login_window_minutes)
    try:
        existing = db.list_user_events_between(event["user_id"], start, event["timestamp"])
    except Exception:
        logger.exception("Could not evaluate failed-login window for %s", event["user_id"])
        return False

    failed_count = sum(1 for item in existing if item["event_type"] == "LOGIN_FAILED")
    already = any(item["event_type"] == "MULTIPLE_FAILED_LOGINS" for item in existing)
    if not burst_is_triggered(failed_count, already, settings.failed_login_threshold):
        return False

    derived = build_multiple_failed_event(
        event,
        failed_count,
        settings.failed_login_threshold,
        settings.failed_login_window_minutes,
    )
    derived = apply_rules(derived, settings.suspicious_ips)
    stored, created = _store_one(derived, db, sns, settings, notifications)
    return stored and created


def _build_alert(event, status):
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


def _count_notification(notifications, status):
    key = status.lower()
    if key in notifications:
        notifications[key] += 1


def _raw_id(data):
    if isinstance(data, dict) and data.get("event_id"):
        return str(data.get("event_id"))[:64]
    return ""
