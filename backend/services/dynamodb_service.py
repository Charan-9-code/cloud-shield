"""Amazon DynamoDB access for CC0502.

Table: SecurityEvents
Primary key:
    PK  String
    SK  String

Item families, all stored in the same table:

    Event
        PK  = USER#<user_id>
        SK  = EVENT#<timestamp>#<event_id>
        A user timeline is one Query on this partition. ISO-8601 timestamps
        sort oldest to newest.

    Event lock
        PK  = EVENTID#<event_id>
        SK  = META
        A conditional put on this item rejects a duplicate event_id.

    Alert
        PK  = ALERTS
        SK  = <timestamp>#<alert_id>

    Alert lock
        PK  = ALERTID#<alert_id>
        SK  = META

    Daily statistics
        PK  = STATS
        SK  = DAY#<YYYY-MM-DD>

    Summary statistics
        PK  = STATS
        SK  = SUMMARY
        Counters are updated with ADD so the dashboard does not scan events.

    User directory
        PK  = USERS
        SK  = USER#<user_id>

Global secondary indexes:

    TimeIndex
        GSI1PK = EVENT
        GSI1SK = <timestamp>#<event_id>
        Used for the all-users chronological timeline.

    SeverityIndex
        GSI2PK = SEV#<severity>     for events
        GSI2PK = ALERT#<severity>   for alerts
        GSI2SK = <timestamp>#<id>
        Used to read one severity, including HIGH and CRITICAL, without a
        table scan.

Both indexes project all attributes. The constant GSI1PK is acceptable for
this prototype because the event volume is small. A production system with
a very large event rate would shard that partition.
"""

import base64
import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

from backend.errors import DuplicateEventError

logger = logging.getLogger("cc0502.dynamodb")

_serializer = TypeSerializer()
_deserializer = TypeDeserializer()

TYPE_COUNTERS = {
    "LOGIN_SUCCESS": "type_login_success",
    "LOGIN_FAILED": "type_login_failed",
    "PASSWORD_CHANGED": "type_password_changed",
    "UNAUTHORIZED_ACCESS": "type_unauthorized_access",
    "SUSPICIOUS_IP_ACTIVITY": "type_suspicious_ip",
    "MULTIPLE_FAILED_LOGINS": "type_multiple_failed",
}

SEVERITY_COUNTERS = {
    "LOW": "sev_low",
    "MEDIUM": "sev_medium",
    "HIGH": "sev_high",
    "CRITICAL": "sev_critical",
}


def dynamodb_client(settings):
    """Build a DynamoDB client. Credentials come from the Boto3 chain."""
    kwargs = {"region_name": settings.aws_region}
    if settings.dynamodb_endpoint_url:
        kwargs["endpoint_url"] = settings.dynamodb_endpoint_url
    return boto3.client("dynamodb", **kwargs)


def _to_item(payload):
    cleaned = _strip_empty(payload)
    return {key: _serializer.serialize(value) for key, value in cleaned.items()}


def _from_item(item):
    if not item:
        return None
    plain = {key: _deserializer.deserialize(value) for key, value in item.items()}
    return _plain_numbers(plain)


def _strip_empty(value):
    if isinstance(value, dict):
        result = {}
        for key, inner in value.items():
            if inner is None:
                continue
            result[str(key)] = _strip_empty(inner)
        return result
    if isinstance(value, list):
        return [_strip_empty(inner) for inner in value if inner is not None]
    if isinstance(value, float):
        return Decimal(str(value))
    return value


def _plain_numbers(value):
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        return float(value)
    if isinstance(value, dict):
        return {key: _plain_numbers(inner) for key, inner in value.items()}
    if isinstance(value, list):
        return [_plain_numbers(inner) for inner in value]
    return value


def _encode_cursor(key):
    if not key:
        return None
    raw = json.dumps(key, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_cursor(cursor):
    if not cursor:
        return None
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        key = json.loads(raw.decode("utf-8"))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("The page cursor is not valid.") from exc
    if not isinstance(key, dict):
        raise ValueError("The page cursor is not valid.")
    return key


def ensure_table(settings, create_if_missing=None):
    """Describe the table and, when allowed, create it if it is missing."""
    if create_if_missing is None:
        create_if_missing = settings.allow_create_table
    client = dynamodb_client(settings)
    try:
        description = client.describe_table(TableName=settings.dynamodb_table)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code != "ResourceNotFoundException":
            raise
        if not create_if_missing:
            raise RuntimeError(
                "DynamoDB table %s was not found. Create it with "
                "python scripts/create_table.py before starting the app."
                % settings.dynamodb_table
            ) from exc
        _create_table(client, settings.dynamodb_table)
        description = client.describe_table(TableName=settings.dynamodb_table)

    status = description["Table"]["TableStatus"]
    indexes = description["Table"].get("GlobalSecondaryIndexes", [])
    index_ready = all(index["IndexStatus"] == "ACTIVE" for index in indexes)
    if status != "ACTIVE" or not index_ready:
        waiter = client.get_waiter("table_exists")
        waiter.wait(TableName=settings.dynamodb_table)
    return client


def _create_table(client, table_name):
    logger.info("Creating DynamoDB table %s", table_name)
    client.create_table(
        TableName=table_name,
        AttributeDefinitions=[
            {"AttributeName": "PK", "AttributeType": "S"},
            {"AttributeName": "SK", "AttributeType": "S"},
            {"AttributeName": "GSI1PK", "AttributeType": "S"},
            {"AttributeName": "GSI1SK", "AttributeType": "S"},
            {"AttributeName": "GSI2PK", "AttributeType": "S"},
            {"AttributeName": "GSI2SK", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "PK", "KeyType": "HASH"},
            {"AttributeName": "SK", "KeyType": "RANGE"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "TimeIndex",
                "KeySchema": [
                    {"AttributeName": "GSI1PK", "KeyType": "HASH"},
                    {"AttributeName": "GSI1SK", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            },
            {
                "IndexName": "SeverityIndex",
                "KeySchema": [
                    {"AttributeName": "GSI2PK", "KeyType": "HASH"},
                    {"AttributeName": "GSI2SK", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            },
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    client.get_waiter("table_exists").wait(TableName=table_name)


class DynamoDBService:
    """Query and write security events, alerts, and summary counters."""

    def __init__(self, settings, client=None):
        self.settings = settings
        self.table_name = settings.dynamodb_table
        self.client = client or dynamodb_client(settings)

    def health(self):
        """Return True when the table can be described."""
        try:
            self.client.describe_table(TableName=self.table_name)
            return True
        except Exception:
            logger.exception("DynamoDB health check failed")
            return False

    def put_event_with_alert(self, event, alert):
        """Store an event and, when present, its alert. Reject duplicates."""
        event_item = self._event_item(event)
        lock_item = {
            "PK": "EVENTID#%s" % event["event_id"],
            "SK": "META",
            "entity": "EVENT_LOCK",
            "event_id": event["event_id"],
            "user_id": event["user_id"],
            "timestamp": event["timestamp"],
        }
        writes = [
            self._conditional_put(lock_item),
            self._conditional_put(event_item),
        ]
        if alert:
            writes.append(self._conditional_put(self._alert_lock(alert)))
            writes.append(self._conditional_put(self._alert_item(alert)))
        try:
            self.client.transact_write_items(TransactItems=writes)
        except ClientError as exc:
            if _is_duplicate(exc):
                raise DuplicateEventError(event["event_id"]) from exc
            raise

    def record_event_stats(self, event):
        """Increase summary, daily, and user counters for one stored event."""
        counters = {"total_events": 1}
        type_name = TYPE_COUNTERS.get(event["event_type"])
        severity_name = SEVERITY_COUNTERS.get(event["severity"])
        if type_name:
            counters[type_name] = 1
        if severity_name:
            counters[severity_name] = 1
        self._add_counters("STATS", "SUMMARY", counters)

        day = event["timestamp"][:10]
        day_counters = {"total": 1}
        if event["event_type"] == "LOGIN_SUCCESS":
            day_counters["login_success"] = 1
        elif event["event_type"] == "LOGIN_FAILED":
            day_counters["login_failed"] = 1
        self._add_counters("STATS", "DAY#%s" % day, day_counters)
        self._add_counters(
            "USERS",
            "USER#%s" % event["user_id"],
            {"event_count": 1},
            extra={"user_id": event["user_id"]},
        )

    def record_alert_created(self, status):
        name = "alerts_%s" % status.lower()
        self._add_counters("STATS", "SUMMARY", {"alerts_total": 1, name: 1})

    def record_alert_transition(self, old_status, new_status):
        self._add_counters(
            "STATS",
            "SUMMARY",
            {
                "alerts_%s" % old_status.lower(): -1,
                "alerts_%s" % new_status.lower(): 1,
            },
        )

    def update_notification_status(self, event, alert, status):
        """Persist the SNS result on the event and the alert."""
        self.client.update_item(
            TableName=self.table_name,
            Key={
                "PK": {"S": "USER#%s" % event["user_id"]},
                "SK": {"S": "EVENT#%s#%s" % (event["timestamp"], event["event_id"])},
            },
            UpdateExpression="SET notification_status = :status",
            ExpressionAttributeValues={":status": {"S": status}},
        )
        self.client.update_item(
            TableName=self.table_name,
            Key={
                "PK": {"S": "ALERTS"},
                "SK": {"S": "%s#%s" % (alert["timestamp"], alert["alert_id"])},
            },
            UpdateExpression="SET notification_status = :status",
            ExpressionAttributeValues={":status": {"S": status}},
        )

    def list_user_events_between(self, user_id, start_iso, end_iso):
        """Return events for one user inside an inclusive timestamp window."""
        items = []
        start_key = None
        while len(items) < 500:
            kwargs = {
                "TableName": self.table_name,
                "KeyConditionExpression": "PK = :pk AND SK BETWEEN :start AND :end",
                "ExpressionAttributeValues": {
                    ":pk": {"S": "USER#%s" % user_id},
                    ":start": {"S": "EVENT#%s" % start_iso},
                    ":end": {"S": "EVENT#%s~" % end_iso},
                },
                "Limit": 100,
            }
            if start_key:
                kwargs["ExclusiveStartKey"] = start_key
            response = self.client.query(**kwargs)
            items.extend(response.get("Items", []))
            start_key = response.get("LastEvaluatedKey")
            if not start_key:
                break
        return [self._public_event(_from_item(item)) for item in items]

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
        """Return one page of events using Query, not Scan."""
        index_name, key_expression, values, names = self._event_key(
            user_id, severity, start, end
        )
        filters = []
        if event_type:
            filters.append("#event_type = :event_type")
            names["#event_type"] = "event_type"
            values[":event_type"] = {"S": event_type}
        if severity and user_id:
            filters.append("#severity = :severity")
            names["#severity"] = "severity"
            values[":severity"] = {"S": severity}
        filter_expression = " AND ".join(filters) if filters else None
        page = self._query_page(
            index_name=index_name,
            key_expression=key_expression,
            values=values,
            names=names,
            filter_expression=filter_expression,
            limit=limit,
            cursor=cursor,
            ascending=ascending,
        )
        page["items"] = [self._public_event(item) for item in page["items"]]
        return page

    def get_event(self, user_id, event_id):
        """Load one event with two GetItem calls."""
        lock = self.client.get_item(
            TableName=self.table_name,
            Key={
                "PK": {"S": "EVENTID#%s" % event_id},
                "SK": {"S": "META"},
            },
        ).get("Item")
        lock_item = _from_item(lock)
        if not lock_item or lock_item.get("user_id") != user_id:
            return None
        timestamp = lock_item.get("timestamp")
        if timestamp:
            response = self.client.get_item(
                TableName=self.table_name,
                Key={
                    "PK": {"S": "USER#%s" % user_id},
                    "SK": {"S": "EVENT#%s#%s" % (timestamp, event_id)},
                },
            )
            item = _from_item(response.get("Item"))
            if item:
                return self._public_event(item)
        found = self._find_user_event(user_id, event_id)
        return self._public_event(found) if found else None

    def list_users(self, prefix=""):
        """Return known users from the small USERS partition."""
        response = self.client.query(
            TableName=self.table_name,
            KeyConditionExpression="PK = :pk AND begins_with(SK, :sk)",
            ExpressionAttributeValues={
                ":pk": {"S": "USERS"},
                ":sk": {"S": "USER#"},
            },
        )
        users = []
        for raw in response.get("Items", []):
            item = _from_item(raw)
            user_id = item.get("user_id", "")
            if prefix and not user_id.startswith(prefix):
                continue
            users.append(
                {"user_id": user_id, "event_count": int(item.get("event_count", 0))}
            )
        users.sort(key=lambda entry: entry["user_id"])
        return users

    def query_alerts(
        self,
        severity=None,
        start=None,
        end=None,
        limit=25,
        cursor=None,
    ):
        """Return alert history, newest first."""
        names = {}
        if severity:
            index_name = "SeverityIndex"
            key_expression = "GSI2PK = :pk"
            values = {":pk": {"S": "ALERT#%s" % severity}}
            if start or end:
                key_expression += " AND GSI2SK BETWEEN :start AND :end"
                values[":start"] = {"S": start or "0000"}
                values[":end"] = {"S": (end or "9999") + "~"}
        else:
            index_name = None
            key_expression = "PK = :pk"
            values = {":pk": {"S": "ALERTS"}}
            if start or end:
                key_expression += " AND SK BETWEEN :start AND :end"
                values[":start"] = {"S": start or "0000"}
                values[":end"] = {"S": (end or "9999") + "~"}
        page = self._query_page(
            index_name=index_name,
            key_expression=key_expression,
            values=values,
            names=names,
            filter_expression=None,
            limit=limit,
            cursor=cursor,
            ascending=False,
        )
        page["items"] = [self._public_alert(item) for item in page["items"]]
        return page

    def dashboard(self, recent_events=8, recent_alerts=5):
        """Read counters and the latest events without scanning the table."""
        summary = self._get_summary()
        days = self._query_all_small("STATS", "DAY#")
        events = self.query_events(limit=recent_events, ascending=False)
        alerts = self.query_alerts(limit=recent_alerts)
        timeline = []
        for item in days:
            timeline.append(
                {
                    "date": item["SK"].replace("DAY#", ""),
                    "total": int(item.get("total", 0)),
                    "login_success": int(item.get("login_success", 0)),
                    "login_failed": int(item.get("login_failed", 0)),
                }
            )
        timeline.sort(key=lambda entry: entry["date"])
        return {
            "total_events": int(summary.get("total_events", 0)),
            "login_success": int(summary.get("type_login_success", 0)),
            "login_failed": int(summary.get("type_login_failed", 0)),
            "high": int(summary.get("sev_high", 0)),
            "critical": int(summary.get("sev_critical", 0)),
            "total_alerts": int(summary.get("alerts_total", 0)),
            "alerts_sent": int(summary.get("alerts_sent", 0)),
            "alerts_failed": int(summary.get("alerts_failed", 0)),
            "alerts_disabled": int(summary.get("alerts_disabled", 0)),
            "alerts_pending": int(summary.get("alerts_pending", 0)),
            "by_severity": {
                "LOW": int(summary.get("sev_low", 0)),
                "MEDIUM": int(summary.get("sev_medium", 0)),
                "HIGH": int(summary.get("sev_high", 0)),
                "CRITICAL": int(summary.get("sev_critical", 0)),
            },
            "by_type": {
                "LOGIN_SUCCESS": int(summary.get("type_login_success", 0)),
                "LOGIN_FAILED": int(summary.get("type_login_failed", 0)),
                "PASSWORD_CHANGED": int(summary.get("type_password_changed", 0)),
                "UNAUTHORIZED_ACCESS": int(summary.get("type_unauthorized_access", 0)),
                "SUSPICIOUS_IP_ACTIVITY": int(summary.get("type_suspicious_ip", 0)),
                "MULTIPLE_FAILED_LOGINS": int(summary.get("type_multiple_failed", 0)),
            },
            "over_time": timeline,
            "recent_events": events["items"],
            "recent_alerts": alerts["items"],
        }

    def _find_user_event(self, user_id, event_id):
        start_key = None
        while True:
            kwargs = {
                "TableName": self.table_name,
                "KeyConditionExpression": "PK = :pk AND begins_with(SK, :sk)",
                "FilterExpression": "event_id = :event_id",
                "ExpressionAttributeValues": {
                    ":pk": {"S": "USER#%s" % user_id},
                    ":sk": {"S": "EVENT#"},
                    ":event_id": {"S": event_id},
                },
                "Limit": 50,
            }
            if start_key:
                kwargs["ExclusiveStartKey"] = start_key
            response = self.client.query(**kwargs)
            items = response.get("Items", [])
            if items:
                return _from_item(items[0])
            start_key = response.get("LastEvaluatedKey")
            if not start_key:
                return None

    def _event_key(self, user_id, severity, start, end):
        names = {}
        start_bound = start or "0000"
        end_bound = (end or "9999") + "~"
        if user_id:
            key_expression = "PK = :pk"
            values = {":pk": {"S": "USER#%s" % user_id}}
            if start or end:
                key_expression += " AND SK BETWEEN :start AND :end"
                values[":start"] = {"S": "EVENT#%s" % start_bound}
                values[":end"] = {"S": "EVENT#%s" % end_bound}
            else:
                key_expression += " AND begins_with(SK, :sk)"
                values[":sk"] = {"S": "EVENT#"}
            return None, key_expression, values, names

        if severity:
            key_expression = "GSI2PK = :pk AND GSI2SK BETWEEN :start AND :end"
            values = {
                ":pk": {"S": "SEV#%s" % severity},
                ":start": {"S": start_bound},
                ":end": {"S": end_bound},
            }
            return "SeverityIndex", key_expression, values, names

        key_expression = "GSI1PK = :pk AND GSI1SK BETWEEN :start AND :end"
        values = {
            ":pk": {"S": "EVENT"},
            ":start": {"S": start_bound},
            ":end": {"S": end_bound},
        }
        return "TimeIndex", key_expression, values, names

    def _query_page(
        self,
        index_name,
        key_expression,
        values,
        names,
        filter_expression,
        limit,
        cursor,
        ascending,
    ):
        collected = []
        start_key = _decode_cursor(cursor)
        next_cursor = None
        loops = 0
        while len(collected) < limit and loops < 25:
            loops += 1
            kwargs = {
                "TableName": self.table_name,
                "KeyConditionExpression": key_expression,
                "ExpressionAttributeValues": values,
                "ScanIndexForward": ascending,
                "Limit": max(limit, 25),
            }
            if index_name:
                kwargs["IndexName"] = index_name
            if names:
                kwargs["ExpressionAttributeNames"] = names
            if filter_expression:
                kwargs["FilterExpression"] = filter_expression
            if start_key:
                kwargs["ExclusiveStartKey"] = start_key
            response = self.client.query(**kwargs)
            raw_items = response.get("Items", [])
            last_key = response.get("LastEvaluatedKey")
            for index, raw in enumerate(raw_items):
                item = _from_item(raw)
                if item.get("entity") not in (None, "EVENT", "ALERT"):
                    continue
                if filter_expression and not self._matches_after_read(item, values):
                    continue
                collected.append(item)
                if len(collected) == limit:
                    if index < len(raw_items) - 1:
                        next_cursor = _encode_cursor(
                            _exclusive_key(raw, index_name)
                        )
                    else:
                        next_cursor = _encode_cursor(last_key)
                    return {"items": collected, "next_cursor": next_cursor}
            if not last_key:
                return {"items": collected, "next_cursor": None}
            start_key = last_key
        if start_key and len(collected) >= limit:
            next_cursor = _encode_cursor(start_key)
        return {"items": collected, "next_cursor": next_cursor}

    def _matches_after_read(self, item, values):
        """FilterExpression already ran. This guard skips non-event rows."""
        if ":event_type" in values:
            expected = values[":event_type"]["S"]
            if item.get("event_type") != expected:
                return False
        return item.get("entity") in ("EVENT", "ALERT")

    def _get_summary(self):
        response = self.client.get_item(
            TableName=self.table_name,
            Key={"PK": {"S": "STATS"}, "SK": {"S": "SUMMARY"}},
        )
        return _from_item(response.get("Item")) or {}

    def _query_all_small(self, pk, sk_prefix):
        response = self.client.query(
            TableName=self.table_name,
            KeyConditionExpression="PK = :pk AND begins_with(SK, :sk)",
            ExpressionAttributeValues={
                ":pk": {"S": pk},
                ":sk": {"S": sk_prefix},
            },
        )
        return [_from_item(item) for item in response.get("Items", [])]

    def _add_counters(self, pk, sk, counters, extra=None):
        names = {}
        values = {}
        parts = []
        for index, (name, amount) in enumerate(counters.items()):
            placeholder = "#c%d" % index
            amount_key = ":a%d" % index
            names[placeholder] = name
            values[amount_key] = {"N": str(int(amount))}
            parts.append("%s %s" % (placeholder, amount_key))
        update = "ADD " + ", ".join(parts)
        if extra:
            sets = []
            for index, (name, amount) in enumerate(extra.items()):
                placeholder = "#s%d" % index
                amount_key = ":s%d" % index
                names[placeholder] = name
                values[amount_key] = {"S": str(amount)}
                sets.append("%s = %s" % (placeholder, amount_key))
            update += " SET " + ", ".join(sets)
        self.client.update_item(
            TableName=self.table_name,
            Key={"PK": {"S": pk}, "SK": {"S": sk}},
            UpdateExpression=update,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )

    def _conditional_put(self, payload):
        return {
            "Put": {
                "TableName": self.table_name,
                "Item": _to_item(payload),
                "ConditionExpression": "attribute_not_exists(PK)",
            }
        }

    def _event_item(self, event):
        timestamp = event["timestamp"]
        event_id = event["event_id"]
        item = {
            "PK": "USER#%s" % event["user_id"],
            "SK": "EVENT#%s#%s" % (timestamp, event_id),
            "GSI1PK": "EVENT",
            "GSI1SK": "%s#%s" % (timestamp, event_id),
            "GSI2PK": "SEV#%s" % event["severity"],
            "GSI2SK": "%s#%s" % (timestamp, event_id),
            "entity": "EVENT",
            "event_id": event_id,
            "user_id": event["user_id"],
            "timestamp": timestamp,
            "event_type": event["event_type"],
            "ip_address": event["ip_address"],
            "severity": event["severity"],
            "description": event["description"],
            "detection_reason": event.get("detection_reason", ""),
            "source": event.get("source", "upload"),
            "notification_status": event.get("notification_status", "NOT_REQUIRED"),
            "original_event": event.get("original_event") or {},
        }
        if event.get("alert_id"):
            item["alert_id"] = event["alert_id"]
        return item

    def _alert_item(self, alert):
        return {
            "PK": "ALERTS",
            "SK": "%s#%s" % (alert["timestamp"], alert["alert_id"]),
            "GSI2PK": "ALERT#%s" % alert["severity"],
            "GSI2SK": "%s#%s" % (alert["timestamp"], alert["alert_id"]),
            "entity": "ALERT",
            "alert_id": alert["alert_id"],
            "event_id": alert["event_id"],
            "user_id": alert["user_id"],
            "severity": alert["severity"],
            "message": alert["message"],
            "timestamp": alert["timestamp"],
            "notification_status": alert["notification_status"],
            "event_type": alert.get("event_type", ""),
        }

    def _alert_lock(self, alert):
        return {
            "PK": "ALERTID#%s" % alert["alert_id"],
            "SK": "META",
            "entity": "ALERT_LOCK",
            "alert_id": alert["alert_id"],
        }

    def _public_event(self, item):
        if not item:
            return None
        original = item.get("original_event") or {}
        if isinstance(original, str):
            try:
                original = json.loads(original)
            except json.JSONDecodeError:
                original = {"raw": original}
        return {
            "event_id": item.get("event_id", ""),
            "user_id": item.get("user_id", ""),
            "timestamp": item.get("timestamp", ""),
            "event_type": item.get("event_type", ""),
            "ip_address": item.get("ip_address", ""),
            "severity": item.get("severity", ""),
            "description": item.get("description", ""),
            "detection_reason": item.get("detection_reason", ""),
            "original_event": original,
            "source": item.get("source", ""),
            "notification_status": item.get("notification_status", "NOT_REQUIRED"),
            "alert_id": item.get("alert_id", ""),
        }

    def _public_alert(self, item):
        return {
            "alert_id": item.get("alert_id", ""),
            "event_id": item.get("event_id", ""),
            "user_id": item.get("user_id", ""),
            "severity": item.get("severity", ""),
            "message": item.get("message", ""),
            "timestamp": item.get("timestamp", ""),
            "notification_status": item.get("notification_status", ""),
            "event_type": item.get("event_type", ""),
        }

    def get_ip_geo(self, ip_address):
        """Fetch cached IP geolocation metadata from DynamoDB using GetItem."""
        try:
            response = self.client.get_item(
                TableName=self.table_name,
                Key={"PK": {"S": "IPGEO#%s" % ip_address}, "SK": {"S": "META"}},
            )
            return _from_item(response.get("Item"))
        except Exception:
            logger.exception("Failed to read IP geo cache for %s", ip_address)
            return None

    def put_ip_geo(self, ip_address, geo):
        """Store IP geolocation metadata in DynamoDB."""
        payload = {
            "PK": "IPGEO#%s" % ip_address,
            "SK": "META",
            "entity": "IP_GEO",
            "ip_address": ip_address,
            "city": geo.get("city", ""),
            "country": geo.get("country", ""),
            "latitude": geo.get("latitude"),
            "longitude": geo.get("longitude"),
            "location_source": geo.get("location_source", ""),
            "is_simulated": bool(geo.get("is_simulated", False)),
            "label": geo.get("label", ""),
        }
        try:
            self.client.put_item(TableName=self.table_name, Item=_to_item(payload))
        except Exception:
            logger.exception("Failed to cache IP geo metadata for %s", ip_address)


def _exclusive_key(raw_item, index_name):
    key = {"PK": raw_item["PK"], "SK": raw_item["SK"]}
    if index_name == "TimeIndex":
        key["GSI1PK"] = raw_item["GSI1PK"]
        key["GSI1SK"] = raw_item["GSI1SK"]
    elif index_name == "SeverityIndex":
        key["GSI2PK"] = raw_item["GSI2PK"]
        key["GSI2SK"] = raw_item["GSI2SK"]
    return key


def _is_duplicate(exc):
    code = exc.response.get("Error", {}).get("Code", "")
    if code != "TransactionCanceledException":
        return False
    reasons = exc.response.get("CancellationReasons", [])
    if any(reason.get("Code") == "ConditionalCheckFailed" for reason in reasons):
        return True
    message = exc.response.get("Error", {}).get("Message", "")
    return "ConditionalCheckFailed" in message


def window_start_iso(timestamp, minutes):
    """Return the UTC timestamp `minutes` before an ISO timestamp."""
    parsed = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    started = parsed - timedelta(minutes=minutes)
    return started.strftime("%Y-%m-%dT%H:%M:%SZ")
