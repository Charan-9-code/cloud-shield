"""Parse uploaded CSV and JSON security logs.

The original filename is not trusted. Callers pass an extension they have
already checked, and this module only reads the file bytes.
"""

import csv
import io
import json

from backend.errors import AppError

HEADER_MAP = {
    "event_id": "event_id",
    "eventid": "event_id",
    "id": "event_id",
    "user_id": "user_id",
    "userid": "user_id",
    "user": "user_id",
    "username": "user_id",
    "timestamp": "timestamp",
    "time": "timestamp",
    "event_time": "timestamp",
    "datetime": "timestamp",
    "event_type": "event_type",
    "eventtype": "event_type",
    "event": "event_type",
    "type": "event_type",
    "ip_address": "ip_address",
    "ipaddress": "ip_address",
    "ip": "ip_address",
    "source_ip": "ip_address",
    "severity": "severity",
    "level": "severity",
    "description": "description",
    "message": "description",
    "desc": "description",
}

REQUIRED_HEADERS = ("event_id", "user_id", "timestamp", "event_type", "ip_address", "description")


def parse_upload(content, extension, max_records):
    """Return parsed row dictionaries and row-level errors.

    Each record has the shape {"record": <number>, "data": <dict>}.
    """
    if not content:
        raise AppError("The file is empty.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AppError("The file must be UTF-8 text.") from exc

    if extension == "csv":
        records, errors = _parse_csv(text, max_records)
    elif extension == "json":
        records, errors = _parse_json(text, max_records)
    else:
        raise AppError("Only .csv and .json files are accepted.")

    if len(records) + len(errors) > max_records:
        raise AppError("The file has more than %d records." % max_records)
    return {"records": records, "errors": errors}


def _canonical_row(raw_row):
    data = {}
    extras = {}
    for key, value in raw_row.items():
        if key is None:
            continue
        header = " ".join(str(key).strip().lower().replace("-", " ").split()).replace(" ", "_")
        target = HEADER_MAP.get(header)
        if isinstance(value, str):
            value = value.strip()
        if target:
            data[target] = value
        elif value not in ("", None):
            extras[str(key).strip()] = value
    if extras:
        data["_extra"] = extras
    return data


def _parse_csv(text, max_records):
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise AppError("The CSV file needs a header row.")

    found = set()
    for field in reader.fieldnames:
        header = " ".join(str(field).strip().lower().replace("-", " ").split()).replace(" ", "_")
        mapped = HEADER_MAP.get(header)
        if mapped:
            found.add(mapped)
    missing = [name for name in REQUIRED_HEADERS if name not in found]
    if missing:
        raise AppError(
            "The CSV header is missing: %s." % ", ".join(missing)
        )

    records = []
    errors = []
    for index, row in enumerate(reader, start=2):
        if index - 1 > max_records:
            raise AppError("The file has more than %d records." % max_records)
        if row is None or not any(value not in (None, "") for value in row.values()):
            continue
        records.append({"record": index, "data": _canonical_row(row)})
    return records, errors


def _parse_json(text, max_records):
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AppError("The JSON file could not be parsed: %s." % exc.msg) from exc

    if isinstance(payload, dict):
        if isinstance(payload.get("events"), list):
            rows = payload["events"]
        elif isinstance(payload.get("logs"), list):
            rows = payload["logs"]
        elif "user_id" in payload or "user" in payload or "event_type" in payload:
            rows = [payload]
        else:
            raise AppError(
                "JSON must be a list of events, or an object with an events list."
            )
    elif isinstance(payload, list):
        rows = payload
    else:
        raise AppError("JSON must be a list of event objects.")

    if len(rows) > max_records:
        raise AppError("The file has more than %d records." % max_records)

    records = []
    errors = []
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            errors.append(
                {
                    "record": index,
                    "event_id": "",
                    "message": "Each JSON event must be an object.",
                }
            )
            continue
        records.append({"record": index, "data": _canonical_row(row)})
    return records, errors
