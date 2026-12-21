"""Continuous synthetic security event generator for CC0502.

Appends realistic simulated security events to the active CSV store every
N seconds (default 5s) with a single-instance PID lockfile, consistent
IP-to-city mapping, and graceful Ctrl+C shutdown.

Usage:
    python scripts/security_event_generator.py
    python scripts/security_event_generator.py --interval 5
    python scripts/security_event_generator.py --once --count 3
"""

import argparse
import csv
import hashlib
import io
import os
import random
import signal
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

from backend.config import load_settings
from backend.services.csv_service import ACTIVE_DATASET_FILENAME, CSV_FIELDS, UPLOADED_FILENAME
from backend.services.ip_geolocation_service import SIMULATED_INDIAN_LOCATIONS

INDIAN_USERS = [
    "aarav.sharma",
    "ananya.iyer",
    "vivaan.gupta",
    "sneha.desai",
    "karthik.bhat",
    "priya.nair",
    "rohan.verma",
    "ishita.nair",
    "manav.jain",
    "pooja.shah",
    "neha.banerjee",
    "arjun.mehta",
]

USER_NORMAL_IPS = {
    user: "10.20.%d.%d" % ((idx // 10) + 1, (idx * 7) % 200 + 10)
    for idx, user in enumerate(INDIAN_USERS)
}

SUSPICIOUS_IPS = [
    "203.0.113.50",
    "198.51.100.23",
    "192.0.2.77",
    "10.99.45.201",
    "172.16.88.14",
]

EVENT_TEMPLATES = [
    ("Successful Login", "LOW", "Success", "User authenticated successfully", 48),
    ("Failed Login", "MEDIUM", "Failed", "Incorrect password entered", 22),
    ("Suspicious Login Attempt", "HIGH", "Blocked", "Login attempt from unusual IP or off-hours pattern", 8),
    ("Unauthorized Access", "CRITICAL", "Blocked", "Access to a restricted resource was denied", 5),
    ("Multiple Failed Login Attempts", "HIGH", "Failed", "Repeated failed authentication attempts detected", 6),
    ("Unusual Access Activity", "HIGH", "Blocked", "Anomalous resource access outside baseline", 4),
    ("Privilege Escalation Alert", "CRITICAL", "Blocked", "Unauthorized administrative privilege request", 3),
    ("Suspicious IP Activity", "HIGH", "Blocked", "Activity observed from watchlisted IP address", 4),
]

_STOP_REQUESTED = False


def _handle_signal(signum, frame):
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def _pid_alive(pid):
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def acquire_lock(lock_path):
    """Acquire a PID lockfile so multiple generators cannot run concurrently."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if lock_path.exists():
        try:
            existing_pid = int(lock_path.read_text(encoding="utf-8").strip())
        except (ValueError, OSError):
            existing_pid = -1
        if existing_pid != os.getpid() and _pid_alive(existing_pid):
            raise RuntimeError(
                "Another security_event_generator.py process is already running (PID %d)."
                % existing_pid
            )
    lock_path.write_text(str(os.getpid()), encoding="utf-8")


def release_lock(lock_path):
    try:
        if lock_path.exists() and lock_path.read_text(encoding="utf-8").strip() == str(os.getpid()):
            lock_path.unlink()
    except OSError:
        pass


def _geo_for_ip(ip_address):
    digest = hashlib.sha256(ip_address.encode("utf-8")).digest()
    loc = SIMULATED_INDIAN_LOCATIONS[digest[0] % len(SIMULATED_INDIAN_LOCATIONS)]
    return loc["city"], "India (Simulated)"


def build_simulated_event(rng=None):
    """Create one unique simulated security event with consistent IP geolocation."""
    rng = rng or random
    names, severities, statuses, descriptions, weights = zip(*EVENT_TEMPLATES)
    idx = rng.choices(range(len(EVENT_TEMPLATES)), weights=weights, k=1)[0]
    event_name = names[idx]
    severity = severities[idx]
    status = statuses[idx]
    base_desc = descriptions[idx]

    user_id = rng.choice(INDIAN_USERS)
    if severity in {"HIGH", "CRITICAL"} and rng.random() < 0.7:
        ip_address = rng.choice(SUSPICIOUS_IPS)
    else:
        ip_address = USER_NORMAL_IPS[user_id]

    city, country = _geo_for_ip(ip_address)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    event_id = "LIVE-%s" % uuid.uuid4().hex[:10].upper()

    return {
        "event_id": event_id,
        "user_id": user_id,
        "timestamp": now_utc,
        "event_type": event_name,
        "ip_address": ip_address,
        "severity": severity.upper(),
        "status": status,
        "city": city,
        "country": country,
        "description": "[Simulated · %s, %s · %s] %s" % (city, country, status, base_desc),
    }


def append_event_to_csv(data_dir, event):
    """Safely append one event row to active_dataset.csv or uploaded_logs.csv."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    active_file = data_dir / ACTIVE_DATASET_FILENAME
    target_file = active_file if active_file.exists() else (data_dir / UPLOADED_FILENAME)

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    write_header = not target_file.exists() or target_file.stat().st_size == 0
    if write_header:
        writer.writeheader()
    writer.writerow({field: event.get(field, "") for field in CSV_FIELDS})
    payload = buf.getvalue()

    with target_file.open("a", encoding="utf-8", newline="") as handle:
        handle.write(payload)
        handle.flush()
    return target_file


def main():
    parser = argparse.ArgumentParser(description="CC0502 live synthetic security event generator.")
    parser.add_argument(
        "--interval",
        type=float,
        default=float(os.environ.get("GENERATOR_INTERVAL_SECONDS", "5")),
        help="Seconds between generated events (default: 5).",
    )
    parser.add_argument("--once", action="store_true", help="Generate batch once and exit.")
    parser.add_argument("--count", type=int, default=1, help="Events per cycle (default: 1).")
    args = parser.parse_args()

    interval = max(1.0, args.interval)
    count = max(1, min(20, args.count))

    settings = load_settings()
    data_dir = Path(settings.csv_data_dir)
    lock_path = data_dir / ".generator.lock"

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        acquire_lock(lock_path)
    except RuntimeError as exc:
        print("Error:", exc, file=sys.stderr)
        sys.exit(1)

    print(
        "CC0502 Live Synthetic Event Generator started (interval=%.1fs, dir=%s). Press Ctrl+C to stop."
        % (interval, data_dir)
    )
    try:
        while not _STOP_REQUESTED:
            for _ in range(count):
                event = build_simulated_event()
                target = append_event_to_csv(data_dir, event)
                print(
                    "[%s] %s | %s | %s | %s | %s -> %s"
                    % (
                        event["timestamp"],
                        event["event_id"],
                        event["user_id"],
                        event["event_type"],
                        event["severity"],
                        event["city"],
                        target.name,
                    )
                )
            if args.once:
                break
            slept = 0.0
            while slept < interval and not _STOP_REQUESTED:
                step = min(0.5, interval - slept)
                time.sleep(step)
                slept += step
    finally:
        release_lock(lock_path)
        print("Generator stopped cleanly.")


if __name__ == "__main__":
    main()
