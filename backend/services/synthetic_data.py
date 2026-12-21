"""Deterministic synthetic security logs.

The same seed and count always produce the same events. The first records
are fixed scenarios so detection rules can be demonstrated reliably:

- alice has six failed logins inside six minutes.
- david has four failed logins spaced twenty minutes apart.
- bob has an unauthorized access event.
- carol signs in from an address on the default suspicious IP list.

No real customer logs are used.
"""

import random

SCENARIO_EVENTS = [
    {
        "event_id": "EVT1001",
        "user_id": "alice",
        "timestamp": "2026-12-18T14:00:00Z",
        "event_type": "Failed Login",
        "ip_address": "10.0.0.8",
        "severity": "LOW",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1002",
        "user_id": "alice",
        "timestamp": "2026-12-18T14:01:00Z",
        "event_type": "Login Failure",
        "ip_address": "10.0.0.8",
        "severity": "LOW",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1003",
        "user_id": "alice",
        "timestamp": "2026-12-18T14:02:00Z",
        "event_type": "Unsuccessful Login",
        "ip_address": "10.0.0.8",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1004",
        "user_id": "alice",
        "timestamp": "2026-12-18T14:03:00Z",
        "event_type": "LOGIN_FAILED",
        "ip_address": "10.0.0.8",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1005",
        "user_id": "alice",
        "timestamp": "2026-12-18T14:04:00Z",
        "event_type": "LOGIN_FAILED",
        "ip_address": "10.0.0.8",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1006",
        "user_id": "alice",
        "timestamp": "2026-12-18T14:05:00Z",
        "event_type": "LOGIN_FAILED",
        "ip_address": "10.0.0.8",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1007",
        "user_id": "david",
        "timestamp": "2026-12-16T10:00:00Z",
        "event_type": "LOGIN_FAILED",
        "ip_address": "192.168.1.42",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1008",
        "user_id": "david",
        "timestamp": "2026-12-16T10:20:00Z",
        "event_type": "LOGIN_FAILED",
        "ip_address": "192.168.1.42",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1009",
        "user_id": "david",
        "timestamp": "2026-12-16T10:40:00Z",
        "event_type": "LOGIN_FAILED",
        "ip_address": "192.168.1.42",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1010",
        "user_id": "david",
        "timestamp": "2026-12-16T11:00:00Z",
        "event_type": "LOGIN_FAILED",
        "ip_address": "192.168.1.42",
        "severity": "MEDIUM",
        "description": "Incorrect password entered",
    },
    {
        "event_id": "EVT1011",
        "user_id": "bob",
        "timestamp": "2026-12-19T02:14:00Z",
        "event_type": "UNAUTHORIZED_ACCESS",
        "ip_address": "203.0.113.10",
        "severity": "HIGH",
        "description": "Access to a restricted admin page was denied",
    },
    {
        "event_id": "EVT1012",
        "user_id": "carol",
        "timestamp": "2026-12-17T11:05:00Z",
        "event_type": "LOGIN_SUCCESS",
        "ip_address": "203.0.113.50",
        "severity": "LOW",
        "description": "User signed in from a new address",
    },
    {
        "event_id": "EVT1013",
        "user_id": "carol",
        "timestamp": "2026-12-17T11:06:00Z",
        "event_type": "Suspicious IP Activity",
        "ip_address": "203.0.113.50",
        "severity": "MEDIUM",
        "description": "Sign-in address is on the suspicious IP list",
    },
    {
        "event_id": "EVT1014",
        "user_id": "henry",
        "timestamp": "2026-12-15T08:00:00Z",
        "event_type": "Password Changed",
        "ip_address": "172.16.4.12",
        "severity": "LOW",
        "description": "Password updated by the account owner",
    },
    {
        "event_id": "EVT1015",
        "user_id": "john",
        "timestamp": "2026-12-12T09:30:00Z",
        "event_type": "LOGIN_SUCCESS",
        "ip_address": "192.168.1.10",
        "severity": "LOW",
        "description": "User signed in during office hours",
    },
    {
        "event_id": "EVT1016",
        "user_id": "emma",
        "timestamp": "2026-12-11T16:45:00Z",
        "event_type": "PASSWORD_CHANGED",
        "ip_address": "10.1.1.55",
        "severity": "LOW",
        "description": "Password updated by the account owner",
    },
    {
        "event_id": "EVT1017",
        "user_id": "frank",
        "timestamp": "2026-12-14T19:12:00Z",
        "event_type": "SUSPICIOUS_IP_ACTIVITY",
        "ip_address": "198.51.100.23",
        "severity": "HIGH",
        "description": "Activity seen from a watchlisted address",
    },
    {
        "event_id": "EVT1018",
        "user_id": "irene",
        "timestamp": "2026-12-20T23:11:00Z",
        "event_type": "Access Denied",
        "ip_address": "192.0.2.77",
        "severity": "MEDIUM",
        "description": "Access to a restricted report was denied",
    },
    {
        "event_id": "EVT1019",
        "user_id": "grace",
        "timestamp": "2026-12-09T07:40:00Z",
        "event_type": "LOGIN_SUCCESS",
        "ip_address": "10.8.0.14",
        "severity": "LOW",
        "description": "User signed in during office hours",
    },
    {
        "event_id": "EVT1020",
        "user_id": "john",
        "timestamp": "2026-12-21T09:05:00Z",
        "event_type": "LOGIN_SUCCESS",
        "ip_address": "192.168.1.10",
        "severity": "LOW",
        "description": "User signed in during office hours",
    },
]

USERS = (
    "john",
    "alice",
    "bob",
    "carol",
    "david",
    "emma",
    "frank",
    "grace",
    "henry",
    "irene",
)

OFFICE_IPS = (
    "192.168.1.10",
    "192.168.1.15",
    "10.0.0.21",
    "172.16.4.30",
    "192.168.10.4",
    "10.1.1.55",
    "10.8.0.14",
    "172.16.4.12",
)

WATCHLIST_IPS = ("203.0.113.50", "198.51.100.23", "192.0.2.77")

EVENT_WEIGHTS = (
    ("LOGIN_SUCCESS", 55),
    ("LOGIN_FAILED", 22),
    ("PASSWORD_CHANGED", 8),
    ("UNAUTHORIZED_ACCESS", 5),
    ("SUSPICIOUS_IP_ACTIVITY", 6),
    ("MULTIPLE_FAILED_LOGINS", 4),
)

DESCRIPTIONS = {
    "LOGIN_SUCCESS": (
        "User signed in during office hours",
        "User signed in from a known office address",
    ),
    "LOGIN_FAILED": (
        "Incorrect password entered",
        "Sign-in was rejected",
    ),
    "PASSWORD_CHANGED": ("Password updated by the account owner",),
    "UNAUTHORIZED_ACCESS": (
        "Access to a restricted admin page was denied",
        "Access to a restricted report was denied",
    ),
    "SUSPICIOUS_IP_ACTIVITY": ("Activity seen from a watchlisted address",),
    "MULTIPLE_FAILED_LOGINS": (
        "Repeated failed sign-in attempts were reported by the source system",
    ),
}


def _weighted_type(rng):
    roll = rng.randint(1, sum(weight for _, weight in EVENT_WEIGHTS))
    cursor = 0
    for event_type, weight in EVENT_WEIGHTS:
        cursor += weight
        if roll <= cursor:
            return event_type
    return "LOGIN_SUCCESS"


def _filler_event(rng, seed, sequence):
    event_type = _weighted_type(rng)
    day = rng.randint(1, 20)
    hour = rng.randint(0, 23)
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    if event_type in ("SUSPICIOUS_IP_ACTIVITY", "MULTIPLE_FAILED_LOGINS"):
        address = rng.choice(WATCHLIST_IPS)
    elif event_type == "UNAUTHORIZED_ACCESS":
        address = "203.0.113.10"
    elif rng.random() < 0.08:
        address = rng.choice(WATCHLIST_IPS)
    else:
        address = rng.choice(OFFICE_IPS)

    return {
        "event_id": "EVS%04d%04d" % (seed, sequence),
        "user_id": rng.choice(USERS),
        "timestamp": "2026-12-%02dT%02d:%02d:%02dZ" % (day, hour, minute, second),
        "event_type": event_type,
        "ip_address": address,
        "severity": "LOW",
        "description": rng.choice(DESCRIPTIONS[event_type]),
    }


def generate_raw_events(count=120, seed=42):
    """Return `count` raw events. The first events are the fixed scenarios."""
    if count < 1:
        raise ValueError("count must be at least 1")
    if count <= len(SCENARIO_EVENTS):
        return [dict(event) for event in SCENARIO_EVENTS[:count]]

    events = [dict(event) for event in SCENARIO_EVENTS]
    rng = random.Random(seed)
    sequence = 1
    while len(events) < count:
        events.append(_filler_event(rng, seed, sequence))
        sequence += 1
    return events
