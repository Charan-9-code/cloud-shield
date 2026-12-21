"""IP address geolocation service with MaxMind GeoLite2 and simulated Indian locations.

Safety rules:
- Private, loopback, link-local, multicast, and unspecified IP addresses are
  NEVER sent to real geolocation.
- Documentation-only / reserved synthetic IP ranges (e.g. 192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24) are NEVER treated as real geo locations.
- Synthetic/private/reserved IPs are deterministically mapped to clearly
  labelled simulated Indian locations (Hyderabad, Mumbai, Bengaluru, Chennai, Delhi).
- Eligible public IPs use MaxMind GeoLite2 (when GEOLITE2_DB_PATH is configured)
  for approximate coordinates, cached in memory and in DynamoDB (when active).
"""

import hashlib
import ipaddress
import logging
import threading
from collections import defaultdict
from pathlib import Path

try:
    import geoip2.database
    import geoip2.errors
except ImportError:  # pragma: no cover
    geoip2 = None

logger = logging.getLogger("cc0502.geo")

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SIMULATED_INDIAN_LOCATIONS = [
    {"city": "Hyderabad", "country": "India (Simulated)", "latitude": 17.3850, "longitude": 78.4867},
    {"city": "Mumbai", "country": "India (Simulated)", "latitude": 19.0760, "longitude": 72.8777},
    {"city": "Bengaluru", "country": "India (Simulated)", "latitude": 12.9716, "longitude": 77.5946},
    {"city": "Chennai", "country": "India (Simulated)", "latitude": 13.0827, "longitude": 80.2707},
    {"city": "Delhi", "country": "India (Simulated)", "latitude": 28.6139, "longitude": 77.2090},
]

DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

_GEO_LOCK = threading.Lock()
_GEO_CACHE = {}


def _is_non_public_or_synthetic(ip_obj):
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    return any(ip_obj in net for net in DOCUMENTATION_NETWORKS)


def _simulated_location(ip_str):
    digest = hashlib.sha256(ip_str.encode("utf-8")).digest()
    loc = SIMULATED_INDIAN_LOCATIONS[digest[0] % len(SIMULATED_INDIAN_LOCATIONS)]
    return {
        "ip_address": ip_str,
        "city": loc["city"],
        "country": loc["country"],
        "latitude": loc["latitude"],
        "longitude": loc["longitude"],
        "location_source": "SIMULATED",
        "is_simulated": True,
        "label": "%s (Simulated Location for Synthetic/Private IP)" % loc["city"],
    }


def _lookup_geolite2(ip_str, db_path):
    if not db_path or geoip2 is None:
        return None
    path = Path(db_path)
    if not path.is_file():
        return None
    try:
        with geoip2.database.Reader(str(path)) as reader:
            record = reader.city(ip_str)
            lat = record.location.latitude
            lon = record.location.longitude
            if lat is None or lon is None:
                return None
            city = record.city.name or "Approximate City"
            country = record.country.name or "Unknown Country"
            return {
                "ip_address": ip_str,
                "city": city,
                "country": country,
                "latitude": round(float(lat), 4),
                "longitude": round(float(lon), 4),
                "location_source": "GEOLITE2_APPROXIMATE",
                "is_simulated": False,
                "label": "%s, %s (Approximate GeoLite2 IP Location)" % (city, country),
            }
    except Exception:
        return None


def resolve_ip_location(ip_str, db=None, geolite2_db_path=""):
    """Resolve an IP address safely with in-memory and optional DynamoDB caching."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return {
            "ip_address": str(ip_str),
            "city": "",
            "country": "",
            "latitude": None,
            "longitude": None,
            "location_source": "INVALID",
            "is_simulated": False,
            "label": "Invalid IP address",
        }

    normalized_ip = str(ip_obj)
    with _GEO_LOCK:
        if normalized_ip in _GEO_CACHE:
            return _GEO_CACHE[normalized_ip]

    if _is_non_public_or_synthetic(ip_obj):
        geo = _simulated_location(normalized_ip)
        with _GEO_LOCK:
            _GEO_CACHE[normalized_ip] = geo
        return geo

    # Eligible public IP: check DynamoDB cache first when available
    if db is not None and hasattr(db, "get_ip_geo"):
        cached = db.get_ip_geo(normalized_ip)
        if cached and cached.get("latitude") is not None and cached.get("longitude") is not None:
            geo = {
                "ip_address": normalized_ip,
                "city": cached.get("city", ""),
                "country": cached.get("country", ""),
                "latitude": float(cached["latitude"]),
                "longitude": float(cached["longitude"]),
                "location_source": cached.get("location_source", "GEOLITE2_APPROXIMATE"),
                "is_simulated": bool(cached.get("is_simulated", False)),
                "label": cached.get("label", ""),
            }
            with _GEO_LOCK:
                _GEO_CACHE[normalized_ip] = geo
            return geo

    geo = _lookup_geolite2(normalized_ip, geolite2_db_path)
    if geo is None:
        geo = {
            "ip_address": normalized_ip,
            "city": "",
            "country": "",
            "latitude": None,
            "longitude": None,
            "location_source": "GEOLITE2_UNAVAILABLE",
            "is_simulated": False,
            "label": "Public IP (GeoLite2 database not configured)",
        }
    else:
        if db is not None and hasattr(db, "put_ip_geo"):
            db.put_ip_geo(normalized_ip, geo)

    with _GEO_LOCK:
        _GEO_CACHE[normalized_ip] = geo
    return geo


def build_geo_map(db, settings, user_id=None, severity=None, start=None, end=None):
    """Aggregate filtered events into map markers grouped by resolved location."""
    events = []
    cursor = None
    while True:
        page = db.query_events(
            user_id=user_id,
            severity=severity,
            start=start,
            end=end,
            limit=100,
            cursor=cursor,
            ascending=False,
        )
        events.extend(page.get("items", []))
        cursor = page.get("next_cursor")
        if not cursor:
            break

    groups = defaultdict(lambda: {"events": [], "ips": set(), "users": set(), "max_sev": "LOW"})
    unmapped = 0
    simulated_count = 0
    geolite2_count = 0

    for event in events:
        geo = resolve_ip_location(
            event.get("ip_address", ""),
            db=db,
            geolite2_db_path=getattr(settings, "geolite2_db_path", ""),
        )
        if geo["latitude"] is None or geo["longitude"] is None:
            unmapped += 1
            continue

        if geo["is_simulated"]:
            simulated_count += 1
        else:
            geolite2_count += 1

        key = (geo["city"], geo["latitude"], geo["longitude"], geo["location_source"])
        grp = groups[key]
        grp["geo"] = geo
        grp["ips"].add(event["ip_address"])
        grp["users"].add(event["user_id"])
        if SEVERITY_RANK.get(event["severity"], 1) > SEVERITY_RANK.get(grp["max_sev"], 1):
            grp["max_sev"] = event["severity"]
        grp["events"].append(
            {
                "event_id": event["event_id"],
                "user_id": event["user_id"],
                "ip_address": event["ip_address"],
                "event_type": event["event_type"],
                "severity": event["severity"],
                "timestamp": event["timestamp"],
                "description": event["description"],
            }
        )

    markers = []
    for grp in groups.values():
        geo = grp["geo"]
        markers.append(
            {
                "city": geo["city"],
                "country": geo["country"],
                "latitude": geo["latitude"],
                "longitude": geo["longitude"],
                "location_source": geo["location_source"],
                "is_simulated": geo["is_simulated"],
                "label": geo["label"],
                "event_count": len(grp["events"]),
                "max_severity": grp["max_sev"],
                "unique_ips": sorted(grp["ips"])[:20],
                "unique_users": sorted(grp["users"])[:20],
                "events": grp["events"][:100],
            }
        )

    markers.sort(key=lambda m: (-m["event_count"], m["city"]))
    return {
        "markers": markers,
        "summary": {
            "total_events": len(events),
            "mapped_events": simulated_count + geolite2_count,
            "simulated_events": simulated_count,
            "geolite2_events": geolite2_count,
            "unmapped_events": unmapped,
            "marker_count": len(markers),
        },
    }
