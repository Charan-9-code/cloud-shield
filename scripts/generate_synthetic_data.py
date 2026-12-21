"""Write deterministic sample_logs.csv and sample_logs.json.

    python scripts/generate_synthetic_data.py
    python scripts/generate_synthetic_data.py --count 120 --seed 42
"""

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.services.synthetic_data import generate_raw_events

ROOT = Path(__file__).resolve().parents[1]
FIELDS = ["event_id", "user_id", "timestamp", "event_type", "ip_address", "severity", "description"]


def main():
    parser = argparse.ArgumentParser(description="Write synthetic CC0502 sample logs.")
    parser.add_argument("--count", type=int, default=120)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    events = generate_raw_events(count=args.count, seed=args.seed)
    data_dir = ROOT / "data"
    data_dir.mkdir(exist_ok=True)

    json_path = data_dir / "sample_logs.json"
    csv_path = data_dir / "sample_logs.csv"
    json_path.write_text(json.dumps(events, indent=2), encoding="utf-8")
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(events)
    print("Wrote %d events" % len(events))
    print(json_path)
    print(csv_path)


if __name__ == "__main__":
    main()
