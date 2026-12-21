"""Create the SecurityEvents table if it does not already exist.

Run from the project root after .env is configured:

    python scripts/create_table.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.config import load_settings
from backend.services.dynamodb_service import ensure_table


def main():
    settings = load_settings()
    ensure_table(settings, create_if_missing=True)
    print("Table is ready:", settings.dynamodb_table)
    print("Mode:", settings.database_mode)
    print("Region:", settings.aws_region)
    if settings.dynamodb_endpoint_url:
        print("Endpoint:", settings.dynamodb_endpoint_url)
    else:
        print("Endpoint: Amazon DynamoDB")


if __name__ == "__main__":
    main()
