"""Environment-based settings.

Local DynamoDB and real Amazon DynamoDB use the same setting names.
Choose the target with DYNAMODB_ENDPOINT_URL:

- Set it to http://localhost:8000 to use DynamoDB Local.
- Leave it empty to use Amazon DynamoDB in AWS_REGION.

AWS access keys are never stored in this file. Boto3 uses the standard
credential chain (environment variables, a shared AWS profile, or an
EC2 instance role).
"""

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parents[1]
load_dotenv(ROOT_DIR / ".env")


def _int_setting(name, default, minimum, maximum):
    raw = os.environ.get(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError:
        value = default
    return max(minimum, min(maximum, value))


def _suspicious_ips(raw):
    addresses = []
    for part in raw.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        try:
            addresses.append(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return tuple(addresses)


@dataclass(frozen=True)
class Settings:
    secret_key: str
    data_source: str
    csv_data_dir: Path
    aws_region: str
    dynamodb_table: str
    dynamodb_endpoint_url: str
    sns_topic_arn: str
    use_sns: bool
    admin_username: str
    admin_password_hash: str
    max_upload_bytes: int
    max_records: int
    failed_login_threshold: int
    failed_login_window_minutes: int
    suspicious_ips: tuple
    page_size: int
    allow_create_table: bool
    cookie_secure: bool
    geolite2_db_path: str

    @property
    def database_mode(self):
        if self.data_source == "csv":
            return "csv"
        if self.dynamodb_endpoint_url:
            return "dynamodb-local"
        return "aws-dynamodb"

    @property
    def sns_enabled(self):
        return self.use_sns and bool(self.sns_topic_arn)


def load_settings():
    endpoint = os.environ.get("DYNAMODB_ENDPOINT_URL", "").strip()
    secret = os.environ.get("SECRET_KEY", "").strip()
    if len(secret) < 16:
        raise RuntimeError(
            "SECRET_KEY must be set in the environment and be at least 16 characters."
        )

    password_hash = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()
    if not password_hash:
        raise RuntimeError(
            "ADMIN_PASSWORD_HASH is missing. Run python scripts/hash_password.py "
            "and put the result in .env."
        )

    username = os.environ.get("ADMIN_USERNAME", "admin").strip().lower()
    if not username:
        raise RuntimeError("ADMIN_USERNAME cannot be empty.")

    allow_create = os.environ.get("CC0502_ALLOW_CREATE_TABLE", "").strip().lower()
    data_source = os.environ.get("DATA_SOURCE", "csv").strip().lower() or "csv"
    if data_source not in {"csv", "dynamodb"}:
        raise RuntimeError("DATA_SOURCE must be either 'csv' or 'dynamodb'.")
    raw_data_dir = os.environ.get("CSV_DATA_DIR", "").strip()
    csv_data_dir = Path(raw_data_dir) if raw_data_dir else (ROOT_DIR / "data")
    if not csv_data_dir.is_absolute():
        csv_data_dir = ROOT_DIR / csv_data_dir

    return Settings(
        secret_key=secret,
        data_source=data_source,
        csv_data_dir=csv_data_dir,
        aws_region=os.environ.get("AWS_REGION", "ap-south-1").strip() or "ap-south-1",
        dynamodb_table=os.environ.get("DYNAMODB_TABLE", "SecurityEvents").strip()
        or "SecurityEvents",
        dynamodb_endpoint_url=endpoint,
        sns_topic_arn=os.environ.get("SNS_TOPIC_ARN", "").strip(),
        use_sns=os.environ.get("USE_SNS", "false").strip().lower() == "true",
        admin_username=username,
        admin_password_hash=password_hash,
        max_upload_bytes=_int_setting("MAX_UPLOAD_BYTES", 2 * 1024 * 1024, 1024, 5 * 1024 * 1024),
        max_records=_int_setting("MAX_RECORDS", 5000, 1, 5000),
        failed_login_threshold=_int_setting("FAILED_LOGIN_THRESHOLD", 5, 2, 50),
        failed_login_window_minutes=_int_setting("FAILED_LOGIN_WINDOW_MINUTES", 10, 1, 120),
        suspicious_ips=_suspicious_ips(
            os.environ.get(
                "SUSPICIOUS_IPS",
                "203.0.113.50,198.51.100.23,192.0.2.77",
            )
        ),
        page_size=_int_setting("PAGE_SIZE", 25, 1, 100),
        allow_create_table=allow_create == "true" or bool(endpoint),
        cookie_secure=os.environ.get("COOKIE_SECURE", "false").strip().lower() == "true",
        geolite2_db_path=os.environ.get("GEOLITE2_DB_PATH", "").strip(),
    )
