# CC0502 — Security Log Viewer & Chronological Incident Timeline Platform

A full-stack cybersecurity log monitoring and incident timeline web application built with **HTML5, CSS3, Vanilla JavaScript, Python Flask, Boto3, Amazon DynamoDB, and Amazon SNS**.

It ingests synthetic security logs (CSV and JSON), validates and normalizes them into a common UTC ISO 8601 schema, applies rule-based security event detection, stores events and pre-aggregated analytics in Amazon DynamoDB, displays per-user and global chronological timelines, and dispatches email alerts via Amazon SNS for `HIGH` and `CRITICAL` events.

> **Educational Scope:** This is a rule-based security monitoring prototype using synthetic data. It does not claim to detect every real-world cyberattack.

---

## Architecture

```text
Browser (HTML5 + CSS3 + Vanilla JS)
   │
   ▼
Python Flask Application (serves templates, static assets, and /api/* REST endpoints)
   ├── Log Ingestion & Normalization (log_parser.py, normalizer.py, validators.py)
   ├── Rule-Based Event Detection (event_detector.py)
   ├── Pipeline Orchestration (pipeline.py)
   ├── Amazon DynamoDB (dynamodb_service.py — single-table design + GSIs)
   └── Amazon SNS (sns_service.py — optional email alerts for HIGH/CRITICAL)
```

---

## Folder Structure

```text
CC0502/
├── backend/
│   ├── app.py                   # Flask app factory, page routes, auth/CSRF guards, error handlers
│   ├── config.py                # Environment-based configuration loader
│   ├── errors.py                # Custom application exceptions
│   ├── wsgi.py                  # Gunicorn WSGI entry point
│   ├── routes/                  # REST API blueprints (auth, logs, events, alerts, dashboard)
│   ├── services/                # Business logic (parser, normalizer, detector, pipeline, DynamoDB, SNS, synthetic data)
│   └── utils/                   # Password hashing (PBKDF2-SHA256) and field validators
├── frontend/
│   ├── templates/               # Jinja2 HTML pages (login, dashboard, upload, timeline, event-details, alerts)
│   └── static/                  # CSS (dark cybersecurity theme) and Vanilla JS modules
├── scripts/
│   ├── create_table.py          # Creates the SecurityEvents table and GSIs
│   ├── generate_synthetic_data.py # Generates deterministic sample_logs.csv and sample_logs.json
│   ├── hash_password.py         # Generates PBKDF2-SHA256 password hashes for .env
│   └── cc0502.service           # systemd unit file for EC2 deployment
├── data/                        # Generated sample_logs.csv and sample_logs.json
├── tests/                       # Pytest unit and API integration tests (with moto)
├── requirements.txt             # Production dependencies
├── requirements-dev.txt         # Production + test dependencies (pytest, moto)
├── .env.example                 # Example environment configuration
└── README.md
```

---

## DynamoDB Schema (`SecurityEvents`)

All entities are stored in one DynamoDB table named `SecurityEvents` using `PAY_PER_REQUEST` billing:

- **Primary Key:** `PK` (String, Partition Key), `SK` (String, Sort Key)
  - **Event:** `PK = USER#<user_id>`, `SK = EVENT#<timestamp>#<event_id>` (enables chronological per-user timeline queries)
  - **Event Lock:** `PK = EVENTID#<event_id>`, `SK = META` (conditional write prevents duplicate `event_id`s)
  - **Alert:** `PK = ALERTS`, `SK = <timestamp>#<alert_id>`
  - **Alert Lock:** `PK = ALERTID#<alert_id>`, `SK = META`
  - **Summary Stats:** `PK = STATS`, `SK = SUMMARY` (atomic `ADD` counters avoid table scans)
  - **Daily Stats:** `PK = STATS`, `SK = DAY#<YYYY-MM-DD>`
  - **User Directory:** `PK = USERS`, `SK = USER#<user_id>`
- **Global Secondary Indexes (Projection: `ALL`):**
  - `TimeIndex`: `GSI1PK` (String), `GSI1SK` (String) — global chronological timeline (`GSI1PK = EVENT`, `GSI1SK = <timestamp>#<event_id>`)
  - `SeverityIndex`: `GSI2PK` (String), `GSI2SK` (String) — severity filtering (`GSI2PK = SEV#<severity>` or `ALERT#<severity>`)

---

## Local Development Setup (Windows PowerShell)

### 1. Create a virtual environment and install dependencies

```powershell
cd "D:\aws project\CC0502"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

### 2. Configure environment variables

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

For **DynamoDB Local** testing, keep `DYNAMODB_ENDPOINT_URL=http://localhost:8000` and the dummy `AWS_ACCESS_KEY_ID=local` / `AWS_SECRET_ACCESS_KEY=local` values in `.env`.

> **Default Local Admin Credentials:** Username `admin`, Password `ChangeMe123!`.  
> Before connecting to real Amazon DynamoDB, generate a new password hash with `.\.venv\Scripts\python.exe scripts\hash_password.py` and update `ADMIN_PASSWORD_HASH` and `SECRET_KEY` in `.env`. Real AWS mode refuses the sample hash.

### 3. Generate synthetic sample data

```powershell
.\.venv\Scripts\python.exe scripts\generate_synthetic_data.py --count 120 --seed 42
```

This creates `data/sample_logs.json` and `data/sample_logs.csv`.

### 4. Run automated tests

Tests use `moto` to mock DynamoDB and do not require a running DynamoDB Local instance:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 5. Run the application locally

Ensure DynamoDB Local is running on port `8000` (if using `DYNAMODB_ENDPOINT_URL=http://localhost:8000`), then start Flask:

```powershell
.\.venv\Scripts\python.exe -m backend.app
```

Open `http://127.0.0.1:5000` in your browser.

---

## AWS Management Console Setup

### A. Create the DynamoDB Table (`SecurityEvents`)

1. Open **Amazon DynamoDB** in the AWS Management Console (select your region, e.g., `ap-south-1`).
2. Click **Create table**.
3. **Table name:** `SecurityEvents`
4. **Partition key:** `PK` (String)
5. **Sort key:** `SK` (String)
6. **Table settings:** Choose **Customize settings** → **On-demand** (`PAY_PER_REQUEST`).
7. Under **Secondary indexes**, click **Create global index** twice:
   - **Index 1:** Index name `TimeIndex`, Partition key `GSI1PK` (String), Sort key `GSI1SK` (String), Attribute projections `All`.
   - **Index 2:** Index name `SeverityIndex`, Partition key `GSI2PK` (String), Sort key `GSI2SK` (String), Attribute projections `All`.
8. Click **Create table** and wait until the table and both GSIs show status **Active**.

*(Alternatively, with `CC0502_ALLOW_CREATE_TABLE=true` or using `python scripts/create_table.py`, Boto3 creates the table automatically.)*

### B. Configure Amazon SNS & Confirm Email Subscription

1. Open **Amazon SNS** in the AWS Management Console → **Topics** → **Create topic**.
2. Choose **Standard**, name it e.g. `CC0502-Security-Alerts`, and click **Create topic**.
3. Copy the **Topic ARN** (e.g., `arn:aws:sns:ap-south-1:123456789012:CC0502-Security-Alerts`).
4. On the topic page, click **Create subscription**:
   - **Protocol:** `Email`
   - **Endpoint:** Your analyst email address
5. Click **Create subscription**.
6. **Confirm the subscription:** Open your email inbox, find the `AWS Notification - Subscription Confirmation` email, and click **Confirm subscription**. The subscription status in the SNS console must change from *Pending confirmation* to **Confirmed** before alerts can be delivered.
7. Update `.env`:
   ```env
   USE_SNS=true
   SNS_TOPIC_ARN=arn:aws:sns:ap-south-1:123456789012:CC0502-Security-Alerts
   ```

### C. IAM Least-Privilege Policy (for EC2 Instance Role)

Attach an IAM role to your EC2 instance with a policy granting only the required DynamoDB and SNS actions on your specific resources:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "dynamodb:DescribeTable",
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:Query"
      ],
      "Resource": [
        "arn:aws:dynamodb:ap-south-1:ACCOUNT_ID:table/SecurityEvents",
        "arn:aws:dynamodb:ap-south-1:ACCOUNT_ID:table/SecurityEvents/index/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": ["sns:Publish"],
      "Resource": "arn:aws:sns:ap-south-1:ACCOUNT_ID:CC0502-Security-Alerts"
    }
  ]
}
```

### D. Deploy on Amazon EC2

1. Launch an Amazon Linux EC2 instance with the IAM role attached and security group allowing inbound HTTP/HTTPS (or port `5000` for testing).
2. Copy the project to `/opt/cc0502`, create `.venv`, and install `requirements.txt`.
3. Create `/opt/cc0502/.env` with:
   - A strong `SECRET_KEY`
   - A newly generated `ADMIN_PASSWORD_HASH` (via `python scripts/hash_password.py`)
   - `DYNAMODB_ENDPOINT_URL=` (empty) and **no** `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (Boto3 uses the EC2 IAM instance role automatically)
   - `USE_SNS=true` and `SNS_TOPIC_ARN=<your-topic-arn>`
4. Install and start the systemd service:
   ```bash
   sudo cp /opt/cc0502/scripts/cc0502.service /etc/systemd/system/cc0502.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now cc0502
   sudo systemctl status cc0502
   ```

---

## Troubleshooting

- **Missing `SECRET_KEY` or `ADMIN_PASSWORD_HASH`:** Ensure `.env` exists in `CC0502/` (copied from `.env.example`).
- **`The sample administrator password cannot be used with Amazon DynamoDB`:** Generate a new hash with `python scripts/hash_password.py` and set `ADMIN_PASSWORD_HASH` in `.env` before leaving `DYNAMODB_ENDPOINT_URL` empty.
- **DynamoDB is not available on startup:** Verify DynamoDB Local is running on `http://localhost:8000`, or verify the `SecurityEvents` table exists in AWS and your IAM permissions are correct.
- **Alerts show `DISABLED`:** Set `USE_SNS=true` and provide a valid `SNS_TOPIC_ARN` in `.env`.
