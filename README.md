# 🛡️ CloudShield – AWS Cybersecurity Monitoring Dashboard

An AWS-powered cybersecurity monitoring dashboard designed to visualize security events, monitor suspicious activity, and analyze potential threats through interactive security analytics.

CloudShield provides a centralized view of security activity with visual insights such as IP geolocation, security activity heatmaps, and threat monitoring.

## 🚀 Key Features

- **Security Monitoring Dashboard** – Centralized visualization of security events and activity.
- **IP Geolocation Visualization** – Visual representation of IP address locations.
- **Security Activity Heatmap** – Identify patterns and concentrations of security activity.
- **Threat Monitoring** – Monitor suspicious events and security-related activities.
- **Dynamic Dashboard Data** – Update dashboard visualizations as new event data becomes available.
- **AWS Integration** – Utilize AWS cloud services for security data processing and storage.

## 🏗️ Architecture

CloudShield follows a cloud-based monitoring architecture.

```text
       Security Event Data
               |
               ▼
       Backend Processing
               |
               ▼
       AWS Cloud Services
               |
               ▼
       Data Processing
               |
               ▼
       Frontend Dashboard
               |
       ┌───────┼────────┐
       ▼       ▼        ▼
    Security  IP Geo   Threat
    Analytics Map      Heatmap
```

## 🛠️ Technology Stack

| Category | Technologies |
|---|---|
| Cloud Platform | Amazon Web Services (AWS) |
| Backend | Python, Flask |
| AWS SDK | Boto3 |
| Database | Amazon DynamoDB |
| Notifications | Amazon SNS |
| Frontend | HTML, CSS, JavaScript |
| Testing | Pytest |

## 📂 Project Structure

```text
cloud-shield/
│
├── backend/       # Backend application and services
├── frontend/      # Dashboard interface
├── data/          # Sample security event data
├── scripts/       # Utility and setup scripts
├── tests/         # Automated tests
│
├── .env.example   # Environment configuration template
├── requirements.txt
└── README.md
```

## ⚙️ Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/Charan-9-code/cloud-shield.git
cd cloud-shield
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows:

```bash
.venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Copy `.env.example` to `.env` and configure the required environment variables.

Never upload your actual `.env` file or AWS credentials to GitHub.

### 5. Run the application

Use the application's configured Flask entry point to start the backend.

## 🔐 Security Considerations

- Use IAM roles and least-privilege permissions.
- Keep AWS credentials outside the source code.
- Store sensitive configuration in environment variables.
- Use synthetic data for demonstrations and testing.
- Restrict access to sensitive security information.

## 🎯 Project Objective

The objective of CloudShield is to demonstrate how cloud computing and cybersecurity analytics can work together to provide better visibility into security events.

It aims to make security information easier to understand through interactive visualizations and centralized monitoring.

## 📌 Project Status

**Development in Progress**

More monitoring capabilities and dashboard enhancements are being developed.

---

**CloudShield – Visibility. Intelligence. Security.**
