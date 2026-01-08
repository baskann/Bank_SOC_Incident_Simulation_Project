# Bank SOC Incident Simulation

A hands-on Security Operations Center (SOC) simulation platform for digital banking environments. This project demonstrates realistic incident detection, response workflows, and compliance awareness.

## What It Does

This platform simulates a real SOC environment where security analysts monitor, detect, and respond to security incidents:

- **Log Generation**: Creates realistic ATM, API, and IAM logs
- **Threat Detection**: Identifies brute force attacks, API abuse, and account compromises
- **Automated Response**: Executes playbooks to contain threats
- **Compliance Tracking**: KVKK (Turkish GDPR) and ISO 27001 controls
- **Reporting**: Generates PDF and Excel reports

## Incident Scenarios

| Scenario | Detection Method | Response |
|----------|-----------------|----------|
| ATM Brute Force | 3+ failed PINs in 5 min | Block card, flag ATM |
| API Abuse | 100+ requests/min from same IP | Rate limit, block IP |
| Account Compromise | Login from different country in 30 min | Suspend account, reset MFA |
| Policy Violation | Admin login without MFA | Force MFA enrollment |

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the application
streamlit run app.py
```

Then open http://localhost:8501 in your browser.

## Project Structure

```
├── app.py                 # Main application
├── generators/            # Log generators (ATM, API, IAM)
├── detection/             # Detection engine and rules
├── incidents/             # Incident management
├── playbooks/             # Automated response actions
├── compliance/            # KVKK and ISO 27001 modules
├── reports/               # PDF/Excel report generation
└── pages/                 # Streamlit UI pages
```

## Tech Stack

- **Python 3.10+**
- **Streamlit** - Web UI
- **SQLite** - Database
- **Plotly** - Charts
- **Faker** - Realistic test data

## Features

### Dashboard
Real-time metrics, severity breakdown, and incident overview.

### Log Viewer
SIEM-like interface for searching and filtering logs.

### Incident Management
Create, investigate, escalate, and resolve incidents with full timeline tracking.

### Playbook Automation
One-click automated response for each incident type.

### Compliance
KVKK notification tracking and ISO 27001 control mapping.

### Reports
Export incident summaries as PDF or Excel.

## Demo Workflow

1. Click **"Generate Sample Data"** to create logs
2. Click **"Simulate Attack"** to trigger incidents
3. Click **"Run Detection"** to identify threats
4. Go to **Incidents** page and run playbooks
5. Check **Compliance** status
6. Export **Reports**

## Purpose

This project was created as a portfolio piece to demonstrate SOC-level skills:

- Security incident triage and classification
- Risk-based decision making
- Compliance awareness (KVKK, ISO 27001)
- Automated incident response

---

*Educational project - no real banking data is used.*
