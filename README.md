# ThreatLens

**AI-Assisted Identity and Access Management Security Monitoring**

COSC 4380 — Senior Project

**Developers**
- Cristian Costilla
- Angel Becerra Errazu

## Project Overview

ThreatLens is a cybersecurity monitoring and investigation application
focused on Identity and Access Management (IAM) security events.

The system collects security evidence from Splunk Enterprise, identifies
suspicious authentication and authorization behavior, and helps security
analysts investigate potential threats using AI-assisted assessments.

Vet Clinic serves as the demonstration IAM event source.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, Vite, JavaScript, CSS |
| Backend | Python, FastAPI |
| Security event platform | Splunk Enterprise |
| Investigation AI | OpenAI API |
| Application storage | SQLite |
| Web server | Nginx |
| Deployment | Ubuntu Linux, systemd |

## System Architecture

Vet Clinic
    |
    v
Structured IAM Security Logs
    |
    v
Splunk Enterprise
    |
    v
ThreatLens Splunk Poller
    |
    v
IAM Event Normalization
    |
    +--> Rule-Based Attack Detection
    |
    +--> AI Suspicious Activity Discovery
    |
    v
Persistent Detection Storage
    |
    v
ThreatLens FastAPI
    |
    v
React Security Dashboard
    |
    v
Analyst Investigation
    |
    v
AI-Assisted Security Assessment
    |
    v
Administrator Review and Notifications

## Implemented Features

### Authentication and Authorization

- Administrator and analyst accounts
- Session-based authentication
- Role-based access controls
- Client-specific access permissions
- Administrator user management
- Account activation and deactivation
- Email invitations for analyst account provisioning

### Splunk Integration

- Collection of structured Vet Clinic IAM events
- Persistent Splunk polling
- Normalization of security events
- Detection evidence correlation
- Event deduplication
- Client-scoped security data access

### Rule-Based Attack Detection

ThreatLens implements the following detection patterns:

1. REPEATED_LOGIN_FAILURES
2. SUCCESS_AFTER_FAILURES
3. POSSIBLE_PASSWORD_SPRAYING
4. RAPID_CROSS_COUNTRY_LOGINS
5. AUTHORIZATION_DENIALS_AFTER_LOGIN
6. REPEATED_UNAUTHORIZED_ACCESS
7. POSSIBLE_ACCOUNT_CREATION_BURST

Detection rules use event relationships, timing, and available
security context to identify potentially suspicious IAM activity.

### AI-Assisted Security Analysis

- Independent AI suspicious-activity discovery
- AI-assisted analyst investigations
- Correlated IAM evidence summaries
- Source IP context enrichment
- Account privilege context
- Structured investigation assessments
- Recommended investigation steps
- Evidence limitations
- Advisory AI severity recommendations
- Severity review audit records

AI severity recommendations are advisory in the current implementation.
Automatic AI severity overrides are not enabled.

AI preliminary findings are separate from rule-based attack alerts.

### Security Dashboard

- Total IAM Events
- Detected Attack Alerts
- Active Investigations
- Security Activity table
- Client selection
- Detection investigation workflow
- Security Analytics page

### Security Analytics

- Risk Monitoring: attack alert activity over time
- Rolling alert baseline
- Low, Medium, and High detection markers
- Attack Alerts by Severity bar chart
- Time-range filtering

The alert baseline is a mathematical rolling average, not an
AI-generated risk score.

### Analyst Investigation Workflow

- Create investigation cases from detected attack alerts
- Review correlated IAM evidence
- Generate AI-assisted assessments
- Save assessment reports as drafts
- Submit completed reports for administrator review
- Maintain investigation and report history

### Administrator Workflow

- Manage analyst accounts
- Invite analysts through email
- Manage clients and access assignments
- Review submitted assessment reports
- Approve assessments
- Request revisions
- Send workflow notifications when configured

## Project Structure

ThreatLens/
    backend/
        auth/
        tests/
        main.py
        detection_core.py
        detection_store.py
        detection_worker.py
        detection_ai_worker.py
        detection_ai_agent.py
        assessment_reports.py
        admin_invitations.py
        notification_worker.py
        requirements.txt

    frontend/
        src/
            components/
            pages/
            services/
            App.jsx
            ThreatLensSecurityAnalytics.jsx
            ThreatLensSecurityAnalytics.css
        package.json

    README.md
    LICENSE
    .gitignore

## Development Setup

### Backend

Create a Python environment and install dependencies:

    cd backend
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt

Configure the required environment variables using
`backend/.env.example` as a reference.

The backend can be started with:

    uvicorn main:app --reload --host 127.0.0.1 --port 8000

The application requires its configured data stores and external
services for complete functionality.

### Initial Administrator Setup

From the project root, with backend dependencies installed:

    PYTHONPATH=backend python backend/auth/create_user.py

This is intended for the initial administrator account.

### Frontend

    cd frontend
    npm ci
    npm run dev

For a production build using same-origin API routing:

    VITE_API_URL='' npm run build

## Testing

Backend detection tests are located in:

    backend/tests/

Frontend build verification:

    cd frontend
    npm run build

Testing should include authentication, authorization, client access,
IAM event ingestion, attack detection, investigation workflows,
assessment reports, and administrator functions.

## Email Configuration

ThreatLens includes analyst invitation emails and assessment
workflow notifications.

Email delivery requires SMTP configuration and the appropriate
notification settings.

The application does not include assessment content or sensitive
IAM evidence in workflow notification emails.

## Deployment Notes

The demonstration deployment uses Ubuntu, Nginx, FastAPI,
Splunk Enterprise, and systemd services.

The source-code ZIP does not contain production databases,
credentials, virtual environments, or external server installations.

Restoring a production deployment requires configuring those
dependencies separately.

## Project Status

ThreatLens includes implemented IAM event collection, rule-based
attack detection, AI-assisted investigations, analyst workflows,
administrator management, and security analytics.

Further validation and improvements may be completed as part of
final demonstration preparation.
