# Threat Hunter — Proactive Cyber Threat Hunting Platform

A full-stack cybersecurity platform designed for continuous security monitoring, automated threat detection, threat intelligence enrichment and analyst-driven investigations.

Threat Hunter integrates live endpoint telemetry from Wazuh SIEM with a custom detection engine, enabling security analysts to identify suspicious activity, investigate alerts, correlate indicators of compromise and generate security reports through a centralized dashboard.

## Key Features

| Module | Capabilities |
|---|---|
| Security Dashboard | Centralized security monitoring and severity visualization |
| Security Events | Event ingestion, normalization and inspection |
| Threat Detection | Rule-based detection with MITRE ATT&CK references |
| Alert Investigation | Evidence inspection, alert lifecycle management and analyst notes |
| Threat Intelligence | VirusTotal and AbuseIPDB integration |
| IOC Repository | Indicator persistence, watchlisting and correlation |
| Wazuh Integration | Live endpoint telemetry collection and automatic synchronization |
| Automated Hunting | Continuous background threat detection and duplicate suppression |
| Custom Hunting | Structured queries, severity filters, time ranges and keyword searches |
| Security Reporting | Executive, detection, incident and hunting reports |
| Report Export | PDF and CSV generation |

## System Architecture

```mermaid
flowchart TD
    A[Windows Endpoint] --> B[Wazuh Agent]
    B --> C[Wazuh Manager]
    C --> D[Wazuh Indexer]
    D --> E[Wazuh Integration Service]
    F[Manual and Simulated Events] --> G[Event Normalization]
    E --> G
    G --> H[(PostgreSQL)]
    H --> I[Threat Detection Engine]
    J[Automated Hunting Worker] --> I
    K[VirusTotal] --> L[Threat Intelligence Engine]
    M[AbuseIPDB] --> L
    L --> N[IOC Repository]
    N --> H
    N --> I
    I --> O[Alert Generation]
    O --> H
    H --> P[FastAPI REST API]
    P --> Q[React Dashboard]
    P --> R[PDF and CSV Reports]
```

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, Vite, Axios, Recharts, Lucide React |
| Backend | Python, FastAPI, Pydantic |
| Database | PostgreSQL, SQLAlchemy |
| Database Migrations | Alembic |
| SIEM | Wazuh |
| Threat Intelligence | VirusTotal, AbuseIPDB |
| Reporting | ReportLab, CSV |
| Infrastructure | Docker, Docker Compose |
| Testing | Pytest |
| Version Control | Git, GitHub |

## Detection Rules

| Rule ID | Detection | Criteria | Severity |
|---|---|---|---|
| TH-BF-001 | Brute Force Login | Five failed authentication attempts within five minutes | High |
| TH-PE-001 | Suspicious Process Execution | Process name matches a monitored executable | High |
| TH-PS-001 | Potential Port Scan | Ten distinct destination ports within two minutes | Medium |
| TH-IOC-001 | IOC Indicator Match | Source or destination IP matches a monitored indicator | Medium to Critical |

Detection rules are heuristic-based. Generated alerts require analyst verification and do not independently establish a compromise.

## Automated Hunting Workflow

1. Collect endpoint telemetry from the Wazuh Indexer.
2. Normalize and persist security events.
3. Evaluate predefined detection rules.
4. Correlate events with monitored indicators.
5. Generate alerts with supporting evidence.
6. Suppress previously detected alerts.
7. Display investigation records and hunting statistics.

The background worker uses a configurable polling interval, with a default of 60 seconds.

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Node.js 22.12 or later within the 22.x series, or a compatible newer version
- Docker Desktop
- Git
- Wazuh deployment (optional)
- VirusTotal and AbuseIPDB API keys (optional)

### 1. Clone the repository

```bash
git clone https://github.com/Adarshsingh36/Threat-Hunting-Platform.git
cd Threat-Hunting-Platform
```

### 2. Start PostgreSQL

```bash
docker compose up -d
```

### 3. Configure the backend

Windows PowerShell:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt

Copy-Item .env.example .env
```

Update the environment configuration as required.

Apply database migrations:

```powershell
python -m alembic upgrade head
```

Start the backend:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 4. Start the frontend

Open a separate terminal:

```powershell
cd frontend
npm ci
npm run dev
```

If the npm wrapper exits unexpectedly on Windows, use:

```powershell
.\node_modules\.bin\vite.cmd --host 127.0.0.1
```

### Application URLs

| Service | URL |
|---|---|
| Frontend | http://127.0.0.1:5173 |
| Backend | http://127.0.0.1:8000 |
| Swagger API Documentation | http://127.0.0.1:8000/docs |
| Backend Health | http://127.0.0.1:8000/health |
| Database Health | http://127.0.0.1:8000/health/database |

## Optional Integrations

### Wazuh SIEM

Deploy a Wazuh environment and connect an endpoint agent.

Configure the following variables in `backend/.env`:

```dotenv
WAZUH_ENABLED=true
WAZUH_INDEXER_URL=https://127.0.0.1:9200
WAZUH_INDEXER_USERNAME=your_username
WAZUH_INDEXER_PASSWORD=your_password
WAZUH_VERIFY_SSL=true
WAZUH_BATCH_SIZE=500
WAZUH_POLL_INTERVAL=60
```

Use trusted TLS certificates wherever possible. Disabling certificate verification should be restricted to isolated development environments.

### Threat Intelligence

Obtain API keys from VirusTotal and AbuseIPDB.

```dotenv
THREAT_INTEL_ENABLED=true
VIRUSTOTAL_API_KEY=your_api_key
ABUSEIPDB_API_KEY=your_api_key
```

Never commit real API keys or environment credentials.

## API Overview

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/events` | Ingest security events |
| GET | `/api/v1/events` | Retrieve security events |
| GET | `/api/v1/alerts` | Retrieve detection alerts |
| PATCH | `/api/v1/alerts/{alert_id}/status` | Update alert status |
| PATCH | `/api/v1/alerts/{alert_id}/notes` | Save investigation notes |
| POST | `/api/v1/hunting/run` | Execute rule-based hunting |
| POST | `/api/v1/hunting/query` | Execute custom hunting queries |
| GET | `/api/v1/intelligence/ip/{ip}` | Enrich an IP indicator |
| GET | `/api/v1/iocs` | Retrieve IOC records |
| GET | `/api/v1/wazuh/status` | Check Wazuh connectivity |
| POST | `/api/v1/wazuh/sync` | Synchronize Wazuh events |
| GET | `/api/v1/wazuh/worker/status` | Retrieve automated worker statistics |
| GET | `/api/v1/reports/summary` | Generate executive summary |
| GET | `/api/v1/reports/detections` | Generate detection report |
| GET | `/api/v1/reports/incident/{alert_id}` | Generate incident report |
| POST | `/api/v1/reports/hunting` | Generate custom hunting report |

Report endpoints support JSON, PDF and CSV output formats.

## Project Structure

```text
Threat-Hunting-Platform/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── db/
│   │   ├── detection/
│   │   ├── integrations/
│   │   ├── intelligence/
│   │   ├── models/
│   │   ├── normalization/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── workers/
│   │   └── main.py
│   ├── migrations/
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── services/
│   │   ├── App.jsx
│   │   └── App.css
│   └── package.json
├── detection-rules/
├── documentation/
├── sample-data/
├── scripts/
├── tests/
├── threat-intelligence/
├── docker-compose.yml
└── README.md
```

## Testing and Validation

Run backend tests:

```powershell
cd backend
python -m pytest -q
python -m pip check
```

Build the frontend:

```powershell
cd frontend
npm run build
```

### Verified Development Results

| Metric | Observed Result |
|---|---|
| Backend unit tests | 13 passed |
| Security events evaluated during automated detection test | 843 |
| Live Wazuh events in reporting snapshot | 786 |
| Source-filter query execution | 17.52 ms |
| Severity-filter query execution | 10.13 ms |
| Keyword-search query execution | 49.05 ms |
| Automated detection latency | Approximately 27.86 seconds |
| Duplicate alerts for controlled test event | 0 |
| Frontend production build | Successful |

These results were observed during local development on December 13, 2026. They are not standardized performance benchmarks.

Automated detection was validated using synthetic security telemetry without executing malicious software.

## Security Considerations and Limitations

- The current implementation is intended for local development and authorized security research.
- Production authentication, role-based access control and deployment hardening are future requirements.
- Detection rules may generate false positives.
- Wazuh ingestion uses bounded polling batches and may miss events during large bursts.
- Automated hunting currently evaluates stored historical events.
- Duplicate suppression is heuristic-based.
- Detailed reports have record limits and are generated on demand.
- Reports may contain sensitive security telemetry.
- Existing automated tests do not provide comprehensive coverage of every integration.

## Future Enhancements

- Authentication and role-based access control
- Incremental event processing and persistent ingestion checkpoints
- Sigma and YARA rule integration
- Behavioral anomaly detection
- Advanced incident correlation
- Scheduled security reporting
- Email and webhook notifications
- Frontend bundle optimization
- Expanded automated test coverage

## Author

**Adarsh Singh**

Computer Engineering | Cybersecurity | Security Automation

GitHub: [Adarshsingh36](https://github.com/Adarshsingh36)

---

Developed as a cybersecurity engineering project to demonstrate practical threat hunting, SIEM integration, detection engineering and security investigation workflows.