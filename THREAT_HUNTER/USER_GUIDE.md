# User Guide

## Sign-in and roles
The application uses Django authentication and three local roles:
- **Admin**: user/system administration and privileged monitoring/cloud operations.
- **Analyst**: dataset analysis, permitted agent workflows, alert management and investigations.
- **Viewer**: read-only access to dashboards, alerts and investigations.

Local bootstrap credentials are generated during setup and written to `backend/initial_credentials.txt` when applicable. The actual usernames/passwords are not embedded in this guide. Change bootstrap passwords immediately and keep the credential file private.

## Overview
The Overview page requests current platform statistics from the backend `/api/overview/` endpoint. It shows stored flows, alerts by severity, investigations, monitoring state, jobs and recent activity. An empty state means no corresponding records are stored; it is not a synthetic demonstration count.

Model metrics shown in the interface are evaluation artifacts and must be interpreted with the dataset and split limitations documented in `docs/EVALUATION.md`.

## Dataset Analysis
1. Sign in as Admin or Analyst.
2. Open Dataset Analysis.
3. Upload a supported CICIDS2017-format CSV.
4. Review validation errors if required columns are missing or values are invalid.
5. Start processing and monitor job status/progress.
6. Review flow/prediction summaries and generated alerts.
7. Open Alerts and Investigations to inspect persisted findings.

The sample CSV in `data/` is synthetic demonstration data. Do not describe its results as a live network attack or as independent real-world validation. Large dataset jobs may take time and the project documentation notes that interrupted jobs must be rerun.

## Real-Time Monitoring
Open Real-Time Monitoring and inspect the capture capability/interface status. Choose the mode explicitly:
- **Live**: requires a supported capture provider, permissions and (on Windows) Npcap/Scapy.
- **PCAP replay**: processes an existing capture file; it is replay, not live traffic.
- **Synthetic**: generated test traffic; it is simulation, not live traffic.

Start/stop controls should be used only for authorised traffic. Check the returned monitoring state and errors rather than assuming the service is active because the dashboard is open.

## AI agents
The Agents page displays configured agents and execution records. A local deterministic investigation explanation fallback is available when Gemini is not configured. Mocked Gemini tests do not establish that a real Gemini API call works.

## Alerts
Use search and filters to locate alerts. Open an alert for its evidence and analysis. Where permitted, acknowledge or resolve it. Status changes should be persisted by the backend and reflected after refresh.

## Investigations
Open an investigation from its associated alert or from the investigations page. Review linked evidence, notes, status and timeline. Add notes or update status only when the role is authorised.

## Hybrid cloud and threat intelligence
AWS, Azure, GCP, AbuseIPDB, OTX and Gemini are optional integrations. Configure secrets only in the backend `.env` file or the provider's standard credential chain. A provider without credentials should remain not configured. Parser/import support is not proof of a live provider connection.

## Model Performance
Review the saved evaluation metrics, model version and dataset context. Do not treat prediction confidence as model accuracy. The supplied evaluation report documents poor generalisation to some unseen attack families and synthetic data.

## Settings and sign-out
Use Settings for the account and system options exposed to the current role. Sign out using the profile/sidebar control. Do not share `.env`, generated credentials, tokens, cloud service-account files or logs containing sensitive data.


## Dataset summary and exports

Blank **Max rows** means full-dataset processing. The displayed flagged-flow table is only a paginated preview; it is not the export. Use **Export flows (CSV)** or **Export results (JSON)** to download all scored rows stored for the selected job. Compare source rows, valid/processed rows, invalid rows and stored rows in the job summary.

## Selecting a historical processing run
In Dataset Analysis, select a dataset and open Results. Use the **Processing history** selector to choose an earlier or later run for that dataset. Flow previews, summary metrics, alert counts and exports are scoped to the selected job. The same dataset/job scope is carried into Alerts, AI Agents and Investigations. The global Overview remains a platform-wide view and should not be compared directly with one selected dataset job.

## Session expiry
A saved login token expires after 24 hours by default. If a protected request returns HTTP 401, the application clears the stale tab session and returns to Login. Sign in again. Logout also invalidates the server token.
