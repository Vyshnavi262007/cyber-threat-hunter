# AI-Driven Autonomous Cyber Threat Hunting and Zero-Day-Oriented Anomaly Detection Platform

Pipeline: CICIDS2017 flows -> preprocessing -> behavioral features -> Isolation Forest -> Normal/Anomaly
-> adaptive per-service baseline -> contextual risk score -> explainable alert -> advisory response
-> REST API (Django + SQLite) -> React + Vite dashboard (Step 8).

## Honest scope (use this wording in your report)
* Isolation Forest scores how **unusual** a flow is. An anomaly is **not** an attack, and the system does not
  claim to detect every (or any specific) zero-day attack. It can miss attacks that look normal per flow
  (on CICIDS2017: PortScan, brute-force and web attacks were mostly not flagged) and flags benign rare traffic.
* The risk score (0-100) is separate from the anomaly score and the baseline deviation. It treats them as weak
  evidence plus service/port context. On the real data its High level is mostly benign traffic.
* "Adaptive" = the per-service baseline follows legitimate change using only low-risk flows, with guards
  (slow window, drift limit, surge freeze). CICIDS2017 has no host addresses or timestamps, so baselines are
  per destination service, replayed in capture-day order.
* Nothing blocks, isolates or disables anything. Responses are advisory text only.

## Project layout
```
ml/            Steps 1-6 and the detection pipeline (preprocessing, features, anomaly, baseline, risk, explain, detection)
ml/artifacts/  trained models: isolation_forest, adaptive_baseline, risk_scorer (+ sample_alerts.json)
backend/       Step 7: Django REST API (config/, alerts/, manage.py, demo_api.py)
frontend/      Step 8: React + Vite dashboard (reads the Django API; read-only)
tests/         framework-free tests for Steps 1-7 core
data/          sample_cicids.csv (tiny synthetic file used by tests); put the real CICIDS2017 CSVs here
run_all_tests.py
```

## Run Step 7 on Windows (PowerShell)
Use 64-bit Python 3.11 or 3.12 (the pinned numpy/pandas versions need it). From the `threat-hunter` folder:
```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1          # if blocked:  Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt

python run_all_tests.py             # Steps 1-7 core tests (no Django needed)

cd backend
python manage.py makemigrations alerts
python manage.py migrate
python manage.py test               # Django API tests
python manage.py runserver          # http://127.0.0.1:8000/api/health/
```
In a second PowerShell window (venv activated), from `threat-hunter\backend`:
```powershell
python demo_api.py                                        # synthetic demo flows, no dataset needed
python demo_api.py C:\path\to\Friday-WorkingHours-Afternoon-DDos_pcap_ISCX.csv 500   # real flows
```

## Run the dashboard (Step 8)
Needs Node.js 18 or newer (https://nodejs.org). Keep the Django server from above running, then in a NEW terminal:
```powershell
cd frontend
npm install
npm run dev
```
Open **http://localhost:5173**. The dashboard shows only data stored in the API. If it is empty, send flows first
(`python backend\demo_api.py` with a CICIDS2017 CSV path, or with no argument for synthetic demo flows).
`npm test` runs the dashboard's unit tests. Details: `frontend/README.md`.

## API
| Method | URL | Purpose |
|---|---|---|
| GET | /api/health/ | liveness |
| POST | /api/score/ | `{"flows":[raw CICIDS2017 fields...], "learn": false}` - score, risk, explain, persist |
| GET | /api/alerts/ | Medium/High alerts (`level`, `port`, `min_risk`, `ordering=newest\|risk`, `page`, `page_size`) |
| GET | /api/alerts/<id>/ | alert exactly as stored at detection time |
| GET | /api/summary/ | counts for the dashboard |

Alerts are immutable and store the explanation generated at detection time; they are never recomputed from
the current baseline. The API has no authentication (demo only) and no destructive endpoints.

## Retraining on the real CICIDS2017 CSVs (optional)
Download the "MachineLearningCVE" CSVs into `data\` (about 2.8M flows; ~4 GB RAM is enough). From the project root:
```powershell
python ml\inspect_dataset.py data                     # Step 1 report on the real files
python ml\train_anomaly.py data data\processed\features.joblib      # trains + evaluates Isolation Forest
python ml\evaluate_baseline.py data\processed\features.joblib       # baseline comparison, saves baseline
python ml\evaluate_risk.py data\processed\features.joblib data\processed\stream_results.joblib
python ml\run_explanations.py data\processed\features.joblib        # sample explained alerts
```
The first command that needs features builds and caches them. Restart the server after retraining.

## Known limitations
* `idle_mean_s` is zero for ~77% of flows, so it dominates many explanations (left unchanged on purpose).
* The dashboard shows what the API stores; it adds no data, no auto-refresh and no actions.
* Saved models are pickles tied to the pinned library versions in requirements.txt.

## Added investigation workflow and cloud telemetry parser

The alert detail panel now includes a persisted, deterministic investigation playbook:

1. **Evidence collection** — reads only the immutable evidence stored with the alert.
2. **Evidence validation** — rejects incomplete or out-of-range alert records before triage.
3. **Threat context** — creates low-confidence ATT&CK hypotheses when the available port/driver evidence is compatible; otherwise reports an undetermined behaviour.
4. **Response planning** — returns safe, analyst-facing steps based on alert priority. It never blocks, quarantines, disables or changes a host.

API: `POST /api/alerts/<id>/orchestrated-investigation/` runs and persists a playbook result. `GET` on the same endpoint returns the most recent persisted run. Run metadata is written to `InvestigationRun`; the append-only `InvestigationAuditEvent` table records automated playbook runs and human verdict changes. The existing `AlertInvestigation` remains the source of the human analyst's verdict. Apply the new migration with `python backend/manage.py migrate` before starting the backend.

### AWS VPC Flow Logs adapter (parser/fixture mode)

`integrations/cloud/aws_vpc_flow_logs.py` validates AWS VPC Flow Log v2 records and normalises them into a provider-neutral flow record. A small example is in `fixtures/aws_vpc_flow_logs_sample.txt`; verify the parser with `python tests/test_investigation_cloud.py`. This is a **local parser for exported/fixture data**, not a live AWS collector. CloudWatch/S3 ingestion, IAM permissions, live credentials, and mapping these reduced VPC records into all 21 CICIDS2017 model features are not configured. Such records are explicitly marked `scoring_status: not_scored`; do not describe this parser as live hybrid-cloud detection.

### Verification notes

Run `python tests/test_investigation_cloud.py` and `cd frontend && npm test`. The frontend tests cover API and formatting logic. Build/install commands must run on the target OS after `npm install`; do not reuse a `node_modules` directory copied from Windows on Linux or vice versa. The prebundled `node_modules` in an uploaded archive may omit platform-specific optional Rollup packages. Backend API tests require the packages in `requirements.txt` to be installed in a supported Python environment.

### Evaluation and claims

The trained model's metrics are saved in `ml/artifacts/model_metrics.json`. Report recall and false negatives alongside precision, F1 and ROC-AUC; do not use accuracy alone. A risk score is a prioritisation score, not an attack probability. CICIDS2017-based tests do not prove real-world zero-day detection. The project remains a research/demo prototype until independently evaluated and secured for deployment. The API is currently unauthenticated and must not be exposed to an untrusted network.

## AI Agent Center and Hybrid Cloud views

The dashboard now has Overview, Alerts, AI Agents, Hybrid Cloud, and Investigations tabs.

- **AI Agents** runs six deterministic software agents (collection, detection summary, evidence validation, threat-context hypothesis, investigation correlation, and response planning). Runs are persisted in `AgentExecution`. They are coordinated software modules, not six independent LLMs. They never change an alert's stored prediction or perform containment.
- **Hybrid Cloud** shows the existing local/CICIDS flow count and normalized AWS VPC Flow Logs imports. Paste standard AWS VPC Flow Logs v2 records into the import form. The import endpoint validates and stores provider-neutral metadata. AWS flow-log fields do not match the CICIDS 21-feature schema, so imported AWS records are explicitly marked `not_scored` and are not passed into the Isolation Forest.
- AWS ingestion currently supports manual export/fixture import. Live CloudWatch/S3 polling, IAM configuration, and production cloud connectivity are not implemented. Do not describe the demo as live AWS monitoring.

### New API routes

- `GET /api/agents/`
- `POST /api/agents/run/`
- `GET /api/hybrid-cloud/`
- `POST /api/hybrid-cloud/aws-ingest/` with JSON `{ "text": "<AWS VPC Flow Logs lines>" }`
- `POST /api/hybrid-cloud/aws-collect/` for a configured one-shot CloudWatch Logs pull

Run `python backend/manage.py migrate` after updating. No API performs blocking, isolation, quarantine, or other external response actions.


### Optional one-shot live AWS CloudWatch collection

The Hybrid Cloud tab also exposes a bounded, manual one-shot collector for a configured CloudWatch Logs stream. It is not a continuously running collector or a full AWS security integration. Install the optional `boto3` dependency (included in `requirements.txt`) and configure AWS credentials using the standard AWS credential chain (for example, an IAM role or `aws configure`). Set these environment variables before starting Django:

```powershell
$env:AWS_REGION="ap-south-1"
$env:AWS_VPC_FLOW_LOG_GROUP="/aws/vpc/flowlogs/example"
$env:AWS_VPC_FLOW_LOG_STREAM="eni-example-all"
```

The IAM identity needs `logs:GetLogEvents` for that log group/stream. Click **Collect from configured AWS stream** in Hybrid Cloud to pull up to 1,000 events once. The result is stored as normalized cloud metadata and remains `not_scored` by the CICIDS model. The app does not configure AWS resources, create IAM permissions, poll continuously, or perform containment. AWS permissions and connectivity must be tested in the user's AWS account.

### Platform verification

Run focused platform tests from `backend/` with `python manage.py test alerts.test_platform_cloud_agents`. They cover parser validation, transactional import, persisted agent runs, and newest-run retrieval. The agent workflow validates and summarizes actual stored records; it is a deterministic orchestration pipeline, not a set of independent generative AI models.
