# AI-Driven Autonomous Cyber Threat Hunting Platform (Dataset + Real-Time)

One application, two modes, one dashboard:

* **Dataset mode** - upload/select a CICIDS2017-style CSV; chunked offline processing, ML scoring, six agents, alerts, ground-truth comparison, exports. Needs no network.
* **Real-time mode** - capture packet *headers* from an interface you are authorised to monitor, assemble flows, score them, run the agents and stream alerts to the dashboard.
  Also: PCAP replay and a clearly-labelled **synthetic test mode**. Synthetic/replayed traffic is never shown as live.

The original project (Isolation Forest baseline, risk scorer, React dashboard, AWS flow-log parser, LLM explanation layer) is preserved; its original README is in `docs/ORIGINAL_README.md`.

**This is a research/teaching platform, not a certified security product.** See *Known limitations* - read them before trusting any number.


## Final verification continuation (2026-11-04)

This continuation preserves the existing Django/DRF + React/Vite architecture, model artifacts and six-agent orchestrator. It adds/fixes:

- A job-cancellation control in Dataset Analysis. Cancellation is accepted only for queued/running jobs, is reflected in job JSON, and queued jobs cancelled before worker startup are not scored. Running jobs stop at a safe chunk boundary and retain partial results.
- Monitoring shutdown coordination: the analysis worker is not signalled to stop while the capture thread may still flush a final batch; the persisted session is refreshed after shutdown; processing latency is averaged per batch.
- Transactional alert transitions with row locking so alert status, audit action and linked investigation state change together.
- A testable ReportLab evaluation-PDF renderer with dataset metadata, timestamp, model/version, train/validation/test metrics, confusion matrix, ROC/PR availability/AUC summary and reliability warnings.
- Mocked adapter tests for AbuseIPDB, VirusTotal and AlienVault OTX, including response parsing, rate limiting, timeout and missing-key states.

A PDF generated from the repository's saved `ml/artifacts/evaluation_report.json` is included at `reports/CICIDS2017_saved_evaluation_report.pdf`. It reproduces that saved artifact; it is **not a fresh evaluation run**. The source CICIDS2017 CSV files are not present in this archive, so no new benchmark result is claimed.

### Verification status in this execution environment

- `cd frontend && node --test`: 31/31 passed.
- Python compileall: passed.
- Framework-free tests passed individually where listed in `FINAL_TEST_REPORT.md`, including capture-provider/PCAP, PDF rendering and mocked threat-intelligence provider tests.
- Django checks/migrations/API tests could not run: Django/DRF are absent and the package index could not be resolved from this environment.
- `npm ci` could not complete because registry DNS was unavailable; offline install reports `ENOTCACHED`. The Vite executable is therefore absent and `npm run build` fails with `vite: not found`.
- No application browser session, Windows/Npcap capture or live provider credentials were available. These are not reported as passed.

See `IMPLEMENTATION_COMPLETION_REPORT.md`, `FINAL_TEST_REPORT.md` and `PENDING_EXTERNAL_CONFIGURATION.md` for task-by-task status and exact commands.

## Architecture
```
 CSV upload ─► ml.dataset (validate, chunk, clean) ─┐
 NIC/PCAP/synthetic ─► capture.providers ─► flows ──┤─► ModelService (Isolation Forest + supervised GBM, same preprocessing)
 Cloud events (AWS/Azure/GCP) ─► normalised schema ─┘        │
                                                              ▼
              candidates = ML flags + explicit behavioural rules ─► clusters (per source / per flood target)
                                                              ▼
   Orchestrator:  [Traffic | Anomaly | Attack-pattern | Threat-intel]  (parallel)  ─► Risk ─► Investigation(+optional Gemini)
                                                              ▼
        Django/DRF + SQLite ─► alerts (new→acknowledged→investigating→resolved), investigations, audit log ─► React dashboard (REST + SSE)
```
Folders: `ml/` models+training+evaluation · `capture/` packets→flows · `agents/` six agents, Gemini client, reports · `integrations/cloud/` provider layer ·
`backend/hunter/` new Django app (models, API, services) · `backend/alerts/` original app (kept) · `frontend/` React+Vite · `tests/` · `fixtures/`, `data/` samples · `docs/`.

**Validating your installation:** follow `VALIDATION_GUIDE.md` (14 Windows steps with commands, expected output and fixes) and record results in `VALIDATION_REPORT.md`. `python tests\http_smoke_check.py` (backend running) is a 54-check end-to-end smoke test.

## Windows commands (Python 3.12) — Session 03 status: NOT YET RUN on Windows
```
cd C:\path\to\THREAT_HUNTER
setup_windows.bat
notepad .env                      REM set GEMINI_API_KEY=... (optional) and GEMINI_MODEL=gemini-2.5-flash
.venv\Scripts\activate
cd backend
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py test hunter.tests.GeminiAssistantTests hunter.tests.AgentWorkflowRegressionTests hunter.tests.DatasetJobFinalisationRegressionTests
cd ..\frontend
npm test && npm run build
cd ..
start_all.bat                     REM backend http://127.0.0.1:8000, frontend http://localhost:5173
```
Python 3.12 is chosen automatically from `%LOCALAPPDATA%\Python\pythoncore-3.12-64\python.exe` (or `py -3.12`). Your database is never reset; `backup_database.py` runs before every migration.
See `GEMINI_SETUP.md` for the Gemini AI Assistant and `FINAL_TEST_REPORT.md` for exactly what has and has not been verified.

## Quick start (Windows CMD)
```
setup_windows.bat          :: venv, pip, .env (generated secret), migrate, users (passwords -> backend\initial_credentials.txt), npm install
start_all.bat              :: backend http://127.0.0.1:8000 and frontend http://localhost:5173
```
Sign in (admin / analyst / viewer). Other scripts: `start_backend.bat`, `start_frontend.bat`, `train_model.bat`, `run_dataset.bat <csv>`, `start_realtime_monitoring.bat`.
Requirements: Python 3.11/3.12, Node 18+. Optional packages: `pip install -r requirements-optional.txt`.

Roles: **viewer** read-only · **analyst** upload/process datasets, run agents, change alert status, notes · **admin** also live capture, cloud test/sync, audit log.

## Dataset mode
1. Dashboard → *Dataset Analysis* → upload a CSV (≤ `MAX_UPLOAD_MB`, default 500) or pick a file already in `data/` / `data/MachineLearningCVE/`.
2. Required columns (22 CICIDS2017 raw columns): Destination Port, Flow Duration, Total Fwd/Backward Packets, Total Length of Fwd/Bwd Packets, Flow Bytes/s, Flow Packets/s, Average Packet Size (alias *Packet Length Mean*), Packet Length Std, Flow IAT Mean/Std/Max, SYN/RST/FIN/PSH/ACK Flag Count, Init_Win_bytes_forward/backward, Active Mean, Idle Mean.
   Optional: `Label` (enables metrics), `Source IP`, `Destination IP`, `Source Port`, `Protocol`, `Timestamp` (enable IP-aware analysis). Invalid files are rejected with the exact missing columns.
3. *Run detection* → background job, progress bar, results, charts, filters (category/IP/date), CSV/JSON export.
CLI: `run_dataset.bat data\sample_flows_with_ips.csv`. Sample data: `data/sample_flows_with_ips.csv` (synthetic, 750 flows, generated by `data/make_sample_dataset.py`).
Real data: put the CICIDS2017 *MachineLearningCVE* CSVs in `data/MachineLearningCVE/` (not shipped; ~800 MB). Note that without IP columns, IP-based analysis is reported as unavailable, not invented.
Storage: new dataset jobs store every successfully scored flow row. Preview pagination does not cap storage or complete CSV/JSON exports.

## Real-time mode (details: `docs/REALTIME_CAPTURE.md`)
* **Synthetic test / PCAP replay**: work for any user, no privileges. (`fixtures/test_traffic.pcap` is shipped.)
* **Live capture** (admin, explicit authorisation checkbox): Windows needs **Npcap** (https://npcap.com, tick *WinPcap API-compatible mode*), `pip install scapy`, and the *backend* started from an **Administrator** CMD (`start_realtime_monitoring.bat` explains this; the frontend never needs admin).
  Linux: Scapy/libpcap, or the built-in raw-socket provider without extra packages, with `sudo` or `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))`.
* Only header metadata and payload *lengths* are used; payload bytes are never stored. TLS payloads cannot be inspected without authorised decryption. No ARP spoofing, injection or scanning code exists.

## Gemini (optional)
Put `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`, default `gemini-2.5-flash`) in `.env`, `pip install google-genai`. The key is read only by the backend and never returned by any endpoint.
Gemini only rewrites the *structured findings* into five labelled sections (evidence / ML predictions / possible explanations / unconfirmed hypotheses / defensive actions); output that invents IPs, reputation or claims confirmation is rejected and the deterministic summary is used and **labelled as such**. `GEMINI_REDACT_IPS=1` tokenises IPs before sending.
**Status in this build: tested only against a mocked client.** The real SDK call has not been executed (no internet/key in the build environment).

## Threat intelligence (optional)
`ABUSEIPDB_API_KEY`, `OTX_API_KEY`. Without them the agent reports exactly: *External threat intelligence is not configured.* Private/documentation addresses are never sent out. Responses are cached (DB), time-limited and rate-limit aware.

## Cloud (details: `docs/HYBRID_CLOUD.md`)
AWS (CloudWatch VPC flow logs), Azure (Log Analytics), GCP (Cloud Logging). Each shows **Not configured** until its env vars exist, **Configured - not tested** until you press *Test connection*, and **Connected** only after a real successful call. **None of the three was tested against a real account in this build**; the normalisers and the pipeline are unit-tested with mocked events. Cloud records lack the CICIDS feature schema, so only the rule-based agents analyse them (stated in the output).

## Commands
```
:: backend
cd backend & python manage.py migrate & python manage.py bootstrap & python manage.py runserver
python manage.py process_dataset ..\data\sample_flows_with_ips.csv     :: dataset job from CLI
python manage.py list_interfaces                                        :: capture capabilities + interfaces
python manage.py cleanup_interrupted                                    :: after a crash
:: model training (several minutes; resumable via data\processed\ckpt)
train_model.bat
:: tests
set PYTHONPATH=. & python tests\test_capture.py & python tests\test_agents.py & python tests\test_dataset_ml.py
cd backend & python manage.py test hunter alerts
cd frontend & npm ci & npm test & npm run build :: 31 unit tests; production build requires a complete npm install
python tests\http_smoke_check.py                  :: with the backend running
```
## Database
SQLite (`backend/db.sqlite3`) by default. PostgreSQL: set `DB_ENGINE=postgres`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST` in `.env` and `pip install psycopg[binary]`; models use portable SQL only (**PostgreSQL has not been run in this build**).

## Troubleshooting
* *401 on every call* - sign in again (token is per tab). * *Live capture "Npcap not available"* - install Npcap, `pip install scapy`, restart backend as Administrator. * *Capture permission denied (Linux)* - see setcap above.
* *Dataset invalid* - the error lists missing columns; legacy `data/sample_cicids.csv` intentionally lacks most columns. * *No supervised model* - run `train_model.bat` (IF + rules still work).
* *Stuck "running" job after a crash* - `manage.py cleanup_interrupted`, then re-run (alerts are de-duplicated). * *Live stream not updating* - the backend must be a threaded server (`runserver` is).

## Known limitations (read these)
1. CICIDS2017 is a lab dataset; the high scores are on a blocked-chronological hold-out of *the same* dataset and **do not demonstrate real-world or zero-day detection**. Attacks left out of training were almost never detected (see `docs/EVALUATION.md`).
2. The supervised model flagged **0 of 750** flows of the synthetic generator and has 0% recall on CICIDS *Bot* in the hold-out: models do not transfer automatically. Live flow features are an independent re-implementation of CICFlowMeter statistics and differ slightly from the CSV values (domain shift).
3. Without IP columns (plain CICIDS2017 CSVs) there is no per-IP analysis; port-scan rules need ML corroboration there.
4. Scores are ranking scores, not calibrated probabilities; the risk score is a triage priority.
5. Single backend process (in-memory event bus, thread-based jobs); no Celery/Channels. Dataset jobs are not resumable (re-run; alerts de-duplicate).
6. No automatic blocking/isolation exists. Response actions are *proposals*; no enforcement integration is implemented.
7. Untested here: Scapy/Npcap path, Windows, real Gemini, real AWS/Azure/GCP, PostgreSQL, `vite build` (frontend was compile-checked with esbuild and its unit tests pass).
8. Encrypted traffic content is invisible; only metadata behaviour is analysed.

## Security
Token auth + roles, DRF throttling, upload validation (extension, size, header, name sanitising, random stored name), server-file selection by name only, PCAP replay restricted to fixture folders, BPF filter whitelist,
safe error bodies, audit log, secrets only in `.env` (ignored by git), CORS allow-list, resource caps (flow table, queue, incidents per job). Run behind HTTPS and set `DJANGO_DEBUG=0` + `DJANGO_SECRET_KEY` for anything beyond local use.


## Dashboard navigation and Overview data
The current dashboard uses a collapsible left sidebar for all nine modules. On narrow screens, use the menu button to open the off-canvas navigation. The Overview page reads the platform `/api/overview/` endpoint, which reports the newer `NetworkFlow` and `ThreatAlert` records. The older `/api/summary/` and `/api/alerts/` endpoints remain for legacy components and query the separate legacy `Flow` and `Alert` models; do not compare those counts as though they were the same tables.


## Additional delivery documentation
- `WINDOWS_SETUP_GUIDE.md` - fresh Windows installation, startup and Npcap steps.
- `USER_GUIDE.md` - role-based usage of the dashboard modules.
- `FINAL_TEST_REPORT.md` - tests actually executed for the latest supplied archive, with explicit not-tested statuses.
- `KNOWN_LIMITATIONS.md` - model, capture, provider and environment limitations.


## Full dataset processing update

Dataset processing defaults to the full CSV when Max rows is blank. Rows are scored in chunks and every scored row is persisted for complete CSV/JSON job exports. The job summary distinguishes source rows, valid processed rows, invalid rows and stored rows. The per-job incident budget limits agent workflows only, not row scoring. See `DATASET_PIPELINE_FIX_REPORT.md`.

## Authentication and processing-job history

Authentication continues to use Django REST Framework database tokens and the existing Admin/Analyst/Viewer role policy. Tokens expire after `AUTH_TOKEN_TTL_HOURS` (default 24). An expired/invalid token receives HTTP 401; the frontend clears the tab session and returns to Login. Logout deletes the server-side token. Failed public login attempts do not invalidate another active session.

A deduplicated alert can be observed by multiple processing jobs. The additive `hunter.0003_threatalert_observed_jobs` migration backfills the prior `ThreatAlert.job` and `Investigation.workflow` links and recovers earlier job/workflow associations from persisted AlertAction workflow IDs where available; those original compatibility fields remain. Dataset Analysis provides a Processing history selector, and its selected dataset/job scope is passed to Alerts, AI Agents and Investigations. See `DATASET_PROCESSING_GUIDE.md` for exact scope and row-count semantics.

Before running migrations on an existing SQLite database, `setup_windows.bat` and `start_backend.bat` call `backup_database.py` to create a timestamped copy. For PostgreSQL, run `pg_dump` as documented in `WINDOWS_SETUP.md`.

### Added operator guides
- `WINDOWS_SETUP.md` — supported Windows versions, setup, startup, database backup and Npcap verification.
- `DATASET_PROCESSING_GUIDE.md` — CSV format, row accounting, historical job selection and exports.
- `REALTIME_MONITORING_GUIDE.md` — live vs replay vs synthetic capture and Windows Npcap checks.
- `AGENT_ARCHITECTURE.md` — six agent identities, provenance and status semantics.
- `FINAL_TEST_REPORT.md` — actual commands and their observed results in this build environment.


## Model evaluation, XAI and threat-intelligence additions

- **Model Performance → Run a dataset evaluation** accepts a labelled CICIDS-style CSV (`Label` plus the required flow feature columns). Evaluation runs in a background worker using the existing `ml/evaluation_suite.py`; the browser can review run status/history, held-out metrics, reliability warnings and export JSON/CSV. It does not deploy or replace production models. Evaluation records and uploaded datasets are scoped to the signed-in user.
- The evaluation suite retains train/validation/test separation, fits preprocessing on training data only, selects thresholds on validation only, and reports the independent test partition separately. The suite includes duplicate-overlap checks and a train-only imbalance comparison. Never quote the bundled synthetic sample as real-world accuracy.
- TreeSHAP is optional and opt-in: install `shap` and set `THREAT_HUNTER_ENABLE_SHAP=1` in backend `.env`. The current implementation generates global and sampled local explanations for compatible RandomForest/ExtraTrees runs only. Unsupported models or SHAP failures are explicitly labelled unavailable. Feature contributions are not causal proof. Recorded per-flow evidence explanations remain available without SHAP.
- **Settings → Threat intelligence lookup** supports IP, domain, URL and MD5/SHA1/SHA256 indicators through VirusTotal and OTX, and IP indicators through AbuseIPDB. Configure `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY` and/or `OTX_API_KEY` in backend `.env`. Provider responses may be confirmed, rate-limited, unavailable or not configured; no result is fabricated. The six-agent threat-intelligence agent enriches public IPs with configured providers only.
- Alerts now support a terminal **False Positive** state with a required analyst note. Investigation assignment can be updated through the authenticated investigation detail PATCH API.

Optional packages for the new capabilities are listed in `requirements-optional.txt` (`shap`, `imbalanced-learn`, Scapy and cloud SDKs). See `IMPLEMENTATION_COMPLETION_REPORT.md`, `FINAL_TEST_REPORT.md` and `PENDING_EXTERNAL_CONFIGURATION.md` for exact implementation and verification status.
