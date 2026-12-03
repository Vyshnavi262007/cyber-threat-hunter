# Pending External Configuration and Platform Validation

This file separates code-level work from validation that requires dependencies, credentials, datasets or a different operating system.

## Current environment blockers

### Django / DRF backend

The current environment does not contain Django, Django REST Framework or django-cors-headers. Installing them was attempted with:

```bash
python -m pip install 'Django>=4.2,<6' 'djangorestframework>=3.15' 'django-cors-headers>=4.3' 'reportlab>=4.0,<5'
```

The package index DNS lookup failed. The following commands were attempted and each stopped at `ModuleNotFoundError: No module named 'django'`:

```bash
cd backend
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate
python manage.py test
```

No database migration was applied in this environment. Existing local user data was not reset or deleted.

### Frontend dependencies / production build

`npm ci` could not complete because registry DNS was unavailable. `npm ci --offline --no-audit --no-fund --ignore-scripts` returned `ENOTCACHED` for the `yallist` package. The resulting `node_modules` tree is incomplete and Vite is absent. `npm run build` therefore returned `sh: 1: vite: not found`.

After internet access is available, run:

```bash
cd frontend
npm ci
npm test
npm run build
```

### Browser E2E

Chromium exists in the current Linux image, but the application could not be started because Django and Vite dependencies are unavailable. Browser navigation, console, network, responsive and all-nine-section E2E checks remain unverified.

## Windows / Npcap live capture

The current environment is Linux. It cannot validate Windows startup, Administrator elevation, Npcap driver installation or actual Windows interface capture.

On the target Windows machine:

1. Install **64-bit Python 3.11 or 3.12** and Node.js 18+; add both to PATH.
2. Install Npcap from `https://npcap.com`. During setup, enable **WinPcap API-compatible Mode**.
3. Extract the project and open Command Prompt in the project root.
4. Run `setup_windows.bat`. It creates `.venv`, installs `requirements.txt`, creates `.env`, backs up the existing database, runs migrations/checks/bootstrap, and runs `npm ci`.
5. Run `start_all.bat` for the regular application. Keep the frontend in a normal terminal.
6. For live capture, open a separate **Administrator Command Prompt**, navigate to the project root and run `start_realtime_monitoring.bat`. The script lists interfaces and starts the backend elevated. Do not elevate the frontend unnecessarily.
7. Sign in with an admin account, select a real interface, confirm that you are authorised to monitor it, start monitoring, verify `source_type=live` / `is_live_traffic=true`, then stop and confirm the persisted session is `stopped` with packet counters.
8. Separately test PCAP replay and synthetic test mode; they must remain labelled as replay/synthetic and must not be reported as live capture.

For a normal non-live install, `setup_windows.bat` and `start_all.bat` are sufficient. Do not run live capture on a network/interface without authorisation.

## Threat-intelligence live credentials

Put keys only in the backend project `.env` (never in frontend variables or source files):

```dotenv
ABUSEIPDB_API_KEY=...
VIRUSTOTAL_API_KEY=...
OTX_API_KEY=...
```

The current code-level mock tests cover all three provider adapters, parsing, timeout, HTTP 429 and missing-key behavior. No credentials were supplied, so live calls, real rate limits, account entitlements and provider-side error bodies are not verified.

## CICIDS2017 dataset and fresh ML evaluation

The archive contains a saved `ml/artifacts/evaluation_report.json` describing a CICIDS2017 MachineLearningCVE evaluation, but the raw `data/MachineLearningCVE/` CSV files are not included. The included small CSVs are sample/synthetic datasets and must not be treated as an independent benchmark.

To run a fresh evaluation:

1. Obtain the authorised CICIDS2017 MachineLearningCVE CSV files.
2. Place them in `data/MachineLearningCVE/`.
3. Verify source files and labels; record dataset filenames, hashes, class counts and temporal assumptions.
4. Run the existing dataset preparation/evaluation instructions in `DATASET_PROCESSING_GUIDE.md` and `MODEL_EVALUATION_REPORT.md`.
5. Inspect overlap/leakage checks, validation-only threshold selection, held-out test metrics, per-class recall and leave-one-family-out limitations before interpreting results.

No new ML metrics were fabricated or recalculated in this continuation. `reports/CICIDS2017_saved_evaluation_report.pdf` is a PDF rendering of the already-saved report artifact only.

## Database safety

Before running migrations on an existing Windows installation, use the existing backup script (`python backup_database.py`) and retain the backup. The project startup scripts back up before migration. Do not delete `backend/db.sqlite3` or reset user tables as a troubleshooting shortcut.
