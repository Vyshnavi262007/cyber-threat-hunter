# Windows setup and startup

## Supported environment
- Windows 10/11, 64-bit.
- Python 3.11 or 3.12 (64-bit).
- Node.js 18 or newer and npm.
- PowerShell or Command Prompt.

## Fresh install
1. Extract the ZIP to a writable folder (do not extract over an existing project or database).
2. Open Command Prompt in the extracted project folder.
3. Run `setup_windows.bat`. It creates `.venv`, installs Python requirements, creates `.env` with a generated Django secret, backs up an existing SQLite database before migration, migrates the database, creates the initial role accounts, and runs `npm ci`.
4. Keep `backend\initial_credentials.txt` private. It is generated locally and is not included in the ZIP.
5. Run `start_all.bat`.
6. Open `http://localhost:5173`. The Vite development server proxies `/api` to `http://127.0.0.1:8000`.

## Start manually
```bat
start_backend.bat
```
In another Command Prompt:
```bat
start_frontend.bat
```

## Database safety
`setup_windows.bat` and `start_backend.bat` call `backup_database.py` before migrations. For SQLite it creates a timestamped sibling copy and verifies the byte count. It never resets or deletes the database. For PostgreSQL, create a backup first:
```bat
pg_dump -h localhost -U YOUR_USER -Fc -f threat_hunter_before_migration.dump threat_hunter
```
After confirming the dump file exists and is readable, add `POSTGRES_BACKUP_CONFIRMED=1` to `.env` before running setup/start scripts. The helper refuses to proceed with PostgreSQL migrations until this confirmation is present. Set `DB_ENGINE=postgres` and the `DB_*` values in `.env`; install `psycopg[binary]` separately. PostgreSQL was not exercised in the build environment.

## Passwords and accounts
Initial account names and one-time generated passwords are written to `backend\initial_credentials.txt`. Do not share this file. Change passwords through Django admin/management tooling after first setup. To create an administrator manually:
```bat
cd backend
..\.venv\Scripts\python.exe manage.py createsuperuser
```
To reset an existing user's password interactively, run:
```bat
cd backend
python manage.py changepassword USERNAME
```
For the built-in role bootstrap command, run `python manage.py bootstrap --help` to inspect options. The command preserves existing users rather than resetting their passwords.

## Live capture on Windows (optional)
1. Install Npcap from https://npcap.com and select **Install Npcap in WinPcap API-compatible Mode**.
2. Install Scapy in the project environment:
```bat
.venv\Scripts\python.exe -m pip install scapy
```
3. Open Command Prompt as Administrator and run `start_backend.bat` from the project folder. The frontend does not need elevation.
4. Log in as Administrator, open Real-Time Monitoring, select a listed interface, explicitly confirm authorisation, and start **Live capture**.
5. Confirm status shows `source_type=live`, the chosen interface, packet counters increasing, and subsequent flows/detections. Do not infer live capture from a dashboard label alone.

If Npcap or Scapy is unavailable, the capability endpoint reports the dependency. PCAP replay and synthetic test mode are separate modes and must not be described as live capture.

## Full CICIDS2017 test
Place the licensed CICIDS2017 `MachineLearningCVE` CSV files in `data\MachineLearningCVE\`. Then run:
```bat
.venv\Scripts\python.exe backend\manage.py process_dataset data\MachineLearningCVE\Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
```
Or upload/select the file in Dataset Analysis and leave Max rows blank. Run each file as a separate dataset/job. Check `complete_dataset_processed`, source rows, sampled rows, valid rows, invalid rows, duplicate rows, stored rows and processing duration in the job summary.

## Troubleshooting
- `401`: token is invalid/expired; sign in again. Token age defaults to 24 hours (`AUTH_TOKEN_TTL_HOURS`).
- `Failed to fetch`: confirm the backend window is running on port 8000 and the frontend on 5173.
- Missing model artifact: run `train_model.bat` with training data installed, or verify shipped `ml\artifacts` files were extracted.
- Npcap error: install Npcap, install Scapy, run the backend elevated, then restart it.
- Migration failure: preserve the database and backup; do not delete `backend\db.sqlite3`. Restore the timestamped backup if required and investigate the migration error.
