# VALIDATION GUIDE (Windows) - step by step

How to use: run the steps **in order** in a normal **Command Prompt (cmd.exe)**, not PowerShell (except where it says *Administrator*).
After each step tick the box and write the result into `VALIDATION_REPORT.md` section B. If something fails, copy **(1)** the exact command, **(2)** the full text in the console window, **(3)** for browser problems the red errors from DevTools (press **F12 → Console**) and any red request in **F12 → Network**, and send them to me. Do not paste passwords or API keys.

Nothing in this guide has been executed on Windows by me. Everything marked "measured in the Linux sandbox" is a real measurement from there; Windows may differ.

Replace `C:\path\to\threat-hunter` with where you unzipped the project (no spaces in the path is safest).

---------------------------------------------------------------------------------------------------
## STEP 1 - setup_windows.bat
Prerequisites: Python **3.11 or 3.12** (pins need >= 3.11), Node.js **18+**, internet access for pip/npm.
```
cd /d C:\path\to\threat-hunter
python --version
node --version
npm --version
setup_windows.bat
```
**Expected** (in order): `=== Threat Hunter setup (Windows) ===` · versions · `Creating virtual environment .venv ...` · pip installing numpy/pandas/scikit-learn/Django... ·
prompt `Install optional packages (Scapy ...)? [y/N]:` (answer **n** now; **y** later for steps 7/11/12) · `Created .env with a generated secret key.` · Django `Applying hunter.0001_initial... OK` (many lines) ·
`System check identified no issues (0 silenced).` · `Created users (shown once):` followed by `admin: ...`, `analyst: ...`, `viewer: ...` · `Credentials also saved to initial_credentials.txt` · `Registered model versions: 2` · npm install output · `Setup complete.`

**Verify the result:**
```
dir .venv\Scripts\python.exe
dir .env
type backend\initial_credentials.txt
.venv\Scripts\python.exe -c "import numpy,pandas,sklearn,django;print(numpy.__version__,pandas.__version__,sklearn.__version__,django.__version__)"
dir frontend\node_modules\.bin\vite.cmd
```
Expected versions: `2.4.4 3.0.2 1.8.0 5.2.x` (numpy/pandas/sklearn must match exactly - the saved model was trained with them). Keep `initial_credentials.txt` private.

| Error | What to do |
|---|---|
| `Python was not found; run without arguments to install from the Microsoft Store` | The Store stub is first in PATH. Install Python from python.org with **Add python.exe to PATH**, or Settings → Apps → *App execution aliases* → turn off the python.exe/python3.exe aliases. Open a **new** CMD. |
| `ERROR: Could not find a version that satisfies the requirement numpy==2.4.4` | Wrong Python (too old, e.g. 3.9/3.10, or 32-bit). `python --version` must be 3.11+ 64-bit. Delete `.venv` (`rmdir /s /q .venv`) and rerun. |
| pip `SSL` / `ProxyError` / timeouts | Corporate proxy: `set HTTPS_PROXY=http://user:pass@proxy:port` then rerun (the script is safe to rerun). |
| `[ERROR] Could not create the virtual environment` | Path has permissions problems; move the project to `C:\ThreatHunter` and retry. |
| `Users already exist.` on a rerun | Normal. Passwords are only shown on first creation; if lost: delete `backend\db.sqlite3` and rerun setup (this erases data). |
| `npm install failed` | `node --version` >= 18; delete `frontend\node_modules` and rerun; check proxy: `npm config get proxy`. |

[ ] PASS  [ ] FAIL

---------------------------------------------------------------------------------------------------
## STEP 2 - start_all.bat  (first time: start the two servers separately so errors are visible)
Open **two** Command Prompt windows:
```
:: window 1
cd /d C:\path\to\threat-hunter
start_backend.bat
:: window 2
cd /d C:\path\to\threat-hunter
start_frontend.bat
```
After that works once, `start_all.bat` opens the same two windows for you.

**Expected window 1 (backend):** `No migrations to apply.` · `System check identified no issues (0 silenced).` · `jobs marked failed: []; monitoring sessions marked stopped: 0` · `Backend on http://127.0.0.1:8000 ...` ·
`Starting development server at http://127.0.0.1:8000/` · `Quit the server with CTRL-BREAK.`
**Expected window 2 (frontend):** `VITE v5.x.x  ready in ... ms` · `➜  Local:   http://localhost:5173/`

| Error | What to do |
|---|---|
| `[ERROR] Run setup_windows.bat first.` | `.venv` missing: run Step 1. |
| `Error: That port is already in use.` (8000) | `netstat -ano \| findstr :8000` then `taskkill /PID <pid> /F`, rerun. Same for 5173. |
| `ModuleNotFoundError: No module named 'django'` | The venv was not activated/created properly: rerun `setup_windows.bat`. |
| `DJANGO_SECRET_KEY ... must be set` | Only when `DJANGO_DEBUG=0`. Make sure `.env` has a non-empty `DJANGO_SECRET_KEY=`. |
| Vite: `Cannot find module @rollup/rollup-win32-x64-msvc` | `cd frontend`, `rmdir /s /q node_modules`, `del package-lock.json` is NOT needed; run `npm install` again (do not copy node_modules from another OS). |

[ ] PASS  [ ] FAIL

---------------------------------------------------------------------------------------------------
## STEP 3 - Do backend and frontend really work? (automated check)
`curl.exe` ships with Windows 10 1803+/11.
```
curl http://127.0.0.1:8000/api/health/
curl -i http://127.0.0.1:8000/api/overview/
curl http://localhost:5173/api/health/
```
**Expected:** `{"status":"ok"}` · `HTTP/1.1 401 Unauthorized` with `{"error":"Authentication credentials were not provided."}` · `{"status":"ok"}` (this one goes through the Vite proxy).
If the third returns `{"error":"backend_unavailable"}` the backend is down; if `curl: (7)` try `127.0.0.1:5173` instead of `localhost` (IPv6 issue).

Now the automated end-to-end check (54 checks: login, roles, CORS, uploads, dataset job, alerts lifecycle, SSE over real HTTP, start/stop monitoring, cloud honesty, rate limit):
```
cd /d C:\path\to\threat-hunter
.venv\Scripts\activate.bat
python tests\http_smoke_check.py
```
**Expected last line:** `SUMMARY: 54 passed, 0 failed, 54 total` (in the Linux sandbox this was 54/54 twice). It creates demo data (alerts, a dataset, a PCAP-replay session) and **blocks logins for ~1 minute** at the end (rate-limit test) - wait a minute before Step 5.
If a line says `FAIL ...` send me the whole output. Failures here are the most informative thing you can give me.

[ ] PASS  [ ] FAIL    (passed/failed counts: ______)

---------------------------------------------------------------------------------------------------
## STEP 4 - Open the dashboard and test all nine pages
Open **http://localhost:5173** → sign in as `admin` (password from `backend\initial_credentials.txt`). Keep **F12 → Console** open: there must be **no red errors**.
(The React pages have never been rendered in a browser by me - this is the first real run. Report anything odd, including layout problems.)

| # | Tab | Do this | Expected |
|---|---|---|---|
| 1 | Overview | Open it | "Platform overview" cards with numbers (after Step 3: flows, ≥3 alerts, "Latest investigations"); the original dashboard sections below still load |
| 2 | Dataset Analysis | Look; select `sample_flows_with_ips.csv` from the server-file list | table row appears, status `valid`, "labels / IPs" |
| 3 | Real-Time Monitoring | Look | banner "No session running"; capability line (OS Windows, live capture possible true/false); source selector; "stream: open" |
| 4 | AI Agents | Open | six agent cards with last run/duration/findings; **Run Agent Workflow** button |
| 5 | Alerts | Open; change filters | table with ID/time/IPs/category/risk/severity/status; toggle "Legacy scored alerts" shows the original view |
| 6 | Investigations | Click a row | summary, timeline, hypotheses (all "unconfirmed"), risk breakdown, proposed actions (none automatic), notes, report export buttons |
| 7 | Hybrid Cloud | Open | Local card + AWS/Azure/GCP all **Not configured** with the missing variable names (never "Connected") |
| 8 | Model Performance | Open | original metrics panel + "Model comparison" table: HistGradientBoosting selected, recall ≈ 98.8 %, FPR ≈ 1.07 %; per-attack table; leave-one-family-out table; caveats |
| 9 | Settings | Open | Gemini "Not configured", threat intel not configured, cloud states, capture capabilities, risk-scoring JSON, "No automatic blocking/isolation" |

Also click the header **Mode: Dataset / Real-Time** buttons: they jump to the matching page and the pressed button is highlighted.
If a page shows a red box with an error message, note its text; if the page is blank, the console error tells us why.
Press **Run Agent Workflow** on page 4: expect "Executed N workflow(s) ..." and the cards' "Last execution" time to update.

[ ] 1  [ ] 2  [ ] 3  [ ] 4  [ ] 5  [ ] 6  [ ] 7  [ ] 8  [ ] 9   (note problems: ______)

---------------------------------------------------------------------------------------------------
## STEP 5 - Login, authentication, roles
**In the browser:** wrong password → red "Invalid credentials." · refresh the page → still signed in (same tab) · **Sign out** → login page · close the tab, open a new one → login page again.
Role matrix (sign in as each user):

| Action | viewer | analyst | admin |
|---|---|---|---|
| Read all pages | yes | yes | yes |
| Dataset page: "Run detection", upload | disabled + "Your role is read-only." | works | works |
| Alerts: Acknowledge/Investigate/Resolve buttons | disabled | works | works |
| Investigations: add note, re-run workflow | hidden/disabled | works | works |
| Real-Time: Start/Stop | disabled ("requires the admin role") | disabled | works |
| Hybrid Cloud: Test/Sync | disabled | disabled | works (only if configured) |
| Settings: Audit log section | not shown | not shown | shown |

**From the command line** (checks the server, not just the UI):
```
curl -s -X POST http://127.0.0.1:8000/api/auth/login/ -H "Content-Type: application/json" -d "{\"username\":\"viewer\",\"password\":\"PASTE_VIEWER_PASSWORD\"}"
set TOKEN=PASTE_THE_TOKEN_VALUE
curl -i -X POST http://127.0.0.1:8000/api/agents/run/ -H "Authorization: Token %TOKEN%" -H "Content-Type: application/json" -d "{}"
curl -i http://127.0.0.1:8000/api/audit/ -H "Authorization: Token %TOKEN%"
```
**Expected:** login returns `{"token":"...","username":"viewer","role":"viewer"}` · both later calls `HTTP/1.1 403 Forbidden` with `{"error":"Insufficient role for this action."}`.
**Known gap (not a bug in validation):** tokens never expire until you click Sign out. Unlimited wrong passwords are blocked: after ~10 login attempts per minute you get HTTP 429.
| Error | What to do |
|---|---|
| Every call 401 in the browser | Sign out/in; check that the backend window shows `POST /api/auth/login/ 200`. |
| Login box says "Failed to fetch"/backend unavailable | Step 3 (proxy/backend). |
| 429 Too Many Requests | Wait one minute. |

[ ] PASS  [ ] FAIL

---------------------------------------------------------------------------------------------------
## STEP 6 - Upload a CICIDS2017 CSV and verify the dataset pipeline
The CICIDS2017 CSVs are **not** in the delivered ZIP. Copy one from your original project (start with the smallest, ~52 MB):
```
mkdir data\MachineLearningCVE
copy "C:\...\Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv" data\MachineLearningCVE\
```
**Dashboard path:** Dataset Analysis → *Select a file already on the server…* → choose the file (or **Upload CSV**) → **Run detection** → watch the progress bar → open **Results**.
**CLI path (same code):**
```
run_dataset.bat data\MachineLearningCVE\Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
```
**Expected (measured in the Linux sandbox on this exact file with the shipped model; deterministic, so Windows should match):**
`rows 170231` · `dropped_invalid 135` · supervised flags `4174` · anomaly flags `950` · `alerts_created 9` · `workflows 21` · `high_risk 14` · recall **99.82 %** · precision **52.13 %** · false-positive rate **1.19 %** · confusion matrix TP 2176 / FP 1998 / FN 4 / TN 166053 · per-attack recall: Web Attack - Brute Force 100 % (1507), SQL Injection 100 % (21), XSS 99.4 % (652). Time ≈ 8 s in the sandbox (your PC: seconds to a minute).
**9 alerts, and 7 of them are false positives** (labels Bot, DoS, Brute Force, PortScan, Infiltration, Heartbleed, DDoS "(ML-suggested)" - this file contains only web attacks). That is the measured 1.19 % FPR producing alert noise, **not a bug**; the true attack alert is "Web Attack (ML-suggested)". The metrics note on the page says the model was trained on this dataset, so the high recall is optimistic.
Then check: Alerts page (filter by IP is empty because this CSV has no IP columns - "n/a" is correct), open one investigation, Export flows (CSV) / Export results (JSON) download, AI Agents page shows 6 agents with 0 failures.
Try the failure paths too: upload `data\sample_cicids.csv` → red message listing missing columns; upload any `.txt` file → "Only .csv files are accepted."; process a bigger file (e.g. a Friday/Wednesday file) with *Max rows* = 20000 → the job stops after about 20,000 rows and reports them. (Job cancellation exists only in the API: `POST /api/jobs/<id>/cancel/`; it has no dashboard button and has not been tested.)
Larger files (Wednesday, 692k rows) have **not** been tested by me; try `Max rows` first and watch memory in Task Manager.
| Error | What to do |
|---|---|
| `No trained model artifacts found` (503) | `ml\artifacts\supervised_model.joblib` missing → rerun `train_model.bat` or re-extract the ZIP. |
| Job stuck on "running" after closing the backend | `cd backend & python manage.py cleanup_interrupted` (start_backend.bat does it automatically), then run again. |
| `Missing required columns` | Your CSV is not CICIDS-style; the message lists exactly which of the 22 are absent. |
| Very slow/hang on a huge file | Use *Max rows*; send me the file name and size. |

[ ] PASS  [ ] FAIL    (rows ____ alerts ____ recall ____ FPR ____)

---------------------------------------------------------------------------------------------------
## STEP 7 - Real-time capture with Scapy + Npcap (Windows)  *** needs your own network, Administrator ***
**Authorisation:** only capture on a network/interface you own or are explicitly permitted to monitor. Only headers/payload *lengths* are used; payloads are never stored.
1. Install **Npcap** from https://npcap.com - tick **"Install Npcap in WinPcap API-compatible Mode"** (and, for step 8b, **"Support loopback traffic"**).
2. Install Scapy into the venv (normal CMD):
```
cd /d C:\path\to\threat-hunter
.venv\Scripts\activate.bat
pip install -r requirements-optional.txt
python -c "import scapy;print(scapy.__version__)"
dir C:\Windows\System32\wpcap.dll
sc query npcap
.venv\Scripts\python.exe -c "from scapy.all import conf; print(conf.ifaces)"
```
Expected: a Scapy version · `wpcap.dll` listed (or under `System32\Npcap\`) · `STATE : 4 RUNNING` · a table of interfaces incl. your Ethernet/Wi-Fi with its IP.
3. **Stop the normal backend** (Ctrl+C), open **Command Prompt → Run as administrator**:
```
cd /d C:\path\to\threat-hunter
start_realtime_monitoring.bat
```
Expected: JSON with `"os": "Windows"`, `"scapy_installed": true`, `"npcap_installed": true`, `"is_admin": true`, `"live_capture_possible": true`, then lines like `\Device\NPF_{GUID}  Intel(R) Ethernet ...  192.168.x.x  [scapy]`, then "Running elevated..." and the backend starts. (The frontend can stay in its normal window.)
| Error | What to do |
|---|---|
| `"npcap_installed": false` | Reinstall Npcap with WinPcap compatibility ticked; reboot. |
| `"scapy_installed": false` | `pip install scapy` inside the activated `.venv`. |
| `"is_admin": false` | The window is not elevated. |
| Interface list empty | Send me the `conf.ifaces` output. |
[ ] PASS  [ ] FAIL

---------------------------------------------------------------------------------------------------
## STEP 8 - Does live traffic produce flows, agent analysis and alerts?
Dashboard (login as **admin**) → **Real-Time Monitoring** → source **Live capture** → choose the interface whose IP is your PC's → tick the authorisation box → **Start monitoring**.
Banner must read **LIVE CAPTURE**. (If instead it says "Capture failed: ..." with a hint, use the table in Step 7; send me the text.)
Generate harmless traffic: browse a few sites, then
```
ping 8.8.8.8 -n 15
curl -s https://example.com > nul
nslookup example.com
```
**Expected:** *Packets captured* climbs within seconds. *Flows generated* rises when TCP connections close (seconds) or after the **idle timeout (30 s)** for UDP/open connections - so wait ~40 s before judging. *Flows analysed* = *Benign* + *Suspicious*. *Recent flows* table shows your IPs, origin `live`.
**Domain-shift warning (expected, not a bug):** the model was trained on CICIDS2017 and live features are re-implemented; ordinary browsing may produce some false alerts. Report how many.

**8a. Provoke a real, harmless detection (own devices only).** From **another computer you own** on the same LAN, send a quick connect-scan of ports 1-100 at your capture PC (`nmap -Pn -p 1-100 <PC-IP>`), or from that second computer's CMD:
```
for /L %p in (1,1,60) do @curl -s -m 1 http://<PC-IP>:%p > nul
```
**Expected within ~10-20 s:** a **Port Scan** alert from the second computer's IP (severity High/Critical), `detection source live:ml+rules` (or `live:rules`), mode `live`.
**8b. Single-machine option:** install Npcap with loopback support, start capture on the **Npcap Loopback Adapter**, then on the same PC run `for /L %p in (20000,1,20060) do @curl -s -m 1 http://127.0.0.1:%p > nul`. (This is the same test I ran on Linux loopback: 208 packets → 74 flows → one Critical Port Scan alert.)
**Verify records and analysis:**
```
curl -s "http://127.0.0.1:8000/api/monitoring/status/" -H "Authorization: Token %TOKEN%"
curl -s "http://127.0.0.1:8000/api/flows/?mode=live&page_size=3" -H "Authorization: Token %TOKEN%"
curl -s "http://127.0.0.1:8000/api/threat-alerts/?mode=live" -H "Authorization: Token %TOKEN%"
```
(get `%TOKEN%` as in Step 5 using the admin login.) Expected `"source_type":"live"`, `"is_live_traffic":true`, flows with `"mode":"live"`, alerts with `"mode":"live"`. Then AI Agents page: latest workflow trigger `live_monitor`, six agents, no failures. Optional cross-check: run Wireshark on the same interface for 30 s and compare a few destination IPs.
[ ] 8 PASS  [ ] FAIL   [ ] 8a PASS  [ ] 8b PASS   (packets ____ flows ____ alerts ____)

---------------------------------------------------------------------------------------------------
## STEP 9 - SSE (live updates) in the dashboard
While monitoring runs: the header "Live statistics" must show **stream: open** and the counters must change about once per second **without reloading the page**; new alerts appear at the top of "Live alert stream".
**Browser check:** F12 → Network → filter `stream` → request `monitoring/stream/` stays **pending**/200 with type `fetch`; its *Response* tab keeps growing with `event: stats` / `event: flows` / `event: alert` blocks.
**Reconnect test:** press Ctrl+C in the backend window → within a few seconds the header shows `stream: reconnecting` and the counters switch to the polled status (no frozen numbers); restart `start_backend.bat` → within ~15 s it returns to `stream: open` by itself (new session needed: monitoring does not survive a backend restart - see Step 10).
| Symptom | Meaning / action |
|---|---|
| `stream: error` forever and Network shows 401 | token expired/deleted: sign in again |
| `stream: open` but counters do not move | monitoring is not running (start it) or traffic is idle |
| Network shows 406 | should be impossible (fixed - found by my HTTP check); send me the response |
| Updates only arrive in bursts after a long delay | some antivirus/proxy buffers streams; try without it and tell me |
[ ] PASS  [ ] FAIL

---------------------------------------------------------------------------------------------------
## STEP 10 - Safe start and stop of monitoring
1. Click **Stop monitoring** while live capture runs. **Expected:** returns in a few seconds; banner "No session"/status `stopped`; counters stop. Check: `curl -s http://127.0.0.1:8000/api/monitoring/sessions/ -H "Authorization: Token %TOKEN%"` → newest session has `"status":"stopped"` and a `stopped_at`, `stats.flows_generated` filled.
2. Start again immediately - must work (no "already running").
3. Click Start twice quickly / start with a session already running → message "A monitoring session is already running. Stop it first." (HTTP 409).
4. Choose an invalid interface (or stop Npcap) → status **failed** with message + hint, no crash, and Stop still works.
5. **Crash recovery:** with monitoring running, close the backend window abruptly (X button). Start `start_backend.bat` again. **Expected line:** `jobs marked failed: []; monitoring sessions marked stopped: 1`; the old session shows `stopped`, "Interrupted (backend stopped)."; the Alerts/flows already stored remain. (Verified on Linux with `kill -9`: the stuck session and a stuck job were fixed, completed jobs untouched.)
6. Task Manager: after Stop, CPU of python.exe returns to idle; no `Npcap`-related errors in the backend window.
[ ] PASS  [ ] FAIL

---------------------------------------------------------------------------------------------------
## STEP 11 - Gemini (ONLY after you have a key)
```
cd /d C:\path\to\threat-hunter
.venv\Scripts\activate.bat
pip install google-genai
notepad .env
```
In `.env` set `GEMINI_API_KEY=your_key` (no quotes, no spaces). Optional: `GEMINI_MODEL=<a model your key can use>`. Restart `start_backend.bat`.
Check: Settings page → Gemini: **configured - model ...** (the key itself is never shown). Then Investigations → open one → **Re-run agent workflow**.
**Expected:** heading "Narrative source: **gemini**" and a block "**Gemini-generated**" with five sections (observed evidence, ML predictions, possible explanations, unconfirmed hypotheses, recommended defensive actions); no invented IPs; wording never says "confirmed".
**Also test the failure modes (each must degrade gracefully):** key blanked → Settings "Not configured", narrative `deterministic`; wrong key → `deterministic_fallback (Gemini unavailable: invalid_api_key)`; many quick re-runs → `quota_exceeded` or `local_rate_limit`.
| Error code | Action |
|---|---|
| `sdk_not_installed` | `pip install google-genai` in the venv, restart backend |
| `invalid_api_key` | recreate key; no spaces/quotes in `.env` |
| `request_failed` | most often a wrong model name: `.venv\Scripts\python.exe -c "from google import genai;c=genai.Client(api_key='KEY');print([m.name for m in c.models.list()])"` then set `GEMINI_MODEL` to one of them |
| `invalid_response` / `overclaiming` / `invented_ip` | the safety filter rejected the model's text; this is by design - send me the code |
This path has **never** been executed against Google's service by me (only a mocked client). Search the backend window for your key (it must not appear anywhere).
[ ] PASS  [ ] FAIL  [ ] SKIPPED (no key)

---------------------------------------------------------------------------------------------------
## STEP 12 - AWS, Azure, GCP (ONLY with credentials)
Correct baseline first (no credentials needed): Hybrid Cloud page shows all three **Not configured**; `Test/Sync` buttons disabled. [ ] baseline OK
For each provider you have, add the variables to `.env`, `pip install -r requirements-optional.txt`, restart backend, then Hybrid Cloud → **Test connection**, then **Sync events**.
* **AWS:** `AWS_REGION`, `AWS_VPC_FLOW_LOG_GROUP` (+ credentials via `aws configure` or standard env vars). Needs VPC Flow Logs (v2 format) delivered to CloudWatch Logs.
* **Azure:** `AZURE_LOG_ANALYTICS_WORKSPACE_ID`; sign in with `az login` (or service-principal env vars); role *Log Analytics Reader*; custom KQL via `AZURE_FLOW_LOG_QUERY` (the default table `NTANetAnalytics` may not exist in your workspace).
* **GCP:** `GCP_PROJECT_ID`; `gcloud auth application-default login`; role *Logs Viewer*.
**Expected state progression:** Not configured → *Configured - not tested* → **Connected** (only after Test succeeds) / *Connection error* with the provider's message. After Sync: "Imported events" table fills; the log table shows `imported N event(s)`; an alert (mode `cloud`) appears **only if** the rules fire (e.g. a scan); normal traffic correctly produces none.
**Notes:** cloud events are analysed by the rule-based agents only (the output says ML was not applied). I have never connected to a real AWS/Azure/GCP account; the normalisers and flow are tested with mocked events only. Send me the exact error text on failure.
[ ] AWS  [ ] Azure  [ ] GCP   (PASS/FAIL/SKIPPED each)

---------------------------------------------------------------------------------------------------
## STEP 13 - test_model_metrics.py (fixed by me; confirm on your machine)
Cause: the test imports `LIMITATIONS`, `build_metrics_record`, `compute_evaluation_metrics`, `save_metrics` from `ml/train_anomaly.py`, which only had a simpler `calculate_metrics`. Fix: the four helpers (taken unchanged from your own `ml/train_anomaly_backup.py`) were added to `ml/train_anomaly.py`; `main()` is untouched; the test gained a cross-check that `calculate_metrics` agrees with the validated helper.
```
cd /d C:\path\to\threat-hunter
.venv\Scripts\activate.bat
set PYTHONPATH=%CD%
python tests\test_model_metrics.py
```
Expected: `model metrics tests passed`.   [ ] PASS  [ ] FAIL
Note: `train_anomaly.main()` does not call the new helpers (unchanged behaviour); they are tested building blocks.

---------------------------------------------------------------------------------------------------
## STEP 14 - Run all tests again and fill the final report
```
cd /d C:\path\to\threat-hunter
.venv\Scripts\activate.bat
set PYTHONPATH=%CD%
python run_all_tests.py
cd backend
python manage.py test hunter alerts
python manage.py check
python manage.py makemigrations --check --dry-run
cd ..\frontend
npm test
npm run build
```
**Expected (Linux sandbox results; Windows should match except where noted):**
* `run_all_tests.py`: 13 lines `PASS`, no `FAILED:` line. (`test_capture.py` skips its Linux-only loopback test silently on Windows.)
* `Ran 40 tests ... OK` (a few WARNING lines about 4xx/5xx responses are normal - they come from tests that provoke errors on purpose).
* `System check identified no issues (0 silenced).` and `No changes detected`.
* `# tests 24 # pass 24 # fail 0`.
* `npm run build`: Vite prints `✓ N modules transformed.` and `✓ built in ...s`, creating `frontend\dist`. **I could not run `vite build` (no Windows/Rollup binaries offline); I only verified the code compiles with esbuild.** A failure here is plausible - send me the output.
Finally fill `VALIDATION_REPORT.md` section B (PASS/FAIL/SKIPPED + notes) and send it with any failure output.

[ ] PASS  [ ] FAIL
