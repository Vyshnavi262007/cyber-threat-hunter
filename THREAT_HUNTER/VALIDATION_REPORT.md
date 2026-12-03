# VALIDATION REPORT

**Rule for this file:** a result is recorded as PASS only if the command was actually executed and its output observed.
Everything else is `NOT EXECUTED`. Section A = executed by me in a **Linux sandbox** (no internet, no Windows, no browser, no Npcap, no API keys).
Section B = the 14 Windows steps from `VALIDATION_GUIDE.md`: **you** fill in the *Windows result* column.
Sandbox clock at time of writing: 2 Nov 2026. Package validated: `Threat_Hunter_RealTime_Dataset_Gemini_Final.zip` (rebuilt after the fixes in section C).

## A. Executed in the Linux sandbox (evidence)
| # | What was run | Result | Evidence |
|---|---|---|---|
| A1 | `python run_all_tests.py` (framework-free suites) | **PASS 13/13**, exit 0 | test_agents, test_anomaly, test_baseline, test_capture, test_dataset_ml, test_detection, test_explain, test_features, test_investigation_cloud, test_llm_analysis, **test_model_metrics**, test_preprocessing, test_risk |
| A2 | `python tests/test_model_metrics.py` | **PASS** (`model metrics tests passed`) | was FAIL (ImportError) before the fix in C5 |
| A3 | `python manage.py test hunter alerts` | **PASS: Ran 40 tests, OK** (21 new + 19 legacy), exit 0 | includes auth/roles, dataset upload+job+alerts+dedupe+lifecycle+reports, agents, mocked Gemini + fallback, PCAP-replay monitoring + events, start/stop/409, capture failure, SSE view (with the browser's `Accept` header), cloud states/ingest/normalisers |
| A4 | `manage.py check` / `makemigrations --check --dry-run` | **PASS** (no issues / no changes) | migrations 0001, 0002 |
| A5 | `npm test` equivalent (`node --test` in frontend/) | **PASS 24/24** | 19 original + 5 new SSE-client tests (chunk parsing, auth header, reconnect, 401 stop, abort) |
| A6 | Frontend compile check with esbuild (`src/main.jsx` → bundle) | **PASS** (exit 0) | **This is NOT `vite build`**; vite could not run offline |
| A7 | `python tests/http_smoke_check.py` against a **real running `runserver`** (real sockets), fresh DB | **PASS 54/54** (run 3 times: before the SSE fix 50/54, after fix 54/54, then 54/54 on the final code); server log: 0 tracebacks | login 3 roles + bad password; 8 role-permission checks; CORS allow/deny; security headers; SSE 401 without token, SSE `200 text/event-stream`, initial status event, flows+alert+stats events during PCAP replay, first alert 0.44 s after start; replay counts (1283 packets, 501 flows); start synthetic, 409 on second start, stop in 0.62 s; live start without authorisation → 422; bad interface → `failed` + message; upload invalid CSV → 422, non-CSV → 400, viewer upload → 403, valid upload → 201; job completes 750 rows; 3 dataset alerts (Port Scan, DDoS (possible), Brute force on SSH (possible)); CSV exports; markdown report; alert lifecycle incl. 409/422 rules; agents endpoint; settings leak no secret; cloud all `not_configured`; login rate limit → 429 |
| A8 | Real CICIDS2017 file `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` through a full dataset job (CLI), shipped model | **PASS (ran to completion, 8 s)**: 170,231 rows, 135 invalid dropped, 9 alerts, 21 workflows, 126 agent runs, **0 failed**; recall 99.82 %, precision 52.13 %, FPR 1.19 %, TP 2176 / FP 1998 / FN 4 / TN 166053 | recall is optimistic (model trained on this data); see C7 |
| A9 | **Genuine live capture** (Linux raw socket on `lo`, own machine) through the whole app: capture → flows → models → agents → DB | **PASS**: 208 packets → 74 flows, all `mode=live`, 1 Critical Port Scan alert (`live:ml+rules`), session finalised, 0 agent failures | Linux loopback only; Scapy/Npcap/Windows not covered |
| A10 | Live capture while idle (flows must expire without new packets) | **PASS** after fix C4 (`tests/test_capture.py`) | |
| A11 | Crash recovery: `kill -9` backend mid-monitoring + stuck job, then `manage.py cleanup_interrupted` | **PASS**: session → `stopped` ("Interrupted"), stuck job → `failed`, completed job and its summary untouched | |
| A12 | Rebuilt ZIP (236 files, 5.9 MB): `testzip` clean; all required files present (guide, report, smoke script, Node tests, migrations, model); no `.env`/db/node_modules/venv/big CSVs/features.joblib; secret-pattern scan: only the empty `API_KEY=` placeholders in `.env.example`; all 7 `.bat` CRLF + ASCII | **PASS** | |
| A13 | **Fresh extraction of that ZIP**: `run_all_tests.py` 13/13, `node --test` 24/24, `manage.py test hunter alerts` 40 OK, and `http_smoke_check.py` against a server started from the extracted copy 54/54, 0 tracebacks in its log | **PASS** | the final report text was edited after this run (documentation only) |
| A14 | Bat-file lint (bytes): all 7 `.bat` = CRLF, ASCII only | **PASS** | verified with Python byte counts |

## B. Windows validation (YOU fill in) - nothing below has been executed by me on Windows
| Step | Windows result | Date | Notes / error text sent to me |
|---|---|---|---|
| 1 setup_windows.bat | NOT EXECUTED | | |
| 2 start_all.bat (backend + frontend start) | NOT EXECUTED | | |
| 3 backend/frontend reachable + `tests\http_smoke_check.py` (expect 54/54) | NOT EXECUTED | | |
| 4 nine dashboard pages in a browser (never rendered by me) | NOT EXECUTED | | |
| 5 login, roles, permissions | NOT EXECUTED | | |
| 6 CICIDS2017 upload + dataset pipeline (expect the numbers in A8) | NOT EXECUTED | | |
| 7 Scapy + Npcap capture setup | NOT EXECUTED | | |
| 8 live traffic → flows → agents → alerts (8a/8b scan test) | NOT EXECUTED | | |
| 9 SSE in the dashboard (incl. reconnect) | NOT EXECUTED (server side verified in A7; browser not) | | |
| 10 safe start/stop + crash recovery on Windows | NOT EXECUTED (Linux equivalents A7/A11) | | |
| 11 Gemini with a real key | NOT EXECUTED - requires your key (mock-only so far) | | |
| 12 AWS / Azure / GCP | NOT EXECUTED - requires credentials (mock-only so far) | | |
| 13 test_model_metrics.py | Linux: **PASS** (A2). Windows: NOT EXECUTED | | |
| 14 full test run + `npm run build` | Linux: PASS (A1-A6, except `vite build`). Windows: NOT EXECUTED | | |

## C. Defects found during validation and their disposition
| # | Defect | Found by | Status |
|---|---|---|---|
| C1 | **SSE returned HTTP 406** when the browser sends `Accept: text/event-stream` (DRF only offered JSON) - live updates would never have reached the dashboard | real-HTTP smoke check (the Django test client had hidden it) | **Fixed**; regression test in `hunter/tests.py` sends the real header; smoke check 54/54 |
| C2 | Seven `.bat` files were not CRLF | byte lint | **Fixed**, verified |
| C3 | `ScapyProvider` mapped only RuntimeError/OSError to "capture unavailable"; an unknown interface (ValueError) would be retried for ~14 s | code review for the Windows path | **Fixed**; tested **with a fake scapy module only** (real Scapy not testable here) |
| C4 | Live flows were not emitted while the wire was idle (expiry only ran on packet arrival) | real loopback capture | **Fixed** (idle ticks); real-packet test added |
| C5 | `tests/test_model_metrics.py` failed (pre-existing): helpers missing from `ml/train_anomaly.py` | run_all_tests | **Fixed**: helpers copied unchanged from your `train_anomaly_backup.py`; `main()` untouched; cross-check test added. Note: `main()` still uses `calculate_metrics`, not the new helpers |
| C6 | Dashboard stream client never reconnected; counters could freeze after a backend restart | review | **Fixed in code**: reconnect with back-off, polled status used when the stream is not open; logic verified by 5 Node tests; **never exercised in a browser** |
| C7 | **Alert noise from false positives**: on a file with only web attacks, 7 of 9 alerts are clusters of benign flows flagged by the model (FPR 1.19 %, precision 52 %) | dataset run A8 | **OPEN - model characteristic**, not changed (no redesign). Expect it on live traffic too |
| C8 | Session DB row shows `starting` while running (final status written at stop/cleanup); live status endpoint is correct | crash test A11 | OPEN - cosmetic |
| C9 | API tokens never expire (until Sign out) | review | OPEN - by design in this version |
| C10 | `POST /api/jobs/<id>/cancel/` exists but has no UI button and is untested | review | OPEN - untested |
| C11 | Earlier defects fixed in session 2 (dataset jobs without ML flags produced no alerts, floods split per source, rule-flagged flows not stored, DRF `?format=` hijack, viewer predict 403, stale cloud connection overwrite, port-scan mislabel without IPs) | tests | Fixed, covered by tests |

## D. Explicitly NOT verified anywhere
Windows execution of any script; Scapy and Npcap (even on Linux); the dashboard in any browser; `vite build`; real Gemini (mock only); real AWS/Azure/GCP (mock only); PostgreSQL; live threat-intel APIs; datasets larger than ~170k rows; job cancellation; behaviour with a real NIC under real traffic.

## E. How to reproduce Section A (Linux)
```
export PYTHONPATH=/path/to/pydeps:.            # sandbox only: Django borrowed from the original Windows venv
python run_all_tests.py
cd backend && python manage.py test hunter alerts && python manage.py check && python manage.py makemigrations --check --dry-run
cd ../frontend && node --test
# real-HTTP check: start `python manage.py runserver 127.0.0.1:8000` on a bootstrapped DB, then
python tests/http_smoke_check.py
```
