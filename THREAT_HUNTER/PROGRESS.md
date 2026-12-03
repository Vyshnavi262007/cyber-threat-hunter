# PROGRESS.md - state at end of session 3 (validation & reliability)

Session 3 added only validation/reliability work: VALIDATION_GUIDE.md, VALIDATION_REPORT.md, tests/http_smoke_check.py, SSE 406 fix, CRLF .bat files, Scapy start-failure mapping, SSE client reconnect (+5 Node tests), test_model_metrics fix. See VALIDATION_REPORT.md sections A, C, D for exact status.


## Status: feature-complete implementation, verified as far as the build sandbox allows. See "NOT verified" before claiming anything.

### Done and VERIFIED (executed in the sandbox)
* Capture: parsing, pcap/pcapng, flow assembly, monitor engine, PCAP replay, synthetic mode, **real live capture on Linux loopback end-to-end** (flows -> models -> agents -> alert, session finalised). `tests/test_capture.py` PASS.
* Six agents + orchestrator + risk (cap/dedup) + TI (mocked transport) + Gemini (**mocked client only**). `tests/test_agents.py` PASS.
* Dataset validation/cleaning/feature consistency/thresholds/metrics + a real CICIDS2017 CSV. `tests/test_dataset_ml.py` PASS.
* Django: `python manage.py test hunter alerts` = 40 tests OK (21 new + 19 legacy); `check` OK; `makemigrations --check` clean (migrations 0001, 0002).
* Real end-to-end dataset job on a real CICIDS2017 file (170,231 flows, 8 s, 9 alerts, 126 agent runs, 0 failed).
* ML: supervised model trained & saved; evaluation_report.json; before/after in docs/EVALUATION.md. Checkpoint resume of training WAS exercised (works).
* Frontend: all 9 pages + login written; `npm test` 19/19; esbuild bundle compiles.
* `python run_all_tests.py`: 12/13 PASS (test_model_metrics.py fails - PRE-EXISTING, imports functions absent from shipped ml/train_anomaly.py).
* Windows .bat scripts, README, docs/*, requirements*, .env.example, .gitignore written.

### NOT verified (could not be tested in the sandbox)
Scapy/Npcap/Windows capture; real Gemini SDK call; real AWS/Azure/GCP; PostgreSQL; `vite build` and the UI in a browser (never rendered or clicked); the .bat scripts (never executed); live threat-intel APIs; browser SSE client (fetch-stream code compiled, not run).

### Bugs fixed this session
dataset jobs produced no alerts (rules never ran without ML flags) · rotating-source floods split into 120 clusters · rule-flagged flows not stored (added NetworkFlow.rule_flag) · DRF `?format=` hijacking export endpoints · viewers could not call predict · stale connection overwrite in cloud sync · port-scan rule mislabelled DoS/Bot clusters when no IPs · live flows never expired while traffic was idle (idle ticks) · legacy tests now authenticate.

### Known open items
* Supervised model: 0% recall on CICIDS Bot (hold-out), ~0 on unseen families, flags 0/750 synthetic-generator flows -> domain shift; no zero-day claim possible.
* Live feature extraction is a re-implementation of CICFlowMeter stats (not bit-identical).
* Dataset jobs are not resumable (re-run; alerts de-dupe). `manage.py cleanup_interrupted` handles stuck jobs/sessions (tested: runs, no-op case only).
* Gemini default model id (`gemini-2.5-flash`) unverified against the live service.
* Frontend: no automated UI tests; first browser run may reveal layout/runtime issues.

### Commands
See README "Commands". Sandbox-only: `export PYTHONPATH=/home/claude/pydeps:.` (Django borrowed from the uploaded Windows venv).


## Continuation checkpoint — 2026-11-03

Working directory: `threat_hunter_complete_final_work` (separate extraction from `Threat_Hunter_FINAL_THEME_FIXED(3).zip`; original archive untouched).

### Implemented in this continuation
- Added `hunter.authentication.ExpiringTokenAuthentication`, using existing DRF database tokens and `AUTH_TOKEN_TTL_HOURS` (default 24). Expired tokens are rejected and deleted; login rotates expired tokens. Existing password authentication and roles remain in place.
- Frontend API client now invokes a session invalidation callback on authenticated HTTP 401. App clears sessionStorage and returns to Login; logout calls backend token invalidation first, then always clears the browser token. Failed public login is outside the protected API client.
- Added `ThreatAlert.observed_jobs` M2M and additive `hunter.0003_threatalert_observed_jobs` migration. Migration backfills the existing `job_id` association; pipeline adds each observing job without deleting old associations.
- Added dataset/job filtering to job history, workflow history, agent summaries, alerts and investigations. Job export includes alerts observed by that job; alert exports stream all matching records. Alert/investigation JSON now exposes dataset/job provenance.
- Dataset Analysis now retrieves processing history and allows selecting an older job. Selected dataset/job scope is propagated to Alerts, Agents and Investigations.
- Dataset reader now supports a source-record cap (including invalid rows), counts exact duplicate rows with a disk-backed SQLite hash index, and preserves duplicates as individual observations. Job summary reports sampled source rows, duplicate rows and remaining unprocessed source rows.
- Job summary alert/investigation counts include historical observed-job associations. Flow CSV export includes dataset/job identifiers.
- Added backend regression tests for expired token/logout/failed public login and multi-dataset/multi-job alert provenance/export isolation.
- Added framework-free dataset source-cap and duplicate-accounting test.

### Tests actually run in this continuation
- `py_compile` for changed Python backend, migration, tests and dataset module: PASS.
- `tests/test_dataset_source_cap.py`: PASS.
- `tests/test_features.py`: PASS.
- `tests/test_preprocessing.py`: PASS.
- `tests/test_risk.py`: PASS.
- `tests/test_anomaly.py`: PASS.
- `tests/test_baseline.py`: PASS.
- `tests/test_investigation_cloud.py`: PASS.
- `tests/test_model_metrics.py`: PASS.
- `tests/test_llm_analysis.py` was started but the combined command hit the 120-second execution ceiling before reporting a result; do not count as passed.
- Django integration/migration tests not yet runnable because Django, DRF and django-cors-headers are not installed and package-index access is unavailable.
- Frontend npm install/build not yet run in this continuation; node_modules is absent and package installation may be blocked by network/cache.
- No full CICIDS2017 dataset (>50 MB) is present in `/mnt/data`; full-file test not run.
- No Windows/Npcap environment or browser is available in this sandbox.

### Next steps
1. Run remaining framework-free tests individually with bounded timeouts.
2. Run frontend unit tests/build if dependencies can be installed or are cached.
3. Review capture, cloud and agent implementations and test their dependency-free paths.
4. Add/update Windows and user guides, final report, known limitations and exact verification commands.
5. Validate archive contents/secrets, create `THREAT_HUNTER_COMPLETE_FINAL.zip`, and verify ZIP integrity.

## Continuation checkpoint — 2026-11-03 (final package preparation)

### Additional implementation completed
- Historical provenance was extended beyond the primary FK: `Investigation.observed_workflows` records every workflow attached to a deduplicated investigation. The additive migration backfills the primary `Investigation.workflow` and also reconstructs earlier alert/job/workflow associations from retained `AlertAction` notes containing workflow execution IDs.
- Historical investigation detail now returns all observed workflows; the UI chooses the workflow matching the selected job. Investigation detail, notes, rerun and report endpoints enforce the requested dataset/job scope. Rerun can target the selected historical job.
- Alert detail and lifecycle transitions accept dataset/job scope; alert actions from the selected Alerts view include that scope.
- Alerts gained free-text search and visible dataset/job provenance. Investigations gained search/status/severity filtering, pagination and dataset/job provenance. Agent cards/history show dataset/job association.
- Scope changes clear previous `useResource` data immediately and scoped module instances remount, preventing stale results from a previously selected dataset/job from remaining visible while the next request loads.
- Added `backup_database.py`: uses SQLite's backup API and `PRAGMA integrity_check`; setup/start scripts abort migration if backup fails. PostgreSQL instructions use `pg_dump`.
- Windows setup validates 64-bit Python 3.11/3.12 and Node 18+, uses `npm ci`, and all root batch scripts are normalised to ASCII CRLF.
- Added/updated README, USER_GUIDE, WINDOWS_SETUP, CONFIGURATION_GUIDE, DATASET_PROCESSING_GUIDE, REALTIME_MONITORING_GUIDE, AGENT_ARCHITECTURE, FINAL_TEST_REPORT and KNOWN_LIMITATIONS.

### Latest test results
- Python syntax compilation for changed backend, migration, dataset reader, backup helper and tests: PASS.
- `backup_database.py` tested against a temporary valid SQLite DB: timestamped backup created, `PRAGMA integrity_check` passed, and test row preserved.
- Framework-free Python tests passed: `test_dataset_source_cap`, `test_features`, `test_preprocessing`, `test_risk`, `test_anomaly`, `test_baseline`, `test_investigation_cloud`, `test_model_metrics`, `test_llm_analysis`, `test_explain`, `test_agents`, `test_capture`, `test_dataset_ml`.
- `test_capture.py` still reports raw-socket live loopback capture was not executed because this sandbox has no capture permission; PCAP/provider tests pass.
- `test_dataset_ml.py` confirms the full CICIDS2017 branch was skipped because no full dataset is present; it tests the supplied sample and reports 0/750 synthetic sample flows flagged by the supervised model.
- `tests/test_detection.py` timed out after 100 seconds; no pass claimed.
- Frontend `npm test`: PASS, 31/31.
- TypeScript JSX/JS syntax parse: PASS, 28 files, 0 diagnostics.
- Active CSS SHA-256 matches source ZIP exactly; no CSS file was modified.
- `npm ci` timed out after 120 seconds and left incomplete `node_modules`; `npm run build` fails with `vite: not found`.
- Django check/migration/test commands remain blocked by missing Django/DRF packages; pip install attempt failed because package index DNS/network is unavailable.
- Windows, browser, full CICIDS2017, Windows Npcap, live cloud and live Gemini tests were not available in this environment.

### Final packaging
- The source archive remains untouched. The work tree is a separate extraction.
- Final ZIP will exclude `node_modules`, caches, virtual environments, private `.env`, database files, generated credentials and large CICIDS datasets; model artifacts and PCAP/sample fixtures are retained.
- Exact pending verification steps are listed in `FINAL_TEST_REPORT.md`, `WINDOWS_SETUP.md` and `KNOWN_LIMITATIONS.md`.
- Job JSON export now also includes investigations and the workflows observed for those investigations, in addition to alerts and job-scoped flows. Investigation report export selects the workflow for the selected historical job.
