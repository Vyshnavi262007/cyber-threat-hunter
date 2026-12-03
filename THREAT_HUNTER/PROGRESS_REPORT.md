# PROGRESS REPORT — CHECKPOINT 02 (supersedes 01)

## NEW IN CHECKPOINT 02 — Monday dataset failure: ROOT CAUSE FOUND + FIXED (see MONDAY_DATASET_FAILURE_REPORT.md)
`UnboundLocalError` on `Q` in `jobs.py::run_job` finalisation (local re-import shadowed the module import). Fixed; invalid-row audit policy, clearer failure messages and safe retries added; 4 framework-free tests executed and passed; 3 Django tests written, not run.
Note: the Agent Workflow 500 is still NOT proven to share this cause (an undefined-name scan of views/pipeline found nothing); steps below still apply.

---
# (Checkpoint 01 content follows)

Baseline: `THREAT_HUNTER_FINAL_VERIFIED.zip` (your upload). Nothing was rebuilt; frontend, auth, models, ML and the six agents are untouched.

## Environment limits of this session (important)
- The sandbox has **no network**, so Django / DRF could **not be installed**. The Django test suite, `manage.py check`,
  migrations and the real HTTP endpoint were **NOT executed**. Frontend `npm install` / tests / build were also **NOT executed**.
- The error was **NOT reproduced** against a live server, so the exact root cause is **not proven**.

## PHASE 1 — Inspect & diagnose: DONE (static + partial runtime)
What was actually run (Django stubbed, ORM mocked, pandas 3.0.6, Python 3.12):
- `pipeline.analyze_frame` + all six real agents over frames shaped like `frames_from_flows` output, with and without IPs:
  all six agents completed, no exception, all payloads JSON-safe (no NaN / numpy types). So the agent logic itself is not the failure.
Findings from reading the code (these are facts about the code, not proof of the 500):
1. The button sends `{}`. The endpoint then took the newest 5,000 flagged flows from **every** job, session and mode, built one
   frame and set `mode/dataset/job/session` from only the first row. This is the only substantive difference from the
   working dataset-job path (and from the existing test, which passes a `job_id`).
2. `rule_hits()` raised `KeyError` if `total_packets` was absent (e.g. cloud-style rows) and treated NaN incorrectly.
3. `save_workflow()` was not atomic: a failure mid-way could leave a WorkflowRun with missing agent records.
4. `ThreatAlert.evidence` and `WorkflowRun.scope` were written without JSON sanitising (numpy scalars would raise TypeError).
5. Any exception became the generic "Internal server error. See backend logs." with no error id.
6. No protection against double-click / concurrent runs.

## PHASE 2 — Fix Agent Workflow: PARTIALLY DONE (code changed, not executed)
Changed (`backend/hunter/views.py`, `backend/hunter/services/pipeline.py`):
- Default scope = the single newest job (or session) with flagged flows; explicit `job_id`/`session_id`/`alert_id` still honoured.
- Integer validation (400), unknown job/session (404), `max_clusters` clamped 1..50.
- Duplicate concurrent runs for one scope -> HTTP 409.
- Failures are logged with traceback + `error_id` + stage + scope and returned as
  `{"error": "Agent workflow failed during '<stage>' (<ExceptionType>) ... error id XXXX", "details": {...}}` (internal message not leaked).
  The frontend already displays `body.error`, so the user now sees the stage, exception type and error id.
- `save_workflow` wrapped in `transaction.atomic()`; `scope` and alert `evidence` passed through `_jsonable`.
- `rule_hits` guarded against missing columns / NaN packets.
- 11 regression tests added: `AgentWorkflowRegressionTests` in `backend/hunter/tests.py` (**written, NOT run**; syntax-checked only).

**Most valuable next step:** run the app, click the button again. If it still fails, the message now contains
`stage` and exception type; also paste the traceback logged by logger `hunter.agents` (the backend console), keyed by that error id.

## PHASES 3–6 — NOT STARTED
Gemini backend, chatbot UI, contextual assistance, full test run, docs, final ZIP: all pending.

## Test results (exact)
| Check | Result |
|---|---|
| Python syntax check of edited files | passed (executed) |
| Django-free harness: analyze_frame + 6 agents, 2 data shapes | passed (executed) |
| `rule_hits` with missing columns | passed (executed) |
| `python manage.py test` (incl. 11 new tests) | NOT RUN (no Django) |
| Frontend tests / build | NOT RUN (no node_modules/network) |

## Windows commands to verify this checkpoint
```
cd backend
python manage.py check
python manage.py test hunter.tests.AgentWorkflowRegressionTests hunter.tests.AgentApiTests
```
Send me any failures (full text) and I will fix them first.

## Next exact task for the next session (updated)
0. Run the Windows commands in MONDAY_DATASET_FAILURE_REPORT.md; re-run Monday; report results/errors.
(Original list follows)
1. Upload this ZIP + the output of the two test commands above (and the backend traceback if the button still fails).
2. Fix any failing workflow tests. 3. Then start PHASE 3 (Gemini backend: `GeminiChatService`, models `GeminiConversation`/`GeminiMessage`, `/api/gemini/...`).
Note: `agents/gemini_client.py` already exists (Investigation agent only) — extend, don't duplicate; check the installed SDK (`google-genai`) and keep `GEMINI_MODEL` env-configurable.

---

## Session 03 (2026-11-04) — Gemini assistant + failure review. READ THE STATUS LABELS.

**Sandbox limits of this session:** Python 3.12.3, Node 22, **no Django / DRF installed, no internet, no pip/npm index**.
Consequently **no Django command could be executed**: `manage.py check`, `makemigrations --check`, `migrate`, `test`, `runserver` are all **NOT RUN**.
Nothing below that depends on Django is claimed as verified. Status vocabulary: **PASS** = executed here and passed · **FAIL** · **BLOCKED** = cannot run in this sandbox · **NOT RUN**.

### Result table
| Area | Status | Evidence / note |
|---|---|---|
| Monday `Q` scoping fix (jobs.py) | **PASS (code review + executed regression)** | `from django.db.models import Q` is module-level; no shadowing local import. `tests/test_job_regression.py` 4/4 executed and passed (incl. symtable guard). |
| Monday invalid-row accounting (NaN / ±Infinity) | **PASS (executed on 60,000-row fixture)** | 437 injected invalid rows → valid 59,563 + invalid 437 = 60,000 = `count_rows`; row numbers identical to injected rows; 7,000-row chunks. Fixture derived from `sample_flows_with_ips.csv`, **not the real Monday file**. |
| Real `Monday-WorkingHours.pcap_ISCX.csv` (529,918 rows) through Django | **BLOCKED / NOT VERIFIED** | File not available; no Django. Must be run on Windows (steps below). Do not treat the earlier FAILED job as fixed until a new run shows `completed`. |
| Job finalisation / transactions / retry de-dup / cancelled & failed states (Django) | **NOT RUN** | `DatasetJobFinalisationRegressionTests` (3) + existing job tests need Django. |
| Six-agent orchestrator on real data | **PASS (executed outside Django)** | Real Isolation-Forest artifact + real orchestrator: status `completed`, all 6 agents completed, risk 74.3 / High, JSON-serialisable. Supervised model could not be unpickled here (sandbox sklearn 1.9.1 vs project-pinned 1.8.0) so ML attack scores were not used. |
| `POST /api/agents/run/` (HTTP, auth, permissions, persistence) | **NOT RUN** | 14 tests in `AgentWorkflowRegressionTests` (11 earlier + 3 added now: unknown session/alert 404, investigation-agent failure, persisted-results-match-UI). Concurrent-run guard test present (409). |
| Original HTTP-500 root cause | **UNCONFIRMED** | The original traceback was never captured. Agent layer proven healthy, so the fault was in the Django view/persistence layer. Fixes from Checkpoint 02 target the most plausible causes. If the button still fails on your machine, send the backend log line `Run Agent Workflow failed error_id=...` (it contains stage + exception type + traceback). |
| Gemini client (chat mode, redaction, rate limit, verification notes) | **PASS** | `tests/test_gemini_chat_client.py` 14/14 executed. A real redaction gap (`token: value`) was found by the test and fixed. |
| Gemini Django endpoints + persistence + isolation (19 tests, mocked) | **NOT RUN** | Written in `hunter/tests.py::GeminiAssistantTests`. |
| Migration `0007_gemini_chat.py` | **NOT RUN** | Hand-written to mirror the models; `makemigrations --check` must be run on Windows. |
| Real Gemini API call | **BLOCKED** | No network / API key. All automated tests use a mocked callable. |
| Frontend `npm test` | **PASS** | 47/47 (31 earlier + 16 new: markdown safety, suggested questions, 8-module prompts, API contract). |
| Frontend JSX/imports | **PASS (esbuild bundle of src/main.jsx)** | 237 KB bundle, all imports resolve, JSX parses. |
| `npm run build` (Vite) | **BLOCKED** | Vite not installed, no registry. Run `npm ci && npm run build` on Windows. |
| Browser/UI E2E, login/logout, password change, token expiry, upload, monitoring, alerts, FP handling, investigations, PDF/CSV export, TI, job cancellation | **NOT RUN** | Need Django + browser. Existing Django tests for these were not executed this session. |
| Windows scripts | **NOT RUN** | `setup_windows.bat` now selects Python 3.12 explicitly (see below). Syntax reviewed by hand only. |
| PostgreSQL, Npcap/live capture, cloud accounts, external TI providers | **BLOCKED** | External. |

### What changed this session
**Gemini backend** — `agents/gemini_client.py` extended (no second client): `GeminiExplainer.chat()`, `redact_secrets()`, per-user rate limit (`GEMINI_CHAT_MAX_CALLS_PER_MINUTE`),
error classification with key scrubbing, optional IP tokenisation, and automated verification notes (CVEs / IPs not present in your data, "confirmed attack" wording, reputation claims).
New models `ChatConversation`, `ChatMessage` (+ migration 0007). New `hunter/services/gemini_context.py` builds module-specific, read-only, secret-redacted context from real DB rows
(Overview, Dataset, Real-Time, Agents, Alerts, Investigations, Hybrid Cloud, Model, Settings, General) and states `"available": false` when data is missing.
Endpoints: `GET /api/gemini/status/`, `POST /api/gemini/assist/`, `GET|POST /api/gemini/conversations/`, `GET|PATCH|DELETE /api/gemini/conversations/<id>/`,
`POST .../messages/`, `POST .../retry/`. Auth required; strictly owner-scoped (other users, including admins, get 404); 4,000-char limit; module/params validated; `gemini` throttle scope (40/min);
credentials pasted by users are redacted before sending **and** before storing. Gemini has no tool/endpoint capable of blocking, isolating or remediating; the system prompt forbids it and responses are post-checked.

**Gemini frontend** — sidebar section **Gemini AI Assistant** (conversation list, new/rename/delete-with-confirmation, persistent history, Markdown + copyable code blocks, copy response, loading indicator,
error + Retry, 8 suggested questions, empty state, responsive). Expandable **Ask Gemini** drawer on all eight modules, bound to that module's live data (job / investigation focus passed when selected).
Markdown is rendered into React elements (no `innerHTML`); links limited to http(s)/mailto.

**AI Agents page** — after *Run Agent Workflow* each workflow now shows status, severity, risk score, per-agent table and structured outputs (previously only a count line).

**Windows** — `setup_windows.bat` picks `%LOCALAPPDATA%\Python\pythoncore-3.12-64\python.exe`, else `py -3.12`, else PATH python 3.11/3.12; refuses to reuse a `.venv` built with an unsupported Python;
always installs `google-genai`. The database is never deleted: `backup_database.py` runs before every migrate (unchanged).

### Pending / next session
1. On Windows: `python manage.py check`, `makemigrations --check --dry-run`, `migrate`, then the Django test classes listed in `NEXT_SESSION_PROMPT.md`. Fix whatever fails.
2. Run the real Monday file; confirm `completed`, invalid rows = 437, results open in the UI.
3. Click *Run Agent Workflow* on a processed dataset; if it errors, send the log line described above.
4. Set `GEMINI_API_KEY`, test chat + the eight contextual panels with a real key.
5. `npm ci && npm run build`; browser walkthrough of all nine sections.
