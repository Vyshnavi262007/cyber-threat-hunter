# API (all under /api/, `Authorization: Token <token>` except login/health)
Auth: `POST auth/login/` {username,password} → token, role · `POST auth/logout/` · `GET auth/me/` · `GET health/`.
Overview/settings: `GET overview/` · `GET settings/` (no secrets) · `GET audit/` (admin).
Datasets: `GET|POST datasets/` (multipart `file`) · `GET datasets/server-files/` · `POST datasets/server-files/` {name} · `GET datasets/<id>/` · `POST datasets/<id>/process/` {chunk_size,run_agents,max_rows,max_incidents} → 202 job · `GET jobs/`, `GET jobs/<id>/`, `POST jobs/<id>/cancel/`, `GET jobs/<id>/export/?format=csv|json`.
Flows/model: `GET flows/?mode&job&session&dataset&family&flagged=1&ip&port&date_from&date_to&page&page_size` · `POST predict/` {flows:[raw rows]} (not stored) · `GET models/` · `GET model-metrics/` · `GET model-evaluation/`.
Agents: `GET agents/` · `POST agents/run/` {alert_id|job_id|session_id} · `GET agents/executions/`, `GET agents/executions/<id>/`.
Alerts: `GET threat-alerts/?status&severity&category&ip&mode&source&date_from&date_to&ordering=risk` · `GET threat-alerts/<id>/` · `POST threat-alerts/<id>/transition/` {to,note} (forward only; resolve needs a note) · `GET exports/alerts/`.
Investigations: `GET investigations/` · `GET investigations/<id>/` · `POST investigations/<id>/notes/` · `POST investigations/<id>/rerun/` · `GET investigations/<id>/report/?format=md|html|json`.
Monitoring: `GET monitoring/capabilities|interfaces|status|sessions|live-alerts/` · `POST monitoring/start/` {kind: live|pcap_file|synthetic_test, interface, bpf_filter, pcap_name, scenario, authorised} (admin) · `POST monitoring/stop/` (admin) · `GET monitoring/stream/` (SSE: status, stats, flows, alert).
Cloud: `GET cloud/providers/` · `POST cloud/<aws|azure|gcp>/test|sync/` (admin) · `POST cloud/ingest/` · `GET cloud/events/`, `GET cloud/logs/`.
Legacy (original app, kept): `summary/`, `alerts/`, `alerts/<id>/…`, `hybrid-cloud/…`, `llm/status/` - now require authentication. The original placeholder `agents/` handlers were replaced by the real orchestrator at the same paths.
Throttles: anon 30/min, user 600/min, login 10/min, heavy 30/min (env-configurable). Errors: `{"error": "...", "details": ...}`.

## Continuation APIs (authenticated)

| Method | Endpoint | Purpose |
|---|---|---|
| GET / POST | `/api/model-evaluation/` | List the signed-in user's evaluation history; upload a labelled CSV to queue a new background evaluation. Multipart form field: `file`; optional `threshold_method`. |
| GET | `/api/model-evaluations/<id>/` | Evaluation status and stored result details. Records are owner-scoped. |
| GET | `/api/model-evaluations/<id>/export/?format=json\|csv` | Export the signed-in user's evaluation result. |
| GET | `/api/model-evaluations/compare/?ids=1,2` | Compare two to ten completed evaluation runs owned by the user. |
| GET | `/api/models/compare/?ids=1,2` | Compare registered model-version records and their metrics. |
| GET / POST | `/api/xai/explanations/` | Read the user's saved explanations; save a SHAP validation-row example with `evaluation_id` + `sample_index`, or save recorded flow evidence with `flow_id`. |
| POST | `/api/threat-intel/lookup/` | Query `abuseipdb`, `virustotal` or `otx` using an `indicator` (IP/domain/URL/hash; AbuseIPDB is IP-only). |
| PATCH | `/api/investigations/<id>/` | Update investigation `status` and/or `assigned_to` (active user ID or null). |

The evaluation API is asynchronous: the initial POST returns HTTP 202 and a queued evaluation record. Poll the detail endpoint for status. TreeSHAP local examples are available only when SHAP is installed, enabled and compatible with the evaluated estimator. The XAI output is explanatory, not causal evidence.
