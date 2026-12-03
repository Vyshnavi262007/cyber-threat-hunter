# Dataset processing, alerting and integration update

## Changes in this build

- Dataset jobs now persist every scored flow row, not only flagged flows and a bounded benign sample.
- Chunking remains enabled; each chunk is scored and inserted separately. The full dataset is the default when Max rows is blank.
- Per-job summaries distinguish source rows, valid rows processed, invalid required-feature rows, stored rows, suspicious findings and alert totals.
- CSV and JSON job exports stream all stored rows and no longer slice at 100,000 records.
- Dataset Analysis and Overview display job-scoped counts separately from global database totals.
- A single anomaly-only cluster is no longer discarded solely for having fewer than five flows.
- Default alert minimum risk is 0 so qualifying detector findings can produce Low-priority triage alerts. Set ALERT_MIN_RISK to a higher value to suppress low-risk findings. Risk remains a triage priority, not an attack probability.
- Ground-truth labels, supervised predictions, anomaly flags, and rule findings remain separate fields and separate summary categories.

## Important limits that remain

- Chunk size defaults to 50,000 and is configurable from 1,000 to 200,000. This is a memory/performance control, not a total-row cap.
- `max_rows` is optional and blank means the full dataset. It is an explicit user-selected demonstration cap when set.
- Upload limit defaults to 500 MB (`MAX_UPLOAD_MB`).
- Job incident budget defaults to 200 (`MAX_JOB_INCIDENTS`), configurable per job up to 1,000. This caps expensive six-agent incident workflows, not dataset scoring or flow persistence; skipped clusters are counted.
- Evidence sample defaults to 500 (`MAX_EVIDENCE_FLOWS`) per workflow; evidence sampling does not limit stored predictions.
- Dataset table previews are paginated (10 flagged rows in the page); they do not limit exports.
- Agent context window, live packet queue and real-time session retention have their own operational caps; they do not cap offline dataset scoring.

## Alert pipeline behaviour

Candidate findings are selected from supervised model flags, anomaly flags and explicit rule matches. Candidates are grouped and sent through the six-agent orchestrator. The risk agent combines independent evidence and applies configured severity bands (default Low 0, Medium 30, High 55, Critical 75). The score is not a probability. `ALERT_MIN_RISK` is the alert creation floor; it defaults to 0 in this build so low-risk anomalies can be triaged as Low alerts rather than disappearing. A dataset anomaly does not become a confirmed attack label. Alert deduplication uses a stable fingerprint and unresolved alert upsert. Alert creation writes an audit action and the investigation is created/updated when the investigation agent returns one.

## Category semantics

- Ground-truth categories come only from the CSV `Label` column.
- Predicted family counts come only from the supervised model's non-benign prediction.
- Anomaly counts come from the unsupervised detector.
- Rule findings come from explicit traffic rules and require the corresponding source/destination metadata.
- Alert categories come from agent hypotheses or explicit rule/anomaly fallback labels.
- Missing source/destination IPs remain `n/a`; no IP values are fabricated.

## Verification status

The supplied ZIP does not contain the user's 77.12 MB CICIDS2017 CSV. It contains only small synthetic sample CSVs. Therefore no genuine full-CICIDS2017 counts are claimed in this report. Django/DRF are not installed in the current execution environment, so Django integration/API tests cannot be run here. The Windows environment, browser, Npcap capture, Gemini and external cloud credentials are not available here.

## Other explicit preview / operational limits found in the source

| Location / setting | Limit | Scope and effect |
|---|---:|---|
| `ml/dataset.py` | 200 columns | Schema safety ceiling; not a row cap. |
| Dataset UI / API `chunk_size` | 50,000 default; 1,000–200,000 | Processing batch size only. |
| `ml/service.py` `CHUNK` | 100,000 | Internal model-scoring batch size. |
| `MAX_UPLOAD_MB` | 500 MB default | Upload size ceiling. |
| `MAX_JOB_INCIDENTS` | 200 default; API max 1,000 | Agent workflow budget only; rows still score and persist. |
| `MAX_EVIDENCE_FLOWS` | 500 default | Per-workflow evidence sample passed to agents. |
| Agent source-IP context | 5,000 | Context window for a single workflow; not a storage/export cap. |
| Dataset flow table | 10 per page in the UI | Preview only; API supports page sizes up to 200. |
| General list endpoints | 25 default / 200 maximum | Pagination only. |
| Manual `/api/agents/run/` | 5,000 flagged flows; default max 10 clusters | Manual re-run endpoint only; not the automatic dataset-job path. |
| Real-time monitoring `MAX_SESSION_FLOWS` | 200,000 | Live/session retention cap; not offline dataset jobs. |
| Real-time packet queue | 200 queued items | Capture backpressure; not offline dataset jobs. |
| Real-time history window | 20,000 | Historical context retained for live analysis. |
| Cloud sync helper | 1,000 default | Cloud event sync batch; not dataset CSV processing. |
| AWS text / cloud event imports | 5,000 input records | Cloud ingestion guard; not dataset CSV processing. |
| `STORE_BENIGN_SAMPLE` | legacy default 2,000 | Deprecated compatibility setting; no longer used by new dataset jobs. |
| Job CSV/JSON export | No row cap | Streaming exports over every `NetworkFlow` row linked to the job. |

Malformed CSV structure is now an explicit processing error rather than silently skipped by pandas. Rows with invalid/non-finite required feature values are dropped and counted as invalid rows.
