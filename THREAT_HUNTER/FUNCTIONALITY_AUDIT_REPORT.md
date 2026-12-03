# Functionality audit — current source review

| Module | Current implementation / status |
|---|---|
| Overview | Django database aggregates plus latest completed dataset job summary; global counts reflect stored NetworkFlow rows.
| Dataset Analysis | Chunked CSV processing, model scoring, per-job summaries, paginated flagged-flow preview and complete job export. Full-row persistence is enabled in this update.
| Real-Time Monitoring | Existing capture providers, packet-to-flow manager and pipeline retained. Windows Npcap capture not tested in this environment.
| AI Agents | Six-agent orchestrator retained; agent workflow records and individual AgentRun rows are persisted. Execution requires candidates and available models.
| Alerts | Risk-scored alert upsert with unresolved-fingerprint deduplication, status actions and investigation association.
| Investigations | Investigation records are linked one-to-one with alerts and retain evidence/timeline/recommendations.
| Hybrid Cloud | AWS/Azure/GCP connector structures remain optional and environment-driven. No live provider credentials available for verification.
| Model Performance | Existing model artifact metrics and evaluation endpoints retained; not re-evaluated on user's missing CICIDS file.
| Settings | Existing role-gated settings, provider status, model status and limits retained.

## Key fixes in this build

- Full-row dataset persistence replaces flagged-flow cap plus benign sampling.
- Removed the per-chunk 5,000 flagged-flow storage cap.
- Removed the minimum-five-flow suppression for anomaly-only clusters.
- Default `ALERT_MIN_RISK` is now 0, configurable through environment.
- Removed 100,000-row export slice and implemented streaming CSV/JSON export.
- Dataset Analysis and Overview expose source/valid/invalid/stored counts, risk-assessed finding severity and job-specific alert summaries.

See `DATASET_PIPELINE_FIX_REPORT.md` and `FINAL_TEST_REPORT.md` for limitations and exact verification status.
