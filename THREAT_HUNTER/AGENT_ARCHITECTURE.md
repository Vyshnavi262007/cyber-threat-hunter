# Six-agent architecture

The project uses six distinct software agents coordinated by `agents.orchestrator.AgentOrchestrator`. They are not six separate LLMs. The first four analysis agents can run concurrently; the risk assessment stage aggregates their structured outputs, and the investigation/response stage creates the human-review narrative. Gemini is optional and only enriches the structured investigation text; deterministic output remains available when Gemini is absent.

## Agent identities in persisted records
1. `NetworkTrafficAgent` (`network_traffic`) — Traffic Analysis Agent: traffic statistics, scan/flood/authentication behaviour and flow evidence.
2. `AnomalyDetectionAgent` (`anomaly_detection`) — Anomaly Detection Agent: interprets anomaly model scores/flags and evidence.
3. `AttackPatternAgent` (`attack_pattern`) — Attack Classification Agent: maps observed evidence and supervised labels/predictions to candidate attack families; hypotheses remain unconfirmed.
4. `ThreatIntelligenceAgent` (`threat_intel`) — Threat Intelligence Agent: provider lookup status and cached external intelligence from AbuseIPDB, VirusTotal and AlienVault OTX for public IP indicators; reports `not_configured` when keys are absent and does not invent reputation.
5. `RiskAssessmentAgent` (`risk_assessment`) — Risk Assessment Agent: combines evidence into severity and a triage risk score.
6. `InvestigationResponseAgent` (`investigation_response`) — Investigation / Response Agent: creates investigation timeline, hypotheses and defensive recommendations. No response action is executed automatically.

## Persistence and provenance
Each `WorkflowRun` represents one orchestrator execution and is linked to its `ProcessingJob` or `MonitoringSession`. Each `AgentRun` stores status, start/end timestamps, duration, attempts, input summary, structured output, error and findings. The investigation's `observed_workflows` relation retains every workflow that contributed to a deduplicated investigation; `workflow` remains the compatibility/latest reference. Alerts similarly retain every observed processing job in `observed_jobs` while preserving the existing `job` FK.

## Status semantics
A successful agent is recorded only when the orchestrator returns a successful status. Failed/retried agents retain attempt/error information. Agents with no matching execution are shown as never run, not as successful. External threat-intelligence and Gemini statuses reflect configuration/actual responses.

## Tests
Framework-free tests: `tests/test_agents.py`, `tests/test_llm_analysis.py`, `tests/test_investigation_cloud.py`. Django integration tests: `cd backend && python manage.py test hunter alerts` (requires installed Django/DRF dependencies).
