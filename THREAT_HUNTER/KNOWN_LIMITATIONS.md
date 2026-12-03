# Known limitations and unverified dependencies

This file distinguishes implemented code from behavior actually verified in the current execution environment.

## Environment limits for this delivery
- The current sandbox has Python 3.13.5 but does not have Django, Django REST Framework or django-cors-headers installed. Package installation was attempted but package-index DNS/network access failed. Therefore Django system checks, migration execution, auth integration, API integration and DB persistence tests were not run here.
- The frontend unit tests run with Node's built-in test runner and pass. `npm ci` was attempted but timed out; the resulting `node_modules` directory was incomplete. `npm run build` therefore failed because `vite` was not installed. No browser was available for visual/E2E testing.
- No complete CICIDS2017 CSV is included or present under `data/MachineLearningCVE/`. The supplied package contains a 750-row synthetic flow sample and a legacy sample file. The full CICIDS2017 benchmark was not run.
- The environment is Linux, not Windows. Windows batch files, Npcap, Windows interface enumeration and live Windows capture were not executed.
- No live Gemini key, AbuseIPDB/OTX key or AWS/Azure/GCP credentials were provided. External calls were not tested against real services.

## ML limitations
- The saved supervised model flagged 0 of 750 synthetic-generator flows in the sample test; this is evidence of domain shift, not a performance guarantee.
- The saved evaluation report documents poor recall for some held-out attack families (including Bot). CICIDS2017 results do not prove real-world or zero-day detection.
- Flow scores are ranking scores, not calibrated probabilities. Risk scores are triage priorities, not proof of malicious activity.
- Live feature extraction is an implementation of CICIDS-compatible statistics and may differ from CICFlowMeter-generated CSV values.
- Dataset ground-truth metrics computed on a user-supplied file are not an independent test if that file overlaps training data. Use the saved held-out evaluation report for independent evaluation.

## Capture limitations
- The capture architecture includes Scapy/Npcap on Windows, Linux raw sockets, PCAP replay and synthetic test traffic. PCAP parsing/replay tests passed. The raw-socket live test was skipped because this sandbox did not grant the required packet-capture permission. Windows Npcap live capture remains pending verification on the target machine.
- The capture pipeline stores packet/flow metadata and payload lengths only; it does not inspect encrypted payload content.
- A successful live-capture claim requires an actual Windows test with Npcap, Scapy, elevated backend permissions, a selected interface and increasing packet/flow counters. PCAP or synthetic tests do not satisfy that condition.

## External integrations
- Gemini is optional; the tested path uses mocked client responses and deterministic fallback. The real Gemini SDK/network call is not verified.
- AWS/Azure/GCP provider normalisation and local adapters have unit coverage, but no real cloud account was connected. A provider is only shown as connected after a successful live connection test.
- Threat-intelligence enrichment requires the relevant API keys. Missing keys must continue to report `not_configured`; no reputation data is fabricated.

## Processing and persistence
- Jobs run in-process with a thread pool and are not resumable after process termination. Interrupted jobs are marked failed by the cleanup command; start a new job to retry. Alert deduplication and observed-job provenance are designed to preserve history across retries.
- The newly added M2M migration (`hunter.0003_threatalert_observed_jobs`) and its backfill (including reconstruction from retained AlertAction workflow IDs) were syntax-checked but could not be applied in this sandbox because Django is unavailable. If an older installation previously overwrote the primary job FK without retaining a corresponding AlertAction/workflow record, that missing relationship cannot be reconstructed. Back up the database before applying it on Windows.
- SQLite is the default. PostgreSQL configuration exists but has not been exercised in this environment.

## Operational security
- Only capture interfaces and traffic that you are authorised to monitor. The application does not inject packets, exploit hosts, intercept credentials or automatically block traffic.
- Keep `.env`, `backend/initial_credentials.txt`, cloud credentials and API keys private. The final ZIP excludes private `.env` and generated credentials.
