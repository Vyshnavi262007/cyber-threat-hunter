# Threat Hunter real-time monitoring validation report

## Scope

This report records what was executed for the packet-capture and machine-learning path in this delivery. It separates PCAP replay validation from privileged live capture and full Django/database integration. PCAP replay and synthetic traffic are never described as genuine live traffic.

## Implemented path

1. Capture providers: Scapy/Npcap live capture, Linux AF_PACKET raw-socket capture, PCAP/PCAPNG replay and clearly labelled synthetic test traffic.
2. Packet parser: IPv4/IPv6 TCP, UDP and ICMP metadata parsing; malformed and non-IP frames are ignored.
3. Flow assembler: bidirectional flow aggregation with TCP close, idle timeout, maximum duration and bounded flow-table eviction.
4. Feature generation: 21 model features built through the same `ml.features.build_features` transformation used by the dataset pipeline.
5. Inference: saved Isolation Forest and supervised HistGradientBoosting model scores are attached to each flow.
6. Backend integration: the Django monitoring manager queues flow batches, applies model/rule analysis, persists flow and alert records, and publishes SSE events.
7. Dashboard: capture status, packet/flow counters, processing metrics, alerts and recent flows are displayed. Capture queue drops are exposed separately from analysis queue drops.

## Executed checks in this environment

| Check | Result | Evidence |
|---|---|---|
| Packet parsing and flow assembly | PASS | `python tests/test_capture.py` |
| PCAP replay | PASS | 1,283 packets parsed; 501 flows emitted |
| 21-feature generation | PASS | All 21 features finite and in saved model order |
| Saved model loading | PASS | Isolation Forest and HistGradientBoosting loaded without errors |
| ML inference on replay flows | PASS | 501 rows scored; finite anomaly and attack scores returned |
| Synthetic/live source labelling | PASS | Existing capture tests assert synthetic traffic remains `synthetic_test`; replay remains `pcap_replay` |
| Frontend automated tests | PASS | `node --test`: 47 tests passed, 0 failed |

The bundled PCAP is a pipeline fixture, not an independent benchmark. Its 501 replayed flows produced zero supervised attack flags in this run; this is not evidence of attack-detection accuracy and must not be presented as such.

## Checks not completed here

- Privileged live loopback/raw-socket capture: attempted but the execution environment denied raw-socket permission, so no genuine live packet-to-flow test is claimed.
- Windows live capture: not executed here. It requires Windows, Scapy, Npcap (WinPcap-compatible mode), an available adapter and an elevated backend process.
- Django system checks, migrations, REST API, SSE/database persistence: not executed in this environment because Django and Django REST Framework are not installed.
- PostgreSQL: not configured or verified here.
- Browser-based UI and production Vite build: not verified here; the 47 Node tests are frontend unit tests only.
- Live cloud-provider and threat-intelligence integrations: not tested without valid service credentials and connectivity.

## Windows verification procedure

1. Create/activate the project's virtual environment and install `requirements.txt` plus `requirements-optional.txt`.
2. Install Npcap from its official installer, enable WinPcap API-compatible mode, and restart the terminal.
3. Run the backend from an Administrator Command Prompt. Do not run the frontend as administrator.
4. Log in as an administrator and open **Real-time Monitoring**.
5. Check the capability panel, select the intended authorised adapter and confirm the authorisation checkbox.
6. Start **Live capture**. Require `source_type=live`, status `running`, and increasing packet counters. Generate ordinary traffic from the same machine or an authorised test client.
7. Wait for flow completion/idle expiry and verify increasing flow counters, flow records, ML scores, rule observations, alert records and SSE dashboard updates.
8. Stop capture and verify final counters and status. If status is `failed`, inspect the reported error and hint. A session that only reaches `starting`, has no increasing packet count, or fails to create flows is not a successful live test.
9. Repeat separately for PCAP replay and synthetic mode; preserve their distinct source labels.

## Interpretation

The code path for packet parsing, flow assembly, feature conversion and saved-model inference is verified using recorded traffic. Genuine Windows/Npcap live capture and full backend-to-database-to-browser integration still require execution on the target Windows machine. CICIDS2017 benchmark metrics must remain separate from all live-monitoring observations.
