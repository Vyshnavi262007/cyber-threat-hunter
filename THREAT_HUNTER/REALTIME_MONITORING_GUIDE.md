# Real-time monitoring guide

## Modes are separate
- **Live capture**: authorised interface capture; `source_type=live`.
- **PCAP replay**: reads a saved `.pcap`, `.pcapng` or `.cap` file from configured fixture/PCAP directories; `source_type=pcap_replay`.
- **Synthetic test**: generated packet metadata for local testing; `source_type=synthetic_test`.
- **Offline CSV**: separate Dataset Analysis processing jobs; not a monitoring session.

The dashboard/API returns the actual `source_type`, provider, status, interface and counters. Synthetic or replay traffic must never be represented as live traffic.

## Windows requirements
- Npcap installed; select WinPcap API-compatible mode.
- Python package `scapy` installed in `.venv`.
- Backend process launched from an Administrator Command Prompt.
- User must be authorised to monitor the selected interface/network.

Run `start_realtime_monitoring.bat` for capability/interface diagnostics, then start the backend elevated. The frontend can run without elevation.

## Flow pipeline
Capture provider → Ethernet/IP/TCP/UDP/ICMP parsing → bidirectional flow assembly → CICIDS-compatible feature extraction → available supervised/anomaly scoring → behavioural rules → risk scoring → alerts/investigations/agent workflows → SSE status/stats/alert events.

Only packet headers, flow metadata and payload lengths are used. Payload bytes are not stored. No packet injection, credential interception, exploitation or automatic blocking is implemented.

## Verify actual capture
1. Query `/api/monitoring/capabilities/` and `/api/monitoring/interfaces/` as an authenticated user.
2. Confirm Scapy and Npcap status; select the exact interface ID returned by the API.
3. Start with `kind=live`, `interface=<returned-id>`, and `authorised=true` (the UI performs the explicit confirmation).
4. Verify session `source_type=live`, status `running`, provider/interface values, and increasing `packets_captured`.
5. Generate ordinary authorised traffic and verify `flows_generated`, persisted flows for the session, and detection counters.
6. Stop capture and verify final session status/counters. Review error/error_hint on failure.

Do not count a session as successful if it only reports `starting`, if the provider fails, or if only PCAP/synthetic modes were used. Npcap/Windows operation requires local verification on the target Windows host.

## PCAP replay
Select a PCAP from the server-side list. Files are restricted to configured fixture/PCAP folders; arbitrary filesystem paths are not accepted. Replay can be sped up or run in real time. Replay is a reproducible test, not a substitute for live capture.

## Troubleshooting
- `Scapy is not installed`: install with `.venv\Scripts\python.exe -m pip install scapy`.
- Npcap/WinPcap error: reinstall Npcap with compatibility mode and restart the elevated backend.
- Permission denied: launch backend as Administrator.
- No interfaces: check Scapy/Npcap installation and Windows network adapter state.
- Session failed: inspect API status `error` and `error_hint`; do not relabel the failed session as connected.

## Framework-free pipeline test

From the project root, run:

```bat
.venv\Scripts\python.exe tests\test_capture.py
.venv\Scripts\python.exe tests\test_realtime_ml_integration.py
```

The second test replays the bundled PCAP through packet parsing, flow assembly, all 21 feature transformations and both saved ML models. It does not require Django or elevated privileges. It validates replay-to-model integration only; use the Windows verification procedure above to prove genuine live capture.
