# THREAT_HUNTER_COMPLETE_FINAL.zip manifest

This package is a continuation of the uploaded `Threat_Hunter_FINAL_THEME_FIXED(3).zip` extracted into a separate working directory. The original ZIP is unchanged.

## Included
- Original React + Vite frontend and all nine modules.
- Original Django + DRF backend and additive migration `hunter.0003_threatalert_observed_jobs`.
- Existing ML modules and saved model/evaluation artifacts.
- Existing six agents and orchestrator.
- Existing CSV dataset pipeline, packet capture, PCAP replay, cloud providers and Gemini/threat-intelligence adapters.
- Existing tests plus new source-row accounting, authentication and multi-dataset/job provenance tests.
- Windows setup/start scripts and database backup helper.
- README, user, Windows, configuration, dataset, real-time, agent, progress, test and limitations documentation.

## Excluded
- `node_modules`, virtual environments, caches, `__pycache__`, `.pyc`, build output.
- Private `.env`, SQLite databases, generated credentials, uploads and log files.
- Full CICIDS2017 data files and other large user datasets.

## Verification caveat
The final test report lists all executed commands and blockers. In this environment the Django integration suite and migration execution were blocked by missing Django packages and unavailable package-index access; Vite build was blocked by incomplete npm installation; full CICIDS2017 and Windows/Npcap verification were not available. Do not treat this archive as a fully certified acceptance build until those exact checks pass on the target Windows machine.
