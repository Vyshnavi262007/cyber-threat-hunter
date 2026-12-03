# Changed files in this continuation

## Backend and database
- `backend/config/settings.py` — configurable token TTL and custom authentication class.
- `backend/hunter/authentication.py` — expired-token rejection and cleanup.
- `backend/hunter/views.py` — expired token rotation at login; dataset/job filters; historical workflow scoping; provenance fields; streamed exports.
- `backend/hunter/models.py` — `ThreatAlert.observed_jobs` and `Investigation.observed_workflows` relations.
- `backend/hunter/migrations/0003_threatalert_observed_jobs.py` — additive M2M migration, primary-link backfill and historical reconstruction from AlertAction workflow IDs.
- `backend/hunter/services/pipeline.py` — append-only alert/job and investigation/workflow associations.
- `backend/hunter/services/jobs.py` — source-row/duplicate accounting and historical job alert/investigation counts.
- `backend/hunter/tests.py` — authentication expiry/logout and multi-dataset/multi-job provenance/export regression tests.
- `ml/dataset.py` — source-row cap, disk-backed duplicate accounting; duplicates are preserved.
- `tests/test_dataset_source_cap.py` — source-cap and duplicate-accounting regression test.
- `backup_database.py` — verified SQLite backup before migrations.

## Frontend (no stylesheet changes)
- `frontend/src/api.js` — authenticated 401 callback.
- `frontend/src/App.jsx` — session invalidation, backend logout and selected dataset/job scope.
- `frontend/src/hunter.js` — 401 handling for uploads, downloads and SSE.
- `frontend/src/useResource.js` — clears stale data on scope/dependency changes.
- `frontend/src/pages/DatasetAnalysis.jsx` — processing history selector and source/duplicate counts.
- `frontend/src/pages/AlertsPage.jsx` — search, dataset/job provenance and scoped transitions.
- `frontend/src/pages/AgentsPage.jsx` — scoped execution history and provenance.
- `frontend/src/pages/InvestigationsPage.jsx` — scoped history/detail, search/status/severity filters and historical workflow selection.
- `frontend/tests/api.test.js` — authenticated/public 401 behavior tests.

## Windows and documentation
- `.env.example`, `.gitignore`, `setup_windows.bat`, `start_backend.bat`, `start_frontend.bat`.
- `README.md`, `USER_GUIDE.md`, `WINDOWS_SETUP.md`, `WINDOWS_SETUP_GUIDE.md`, `CONFIGURATION_GUIDE.md`, `DATASET_PROCESSING_GUIDE.md`, `REALTIME_MONITORING_GUIDE.md`, `AGENT_ARCHITECTURE.md`, `PROGRESS.md`, `FINAL_TEST_REPORT.md`, `TEST_REPORT.md`, `KNOWN_LIMITATIONS.md`.

## Final verification continuation — 2026-11-04

- `backend/hunter/services/monitoring.py` — orderly capture/analysis shutdown, persisted-session refresh and batch-based processing latency.
- `backend/hunter/services/jobs.py` — cancellation before worker start and correct partial/cancelled completion state.
- `backend/hunter/views.py` — cancel API state, PDF renderer endpoint, and transactional/row-locked alert transitions.
- `backend/hunter/services/pdf_export.py` — framework-independent ReportLab evaluation PDF renderer.
- `backend/hunter/tests.py` — Django regression tests for queued cancellation and owner-scoped PDF export (added; blocked from execution while Django is unavailable).
- `frontend/src/pages/DatasetAnalysis.jsx` — Cancel Job UI and background job status polling.
- `tests/test_pdf_export.py` — standalone PDF renderer regression test.
- `tests/test_threat_intel_providers.py` — mocked AbuseIPDB, VirusTotal and OTX adapter tests.
- `reports/CICIDS2017_saved_evaluation_report.pdf` — PDF rendering of the pre-existing saved evaluation report; not a new ML run.
- `README.md`, `IMPLEMENTATION_COMPLETION_REPORT.md`, `FINAL_TEST_REPORT.md`, `PENDING_EXTERNAL_CONFIGURATION.md` — final task status and actual verification evidence.
