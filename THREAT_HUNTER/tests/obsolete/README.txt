test_platform_cloud_agents.py tested the ORIGINAL placeholder agent endpoints (a canned 6-agent summary stored in alerts.AgentExecution).
Those handlers were replaced by the real orchestrator (hunter app). Kept for reference only; it is not run.
Also pre-existing (not caused by this work): tests/test_model_metrics.py imports functions that do not exist in ml/train_anomaly.py
(build_metrics_record, compute_evaluation_metrics, save_metrics, LIMITATIONS) - the shipped train_anomaly.py predates them.
