"""Framework-independent integration: captured packets -> flows -> 21 features -> saved ML models.

This verifies the actual PCAP replay path and model inference without Django/DB. It does NOT
claim that privileged live capture or the full web/API/database integration was executed.
"""
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture import MonitorEngine, PcapFileProvider
from capture.features import flows_to_frame
from ml.features import FEATURE_NAMES
from ml.service import ModelService
fixture = ROOT / "fixtures" / "test_traffic.pcap"
assert fixture.is_file(), f"Missing fixture: {fixture}"

captured_flows = []
engine = MonitorEngine(
    PcapFileProvider(str(fixture)), captured_flows.extend,
    window_seconds=0.05, idle_timeout=2.0,
)
engine.start()
while engine.alive:
    time.sleep(0.02)

stats = engine.stats()
assert stats["status"] == "finished", stats
assert stats["source_type"] == "pcap_replay"
assert stats["packets_captured"] == 1283, stats
assert stats["flows_generated"] == len(captured_flows) > 400
assert all(flow.source_type == "pcap_replay" for flow in captured_flows)

frame = flows_to_frame(captured_flows)
assert len(frame) == len(captured_flows)
assert list(frame[FEATURE_NAMES].columns) == FEATURE_NAMES
assert frame[FEATURE_NAMES].shape[1] == 21
assert np.isfinite(frame[FEATURE_NAMES].to_numpy()).all()
assert set(frame["source_type"]) == {"pcap_replay"}

models = ModelService(ROOT / "ml" / "artifacts")
model_status = models.status()
assert model_status["supervised"] and model_status["isolation_forest"], model_status
scores = models.score_features(frame[FEATURE_NAMES])
assert len(scores) == len(frame)
assert {"attack_score", "attack_flag", "predicted_family", "anomaly_score", "anomaly_flag"}.issubset(scores.columns)
assert np.isfinite(scores[["attack_score", "anomaly_score"]].to_numpy()).all()
assert scores["attack_flag"].dtype == bool

print("PASS: PCAP packets -> bidirectional flows -> 21 features -> Isolation Forest + HistGradientBoosting")
print(f"PASS: packets={stats['packets_captured']}, flows={len(captured_flows)}, model_rows={len(scores)}")
print(f"PASS: model={model_status['supervised_algorithm']} v{model_status['supervised_version']}")
print(f"INFO: replay fixture attack flags={int(scores['attack_flag'].sum())}; this fixture is a pipeline test, not a benchmark")
