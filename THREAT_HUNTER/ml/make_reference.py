"""Compute benign reference statistics (median and robust scale per feature) used to EXPLAIN which features deviate.
Run after training:  python ml/make_reference.py [features.joblib]"""
import json
import sys
from pathlib import Path

import joblib
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ml.features import FEATURE_NAMES            # noqa: E402

d = joblib.load(sys.argv[1] if len(sys.argv) > 1 else ROOT / "data" / "processed" / "features.joblib")
X, ctx = d["features"][FEATURE_NAMES], d["context"]
B = X[(ctx["Label"].astype(str).str.upper() == "BENIGN").to_numpy()]
ref = {}
for c in FEATURE_NAMES:
    v = B[c].to_numpy(dtype="float64")
    med = float(np.median(v))
    mad = float(np.median(np.abs(v - med))) * 1.4826
    scale = mad if mad > 1e-9 else float(np.subtract(*np.percentile(v, [75, 25]))) or float(v.std()) or 1.0
    ref[c] = [med, scale]
(ROOT / "ml" / "artifacts" / "reference_stats.json").write_text(json.dumps(ref, indent=1), encoding="utf-8")
print("wrote reference_stats.json for", len(ref), "features from", len(B), "benign flows")
