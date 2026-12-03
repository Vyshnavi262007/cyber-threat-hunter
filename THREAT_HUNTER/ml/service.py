"""ModelService: ONE scoring path shared by dataset mode, live mode and the agents (framework-free).

Uses the same ml.features.build_features preprocessing as training. Two model families, kept separate:
  * unsupervised Isolation Forest (benign-only training)            -> anomaly_score / anomaly_flag
  * supervised tree ensemble (validation-tuned threshold)           -> attack_score / attack_flag / predicted_family
Scores are ranking scores, NOT calibrated probabilities.
"""
import json
import logging
import threading
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from ml.features import FEATURE_NAMES, REQUIRED_COLUMNS, build_features

log = logging.getLogger("ml.service")
CHUNK = 100_000


class ModelService:
    def __init__(self, artifacts_dir):
        self.dir = Path(artifacts_dir)
        self._iso = self._sup = None
        self._loaded = False
        self._lock = threading.Lock()
        self.load_errors: List[str] = []
        self.reference: Dict[str, tuple] = {}

    def load(self):
        with self._lock:
            if self._loaded:
                return
            import joblib
            self.load_errors = []
            try:
                from ml.anomaly import AnomalyDetector
                self._iso = AnomalyDetector.load(self.dir / "isolation_forest.joblib")
            except Exception as e:
                self.load_errors.append(f"isolation_forest: {type(e).__name__}: {e}")
            try:
                self._sup = joblib.load(self.dir / "supervised_model.joblib")
            except Exception as e:
                self.load_errors.append(f"supervised_model: {type(e).__name__}: {e}")
            ref = self.dir / "reference_stats.json"
            if ref.is_file():
                try:
                    self.reference = {k: tuple(v) for k, v in json.loads(ref.read_text(encoding="utf-8")).items()}
                except (OSError, ValueError):
                    pass
            self._loaded = True

    def status(self) -> Dict:
        self.load()
        return {"isolation_forest": self._iso is not None, "supervised": self._sup is not None,
                "supervised_algorithm": self._sup["algorithm"] if self._sup else None,
                "supervised_version": self._sup["version"] if self._sup else None,
                "anomaly_threshold": float(self._iso.threshold) if self._iso else None,
                "attack_threshold": float(self._sup["threshold"]) if self._sup else None,
                "errors": self.load_errors}

    @property
    def available(self):
        self.load()
        return self._iso is not None or self._sup is not None

    def score_features(self, X: pd.DataFrame) -> pd.DataFrame:
        """X: DataFrame with FEATURE_NAMES columns -> DataFrame of model outputs (one row per flow)."""
        self.load()
        n = len(X)
        out = pd.DataFrame(index=X.index)
        if self._iso is not None:
            s = np.empty(n)
            for a in range(0, n, CHUNK):
                s[a:a + CHUNK] = self._iso.score(X.iloc[a:a + CHUNK])
            out["anomaly_score"], out["anomaly_flag"] = s, s > self._iso.threshold
        if self._sup is not None:
            model, classes = self._sup["model"], list(self._sup["classes"])
            bi = classes.index("Benign")
            att = np.empty(n)
            fam = np.empty(n, dtype=object)
            fprob = np.empty(n)
            for a in range(0, n, CHUNK):
                p = model.predict_proba(X.iloc[a:a + CHUNK][self._sup["feature_names"]])
                att[a:a + CHUNK] = 1.0 - p[:, bi]
                q = p.copy(); q[:, bi] = -1                       # best NON-benign family
                j = q.argmax(axis=1)
                fam[a:a + CHUNK] = np.array(classes, dtype=object)[j]
                fprob[a:a + CHUNK] = p[np.arange(len(p)), j]
            flag = att > self._sup["threshold"]
            out["attack_score"], out["attack_flag"] = att, flag
            out["predicted_family"] = np.where(flag, fam, "Benign")
            out["family_score"] = fprob
        return out

    def score_raw(self, raw: pd.DataFrame):
        """Raw CICIDS-style rows -> (features, context, model outputs)."""
        X, ctx = build_features(raw)
        return X, ctx, self.score_features(X.reset_index(drop=True)).set_axis(X.index)

    def annotate(self, flows) -> None:
        """Fill FlowEvidence.ml in place from their feature dicts."""
        if not flows:
            return
        X = pd.DataFrame([f.features for f in flows])[FEATURE_NAMES].astype("float32")
        o = self.score_features(X)
        for i, f in enumerate(flows):
            row = o.iloc[i]
            f.ml = self.row_to_ml(row)

    def row_to_ml(self, row) -> Dict:
        ml = {}
        if "anomaly_score" in row:
            ml.update(anomaly_score=float(row["anomaly_score"]), anomaly_flag=bool(row["anomaly_flag"]),
                      anomaly_threshold=float(self._iso.threshold))
        if "attack_score" in row:
            ml.update(attack_score=float(row["attack_score"]), attack_flag=bool(row["attack_flag"]),
                      predicted_family=str(row["predicted_family"]), attack_threshold=float(self._sup["threshold"]),
                      model_name=self._sup["algorithm"])
        return ml
