"""Model version registry synchronisation (artifacts on disk -> ModelVersion rows)."""
import json
from pathlib import Path

from django.conf import settings

from hunter.models import ModelVersion
from .common import get_model_service


def sync_model_registry():
    ms = get_model_service()
    st = ms.status()
    d = Path(settings.ML_ARTIFACTS_DIR)
    rep = {}
    if (d / "evaluation_report.json").is_file():
        rep = json.loads((d / "evaluation_report.json").read_text(encoding="utf-8"))
    n = 0
    if st["supervised"]:
        m = rep.get("models", {}).get(st["supervised_algorithm"], {})
        ModelVersion.objects.update_or_create(name="supervised_attack_classifier", version=st["supervised_version"], defaults=dict(
            kind="supervised", algorithm=st["supervised_algorithm"], artifact_path="ml/artifacts/supervised_model.joblib",
            metrics={"test": m.get("test"), "validation": m.get("validation"), "per_attack_recall": m.get("per_attack_recall")}, is_active=True))
        n += 1
    if st["isolation_forest"]:
        key = "IsolationForest (existing artifact, saved threshold)"
        ModelVersion.objects.update_or_create(name="isolation_forest_anomaly", version="original", defaults=dict(
            kind="unsupervised", algorithm="IsolationForest", artifact_path="ml/artifacts/isolation_forest.joblib",
            metrics={"test": rep.get("models", {}).get(key, {}).get("test")}, is_active=True))
        n += 1
    return n
