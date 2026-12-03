
"""
Usage:
python ml/train_anomaly.py <csv_file> [cache_file]

Processes one CICIDS2017 CSV at a time.
Saves an independent model and metrics report for each CSV.
"""

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ml.preprocessing import load_cicids_csvs, clean_flows
from ml.features import build_features
from ml.anomaly import AnomalyDetector, ANOMALY


TRAIN_SIZE = 200_000
TARGET_FPR = 0.01

ARTIFACT_DIR = Path("ml/artifacts/individual")
REPORT_DIR = Path("ml/artifacts/reports")


def get_features(source, cache):
    """Build or reuse features only when the cache belongs to this source."""

    source = Path(source).resolve()
    cache = Path(cache)

    if cache.exists():
        try:
            cached = joblib.load(cache)

            if cached.get("source") == str(source):
                print("Using existing feature cache:", cache)
                return cached["features"], cached["context"]

            print("Cache source mismatch. Rebuilding features.")

        except Exception:
            print("Invalid cache. Rebuilding features.")

    print("Loading dataset:", source)

    raw = load_cicids_csvs(source)
    clean, _ = clean_flows(raw)

    X, ctx = build_features(clean)

    cache.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "source": str(source),
            "features": X,
            "context": ctx,
        },
        cache,
        compress=3,
    )

    print("Saved feature cache:", cache)

    return X, ctx


def calculate_metrics(y_true, scores, threshold):
    """Calculate classification metrics when both classes are present."""

    y_true = np.asarray(y_true).astype(bool)
    scores = np.asarray(scores, dtype=float)
    predictions = scores > threshold

    return {
        "accuracy": float(accuracy_score(y_true, predictions)),
        "precision": float(
            precision_score(y_true, predictions, zero_division=0)
        ),
        "recall": float(
            recall_score(y_true, predictions, zero_division=0)
        ),
        "f1_score": float(
            f1_score(y_true, predictions, zero_division=0)
        ),
        "roc_auc": float(roc_auc_score(y_true, scores)),
    }


# ---- Evaluation helpers (validated by tests/test_model_metrics.py). Pure functions; main() below is unchanged.
DATASET_NAME = "CICIDS2017"
LIMITATIONS = (
    "Offline CICIDS2017 metrics do not prove real-world zero-day detection performance. "
    "An anomaly means unusual behavior versus benign training flows, not confirmation of an attack. "
    "The threshold is set from benign training scores, so precision and accuracy depend on the "
    "evaluation mix. Attacks that resemble normal traffic can be missed, and rare legitimate "
    "traffic can be flagged."
)


def compute_evaluation_metrics(y_true, scores, threshold):
    """Score held-out flows. Attack (True/1) is the positive class.

    ROC-AUC uses continuous anomaly scores (higher = more unusual).
    Accuracy, precision, recall, and F1 use the existing threshold rule
    from AnomalyDetector.predict: anomaly when score > threshold.
    Raises ValueError when either evaluation class is missing.
    """
    y_true = np.asarray(y_true).astype(bool)
    scores = np.asarray(scores, dtype=np.float64)
    if y_true.shape != scores.shape:
        raise ValueError(
            f"Ground truth and scores must have the same shape, got {y_true.shape} and {scores.shape}."
        )
    n_attack = int(y_true.sum())
    n_benign = int((~y_true).sum())
    if n_attack == 0 or n_benign == 0:
        raise ValueError(
            "Evaluation requires both classes: held-out benign flows and attack flows. "
            f"Got {n_benign} benign and {n_attack} attack rows."
        )
    y_pred = scores > threshold
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, scores)),
    }
    for name, value in metrics.items():
        if not np.isfinite(value):
            raise ValueError(f"{name} is not a finite number.")
    return metrics


def threshold_rule_text(target_fpr):
    return (
        "Predict the positive class (attack) when the anomaly score is strictly greater than "
        "the threshold. The threshold is the (1 - target_fpr) quantile of benign training "
        f"anomaly scores (target_fpr={target_fpr})."
    )


def build_metrics_record(metrics, *, threshold, target_fpr, training_samples,
                         benign_evaluation_samples, attack_evaluation_samples, timestamp_utc=None):
    required = ("accuracy", "precision", "recall", "f1_score", "roc_auc")
    missing = [key for key in required if key not in metrics]
    if missing:
        raise ValueError(f"Metrics are incomplete: {missing}")
    benign_n = int(benign_evaluation_samples)
    attack_n = int(attack_evaluation_samples)
    if benign_n == 0 or attack_n == 0:
        raise ValueError(
            "Evaluation requires both classes: held-out benign flows and attack flows. "
            f"Got {benign_n} benign and {attack_n} attack rows."
        )
    if timestamp_utc is None:
        timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "accuracy": float(metrics["accuracy"]),
        "precision": float(metrics["precision"]),
        "recall": float(metrics["recall"]),
        "f1_score": float(metrics["f1_score"]),
        "roc_auc": float(metrics["roc_auc"]),
        "threshold": float(threshold),
        "threshold_rule": threshold_rule_text(target_fpr),
        "training_samples": int(training_samples),
        "evaluation_samples": benign_n + attack_n,
        "benign_evaluation_samples": benign_n,
        "attack_evaluation_samples": attack_n,
        "dataset_name": DATASET_NAME,
        "training_method": (
            "Isolation Forest trained on benign CICIDS2017 flows only. "
            "Labels are used only to select those training rows and to build evaluation "
            "ground truth. Labels are not model input features."
        ),
        "evaluation_method": (
            "Held-out benign flows and attack flows excluded from training. "
            "ROC-AUC uses continuous anomaly scores. Accuracy, precision, recall, and "
            "F1-score use the existing threshold rule, with attack as the positive class."
        ),
        "timestamp_utc": timestamp_utc,
        "limitations": LIMITATIONS,
    }


def save_metrics(path, record):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def save_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(data, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def main():

    if len(sys.argv) < 2:
        raise SystemExit(
            "Usage: python ml/train_anomaly.py <csv_file> [cache_file]"
        )

    source = Path(sys.argv[1])

    if not source.exists() or not source.is_file():
        raise SystemExit(f"CSV file not found: {source}")

    name = re.sub(r"[^a-zA-Z0-9_-]+", "_", source.stem).strip("_").lower()

    cache = (
        Path(sys.argv[2])
        if len(sys.argv) > 2
        else Path(f"data/processed/{name}.joblib")
    )

    print("\n======================================")
    print("CICIDS2017 INDIVIDUAL DATASET TRAINING")
    print("======================================")
    print("Dataset:", source.name)

    X, ctx = get_features(source, cache)

    y = ctx["Label"].astype(str).to_numpy()

    benign_idx = np.flatnonzero(y == "BENIGN")
    attack_idx = np.flatnonzero(y != "BENIGN")

    print("\nTotal flows:", len(y))
    print("Benign flows:", len(benign_idx))
    print("Attack flows:", len(attack_idx))

    if len(benign_idx) < 2:
        raise SystemExit(
            "Not enough benign flows to train and evaluate this dataset."
        )

    # Use up to 200,000 benign flows for training.
    # Keep the remaining benign flows for false-positive evaluation.
    rng = np.random.default_rng(42)
    shuffled = rng.permutation(benign_idx)

    train_count = min(
        TRAIN_SIZE,
        max(1, int(len(benign_idx) * 0.70))
    )

    train_idx = shuffled[:train_count]
    held_benign = shuffled[train_count:]

    if len(held_benign) == 0:
        raise SystemExit("Not enough benign flows for held-out evaluation.")

    print("\nTraining benign flows:", len(train_idx))
    print("Held-out benign flows:", len(held_benign))

    # Train only on benign traffic.
    detector = AnomalyDetector(target_fpr=TARGET_FPR)
    detector.fit(X.iloc[train_idx])

    print("\nThreshold:", round(detector.threshold, 4))

    # Score all flows in this CSV.
    scores, predictions = detector.predict(X)

    flagged = predictions == ANOMALY
    is_attack = y != "BENIGN"

    false_positives = int(flagged[held_benign].sum())
    false_positive_rate = float(
        flagged[held_benign].mean()
    )

    attack_count = int(is_attack.sum())
    attack_detected = int(flagged[is_attack].sum()) if attack_count else 0

    print("\nFalse-positive rate:", f"{false_positive_rate:.2%}")

    metrics = {
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1_score": None,
        "roc_auc": None,
    }

    evaluation_method = ""

    if attack_count > 0:

        # Evaluate held-out benign flows against all attack flows.
        evaluation_idx = np.concatenate(
            [held_benign, attack_idx]
        )

        metrics = calculate_metrics(
            is_attack[evaluation_idx],
            scores[evaluation_idx],
            detector.threshold,
        )

        evaluation_method = (
            "Held-out benign flows and attack flows from this CSV. "
            "The model was trained only on benign flows."
        )

        print("\nEvaluation metrics:")
        for key, value in metrics.items():
            print(f"{key}: {value:.4f}")

        print(
            f"\nAttacks detected: {attack_detected:,} / "
            f"{attack_count:,} ({attack_detected / attack_count:.2%})"
        )

    else:

        evaluation_method = (
            "This CSV contains no attack flows. "
            "Only held-out benign false-positive evaluation is possible. "
            "Attack classification metrics are unavailable."
        )

        print("\nBENIGN-ONLY DATASET")
        print("Attack precision: N/A")
        print("Attack recall: N/A")
        print("F1-score: N/A")
        print("ROC-AUC: N/A")
        print("Accuracy: N/A")

    # Per-class analysis.
    print("\nPer-class anomaly detection:")

    results = pd.DataFrame({
        "Label": y,
        "flagged": flagged,
        "score": scores,
    })

    class_report = (
        results.groupby("Label")
        .agg(
            flows=("flagged", "size"),
            flagged_pct=("flagged", "mean"),
            median_score=("score", "median"),
        )
    )

    class_report["flagged_pct"] = (
        class_report["flagged_pct"] * 100
    ).round(2)

    class_report["median_score"] = (
        class_report["median_score"]
    ).round(4)

    print(class_report.to_string())

    # Save an independent model for this CSV.
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    model_path = ARTIFACT_DIR / f"{name}_model.joblib"
    metrics_path = REPORT_DIR / f"{name}_metrics.json"

    detector.save(model_path)

    record = {
        "dataset_name": source.name,
        "dataset_type": (
            "benign_only" if attack_count == 0 else "mixed"
        ),
        "total_flows": int(len(y)),
        "benign_flows": int(len(benign_idx)),
        "attack_flows": attack_count,
        "training_samples": int(len(train_idx)),
        "held_out_benign_samples": int(len(held_benign)),
        "false_positives": false_positives,
        "false_positive_rate": false_positive_rate,
        "attacks_detected": attack_detected,
        "threshold": float(detector.threshold),
        "target_fpr": TARGET_FPR,
        "metrics": metrics,
        "evaluation_method": evaluation_method,
        "per_class": json.loads(class_report.to_json(orient="index")),
        "timestamp_utc": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "limitations": (
            "Anomaly detection does not confirm an attack. "
            "Results on CICIDS2017 do not prove real-world zero-day "
            "detection performance. Individual CSV results are not "
            "directly comparable to a combined held-out evaluation."
        ),
    }

    save_json(metrics_path, record)

    print("\n======================================")
    print("TRAINING COMPLETED")
    print("======================================")
    print("Model saved:", model_path)
    print("Metrics saved:", metrics_path)


if __name__ == "__main__":
    main()
