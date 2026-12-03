"""Shared evaluation helpers (framework-free). All numbers are computed from data, never hard-coded."""
import numpy as np
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)

# Attack-family mapping for CICIDS2017 labels (used for category prediction and reporting).
FAMILY = {
    "BENIGN": "Benign", "DDoS": "DDoS", "DoS Hulk": "DoS", "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS", "Heartbleed": "Heartbleed",
    "PortScan": "PortScan", "FTP-Patator": "Brute Force", "SSH-Patator": "Brute Force",
    "Web Attack - Brute Force": "Web Attack", "Web Attack - XSS": "Web Attack",
    "Web Attack - Sql Injection": "Web Attack", "Bot": "Bot", "Infiltration": "Infiltration",
}
MIN_RELIABLE_N = 30        # per-attack recall on fewer test samples is flagged as unreliable


def family_of(label):
    return FAMILY.get(str(label).strip(), "Other Attack" if str(label).strip().upper() != "BENIGN" else "Benign")


def binary_metrics(y_true, score, threshold):
    """y_true: 1 = attack. Prediction rule: score > threshold. Returns a plain dict of floats."""
    y_true = np.asarray(y_true).astype(int)
    pred = (np.asarray(score) > threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    out = {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, pred)),
        "precision": float(precision_score(y_true, pred, zero_division=0)),
        "recall": float(recall_score(y_true, pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "n": int(len(y_true)), "n_attack": int(y_true.sum()),
    }
    if 0 < y_true.sum() < len(y_true):
        out["roc_auc"] = float(roc_auc_score(y_true, score))
        out["pr_auc"] = float(average_precision_score(y_true, score))
    else:
        out["roc_auc"] = out["pr_auc"] = None
    return out


def per_attack_recall(labels, score, threshold):
    """Recall per original attack label. Flags groups with too few samples to be reliable."""
    labels = np.asarray(labels)
    flagged = np.asarray(score) > threshold
    out = {}
    for lab in sorted(set(labels.tolist())):
        if str(lab).upper() == "BENIGN":
            continue
        m = labels == lab
        n = int(m.sum())
        out[lab] = {"n": n, "detected": int(flagged[m].sum()), "recall": float(flagged[m].mean()),
                    "reliable": n >= MIN_RELIABLE_N}
    return out


def threshold_for_fpr(y_true, score, target_fpr):
    """Smallest threshold whose FPR on the supplied (validation) data is <= target_fpr."""
    y_true = np.asarray(y_true).astype(int)
    benign = np.sort(np.asarray(score)[y_true == 0])
    if len(benign) == 0:
        raise ValueError("Validation data has no benign samples; cannot tune a false-positive threshold.")
    k = int(np.floor((1 - target_fpr) * len(benign)))
    return float(benign[min(k, len(benign) - 1)])


def best_f1_threshold(y_true, score, max_fpr=None):
    """Threshold maximising F1 on validation data, optionally subject to an FPR ceiling."""
    y_true = np.asarray(y_true).astype(int)
    score = np.asarray(score)
    cands = np.unique(np.quantile(score, np.linspace(0.5, 0.9999, 400)))
    best, best_f1 = None, -1.0
    for t in cands:
        m = binary_metrics(y_true, score, t)
        if max_fpr is not None and (m["false_positive_rate"] or 0) > max_fpr:
            continue
        if m["f1_score"] > best_f1:
            best, best_f1 = float(t), m["f1_score"]
    return best if best is not None else threshold_for_fpr(y_true, score, max_fpr or 0.01)
