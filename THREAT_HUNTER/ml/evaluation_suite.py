"""Reproducible, leakage-free model evaluation (Phase 1). Framework-free: needs only numpy/pandas/scikit-learn.

Workflow (every number is computed from data; nothing is hard-coded):
  1. Split FIRST into train / validation / test (stratified, or time-ordered if a time column is given).
  2. Fit imputer + scaler ONLY on train (they live inside a sklearn Pipeline that is fitted on train only).
  3. Choose each model's decision threshold on VALIDATION data only (functions here never receive test data).
  4. Score the independent TEST set once and report train / validation / test separately.

Isolation Forest is unsupervised: it is fitted on BENIGN training rows only; its score is -score_samples (higher =
more anomalous). It is converted to a binary prediction by the same validation-selected threshold rule (score > t).
Its metrics are anomaly-detection metrics and are tagged as such; they are not comparable one-to-one with the
supervised classifiers, which use labels during fitting.
"""
import hashlib
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import (ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest,
                              RandomForestClassifier)
from sklearn.impute import SimpleImputer
from sklearn.metrics import (average_precision_score, confusion_matrix, precision_recall_curve, roc_auc_score,
                             roc_curve)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

try:                                   # optional; reported as "unavailable" when missing
    from imblearn.over_sampling import SMOTE
except Exception:                      # pragma: no cover
    SMOTE = None

SCHEMA_VERSION = 1
MIN_RELIABLE_N = 30
POOR_RECALL = 0.5
THRESHOLD_METHODS = ("max_f1", "min_fpr_for_recall", "recall_for_precision", "target_fpr")


# ----------------------------------------------------------------------------------------------- splitting
def split_data(X, y, labels, seed=42, val_size=0.2, test_size=0.2, time_values=None):
    """Return dict of positional index arrays {train, val, test}. Splitting happens before any fitting.
    time_values given -> chronological split (oldest=train, newest=test); otherwise stratified on the label."""
    n = len(X)
    idx = np.arange(n)
    if time_values is not None:
        order = np.argsort(np.asarray(time_values), kind="stable")
        a, b = int(n * (1 - val_size - test_size)), int(n * (1 - test_size))
        return {"train": order[:a], "val": order[a:b], "test": order[b:], "mode": "time"}
    strat = np.asarray(labels)
    counts = pd.Series(strat).value_counts()
    if counts.min() < 3:               # cannot stratify three ways; fall back to binary label and say so
        strat = np.asarray(y)
    tr, rest = train_test_split(idx, test_size=val_size + test_size, stratify=strat, random_state=seed)
    va, te = train_test_split(rest, test_size=test_size / (val_size + test_size), stratify=strat[rest],
                              random_state=seed)
    return {"train": np.sort(tr), "val": np.sort(va), "test": np.sort(te), "mode": "stratified"}


def partition_overlap_report(X, parts, corr_threshold=0.98):
    """Exact-duplicate rows shared across partitions and highly correlated feature pairs (on TRAIN only)."""
    keys = pd.util.hash_pandas_object(X.round(6), index=False).to_numpy()
    sets = {k: set(keys[v]) for k, v in parts.items() if k in ("train", "val", "test")}
    rep = {f"{a}_{b}_duplicate_rows": int(sum(1 for k in keys[parts[b]] if k in sets[a]))
           for a, b in (("train", "val"), ("train", "test"), ("val", "test"))}
    corr = X.iloc[parts["train"]].corr().abs().to_numpy()
    cols, pairs = list(X.columns), []
    for i in range(len(cols)):
        for j in range(i + 1, len(cols)):
            if np.isfinite(corr[i, j]) and corr[i, j] >= corr_threshold:
                pairs.append([cols[i], cols[j], round(float(corr[i, j]), 4)])
    rep["highly_correlated_pairs_train"] = pairs
    rep["corr_threshold"] = corr_threshold
    return rep


# ----------------------------------------------------------------------------------------------- metrics
def metrics_at(y_true, score, threshold):
    y = np.asarray(y_true).astype(int)
    s = np.asarray(score, dtype=float)
    pred = (s > threshold).astype(int)
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, pred, labels=[0, 1]).ravel())
    div = lambda a, b: float(a / b) if b else None            # noqa: E731  (None = not computable, never 0)
    out = {"threshold": float(threshold), "n": int(len(y)), "n_attack": int(y.sum()),
           "accuracy": div(tp + tn, len(y)), "precision": div(tp, tp + fp), "recall": div(tp, tp + fn),
           "specificity": div(tn, tn + fp), "false_positive_rate": div(fp, fp + tn),
           "false_negative_rate": div(fn, fn + tp), "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp}}
    p, r = out["precision"], out["recall"]
    out["f1_score"] = float(2 * p * r / (p + r)) if p is not None and r is not None and (p + r) > 0 else None
    if 0 < y.sum() < len(y):
        out["roc_auc"] = float(roc_auc_score(y, s))
        out["pr_auc"] = float(average_precision_score(y, s))
    else:
        out["roc_auc"] = out["pr_auc"] = None
    return out


def curves(y_true, score, max_points=200):
    """ROC and PR curve points (downsampled) for charting; empty when only one class is present."""
    y = np.asarray(y_true).astype(int)
    if not 0 < y.sum() < len(y):
        return {"roc": None, "pr": None}
    fpr, tpr, _ = roc_curve(y, score)
    pr, rc, _ = precision_recall_curve(y, score)
    pick = lambda a: np.unique(np.linspace(0, len(a) - 1, min(max_points, len(a))).astype(int))   # noqa: E731
    i, j = pick(fpr), pick(pr)
    return {"roc": {"fpr": fpr[i].tolist(), "tpr": tpr[i].tolist()},
            "pr": {"precision": pr[j].tolist(), "recall": rc[j].tolist()}}


# ----------------------------------------------------------------------------------------------- thresholds
def select_threshold(y_val, score_val, method="max_f1", min_recall=0.90, min_precision=0.90, target_fpr=0.01):
    """Pick a decision threshold from VALIDATION labels/scores only (this function never sees test data).
    Prediction rule everywhere: score > threshold."""
    if method not in THRESHOLD_METHODS:
        raise ValueError(f"unknown threshold method {method!r}; choose from {THRESHOLD_METHODS}")
    y = np.asarray(y_val).astype(int)
    s = np.asarray(score_val, dtype=float)
    if not 0 < y.sum() < len(y):
        raise ValueError("validation data needs both classes to select a threshold")
    cands = np.unique(np.concatenate([s, [s.min() - 1e-9]]))
    # Threshold selection only needs confusion-derived metrics. Calling metrics_at here
    # would also recompute ROC/PR curves for every candidate (quadratic on large validation sets).
    positives = int(y.sum()); negatives = int(len(y) - positives)
    # Sorted class-specific scores + searchsorted evaluate every candidate in O(N log N),
    # rather than scanning the full validation vector for every threshold.
    pos_scores = np.sort(s[y == 1]); neg_scores = np.sort(s[y == 0])
    tp_values = positives - np.searchsorted(pos_scores, cands, side="right")
    fp_values = negatives - np.searchsorted(neg_scores, cands, side="right")
    rows = []
    for threshold, tp, fp in zip(cands, tp_values, fp_values):
        tp, fp = int(tp), int(fp)
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / positives if positives else None
        fpr = fp / negatives if negatives else None
        f1 = 2 * precision * recall / (precision + recall) if precision is not None and recall is not None and precision + recall else None
        rows.append({"threshold": float(threshold), "precision": precision, "recall": recall,
                     "false_positive_rate": fpr, "f1_score": f1})
    note = None
    if method == "max_f1":
        best = max(rows, key=lambda m: (m["f1_score"] if m["f1_score"] is not None else -1, -m["threshold"]))
    elif method == "target_fpr":
        ok = [m for m in rows if (m["false_positive_rate"] if m["false_positive_rate"] is not None else 0) <= target_fpr]
        best = min(ok, key=lambda m: m["threshold"])
    elif method == "min_fpr_for_recall":
        ok = [m for m in rows if (m["recall"] or 0) >= min_recall]
        if ok: best = min(ok, key=lambda m: (m["false_positive_rate"], -m["recall"]))
        else:
            best = max(rows, key=lambda m: (m["recall"] or 0, -(m["false_positive_rate"] or 0)))
            note = f"required recall {min_recall} not reachable on validation; used highest-recall threshold"
    else:
        ok = [m for m in rows if m["precision"] is not None and m["precision"] >= min_precision]
        if ok: best = max(ok, key=lambda m: (m["recall"] or 0, m["precision"]))
        else:
            best = max(rows, key=lambda m: (m["precision"] or 0, m["recall"] or 0))
            note = f"required precision {min_precision} not reachable on validation; used highest-precision threshold"
    validation_metrics = metrics_at(y, s, best["threshold"])
    return {"method": method, "threshold": best["threshold"], "validation_metrics": validation_metrics, "note": note,
            "params": {"min_recall": min_recall, "min_precision": min_precision, "target_fpr": target_fpr}}


# ----------------------------------------------------------------------------------------------- models
def make_pipeline(estimator):
    """Imputer + scaler are inside the pipeline, so fitting it on train data fits them on train data only."""
    return Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler()),
                     ("model", estimator)])


def model_registry(seed=42, quick=False, class_weight="balanced"):
    n = 40 if quick else 150
    cw = class_weight
    return {
        "HistGradientBoosting": ("supervised", lambda: HistGradientBoostingClassifier(
            max_iter=60 if quick else 150, class_weight=cw, random_state=seed)),
        "RandomForest": ("supervised", lambda: RandomForestClassifier(
            n_estimators=n, min_samples_leaf=2, class_weight=cw, n_jobs=1, random_state=seed)),
        "ExtraTrees": ("supervised", lambda: ExtraTreesClassifier(
            n_estimators=n, min_samples_leaf=2, class_weight=cw, n_jobs=1, random_state=seed)),
        "IsolationForest": ("anomaly", lambda: IsolationForest(
            n_estimators=n, max_samples=256, random_state=seed, n_jobs=1)),
    }


def score_fn(kind, pipe):
    """Higher = more likely attack/anomalous. Supervised: P(attack). Isolation Forest: -score_samples."""
    if kind == "anomaly":
        return lambda X: -pipe.named_steps["model"].score_samples(pipe[:-1].transform(X))
    return lambda X: pipe.predict_proba(X)[:, 1]


def fit_model(kind, estimator, X_tr, y_tr):
    pipe = make_pipeline(estimator)
    X_fit, y_fit = (X_tr[y_tr == 0], None) if kind == "anomaly" else (X_tr, y_tr)   # IF: benign-only training
    t0 = time.perf_counter()
    pipe.fit(X_fit, y_fit) if y_fit is not None else pipe.fit(X_fit)
    return pipe, time.perf_counter() - t0


def model_version(name, estimator, seed, dataset_sha, split_cfg):
    blob = json.dumps({"n": name, "p": estimator.get_params(), "seed": seed, "d": dataset_sha, "s": split_cfg},
                      sort_keys=True, default=str)
    return f"{name}-{hashlib.sha256(blob.encode()).hexdigest()[:10]}"


# ----------------------------------------------------------------------------------------------- per attack
def per_attack_metrics(labels, score, threshold, benign_label="BENIGN"):
    """Per attack category: records, TP (flagged), FN (missed), recall, precision, F1.
    Precision is category-vs-benign: TP_c / (TP_c + FP_b), FP_b = benign records flagged. It is None when
    nothing is flagged. Categories with < MIN_RELIABLE_N records are marked unreliable; recall < POOR_RECALL poor."""
    labels = np.asarray(labels).astype(str)
    flagged = np.asarray(score, dtype=float) > threshold
    benign = np.char.upper(labels) == benign_label.upper()
    fp_b = int(flagged[benign].sum())
    out = {}
    for lab in sorted(set(labels[~benign])):
        m = labels == lab
        n, tp = int(m.sum()), int(flagged[m].sum())
        rec = tp / n
        prec = tp / (tp + fp_b) if (tp + fp_b) else None
        f1 = 2 * prec * rec / (prec + rec) if prec is not None and (prec + rec) > 0 else None
        out[lab] = {"records": n, "true_positives": tp, "false_negatives": n - tp, "precision": prec,
                    "recall": rec, "f1_score": f1, "reliable": n >= MIN_RELIABLE_N, "poor_detection": rec < POOR_RECALL}
    return out


# ----------------------------------------------------------------------------------------------- importance
def native_importance(pipe, names):
    est = pipe.named_steps["model"]
    imp = getattr(est, "feature_importances_", None)
    if imp is None:
        return None
    return _rank(names, np.asarray(imp, dtype=float), "model_native")


def permutation_importance_score(score_function, X, y, names, seed=42, repeats=5):
    """Drop in PR-AUC when one feature is shuffled (computed on the data passed in: use VALIDATION data)."""
    rng = np.random.default_rng(seed)
    y = np.asarray(y).astype(int)
    if not 0 < y.sum() < len(y):
        return None
    base = average_precision_score(y, score_function(X))
    drops = np.zeros(len(names))
    for j in range(len(names)):
        for _ in range(repeats):
            Xp = X.copy()
            Xp[:, j] = rng.permutation(Xp[:, j])
            drops[j] += base - average_precision_score(y, score_function(Xp))
    return _rank(names, drops / repeats, "permutation_pr_auc_drop")


def _rank(names, vals, method):
    pos = np.clip(vals, 0, None)
    tot = pos.sum()
    order = np.argsort(-vals)
    return {"method": method, "features": [
        {"rank": r + 1, "feature": names[i], "importance": float(vals[i]),
         "relative_importance": float(pos[i] / tot) if tot > 0 else None} for r, i in enumerate(order)]}


def shap_global_importance(pipe, X, names, max_rows=100, seed=42):
    """Optional TreeSHAP summary for supported tree estimators; never substitutes fabricated values."""
    if __import__("os").environ.get("THREAT_HUNTER_ENABLE_SHAP", "0") != "1":
        return {"status": "disabled", "method": "TreeSHAP", "features": [],
                "reason": "Optional SHAP is disabled. Set THREAT_HUNTER_ENABLE_SHAP=1 after installing a compatible SHAP build."}
    try:
        import shap
        est = pipe.named_steps["model"]
        if not isinstance(est, (RandomForestClassifier, ExtraTreesClassifier)):
            return {"status": "unsupported_model", "method": "TreeSHAP", "features": []}
        imputer, scaler = pipe.named_steps["imputer"], pipe.named_steps["scaler"]
        sample = np.asarray(X[:max_rows], dtype=float)
        transformed = scaler.transform(imputer.transform(sample))
        explainer = shap.TreeExplainer(est)
        values = explainer.shap_values(transformed)
        if isinstance(values, list): values = values[-1]
        values = np.asarray(values)
        if values.ndim == 3: values = values[:, :, -1]
        if values.ndim != 2 or values.shape[1] != len(names):
            return {"status": "unsupported_output_shape", "method": "TreeSHAP", "features": []}
        ranked = _rank(names, np.mean(np.abs(values), axis=0), "mean_absolute_shap")
        local_examples=[]
        for row_idx in range(min(10, len(values))):
            order=np.argsort(-np.abs(values[row_idx]))[:10]
            local_examples.append({"sample_index":int(row_idx),"contributions":[
                {"feature":names[j],"shap_value":float(values[row_idx,j]),
                 "direction":"positive" if values[row_idx,j] > 0 else "negative" if values[row_idx,j] < 0 else "neutral",
                 "feature_value":float(sample[row_idx,j]) if np.isfinite(sample[row_idx,j]) else None}
                for j in order]})
        ranked.update({"status": "available", "method": "TreeSHAP", "sample_rows": int(len(sample)),
                       "local_examples":local_examples,
                       "note": "Associational feature contribution, not causal proof. Examples are sampled validation rows, not production predictions."})
        return ranked
    except ImportError:
        return {"status": "unavailable", "method": "TreeSHAP", "features": [], "reason": "SHAP is not installed."}
    except Exception as exc:
        return {"status": "unavailable", "method": "TreeSHAP", "features": [],
                "reason": f"SHAP could not explain this estimator: {type(exc).__name__}."}


# ----------------------------------------------------------------------------------------------- imbalance
def imbalance_comparison(X_tr, y_tr, X_va, y_va, X_te, y_te, seed=42, quick=False, method="max_f1"):
    """Fair comparison on ONE reference model (RandomForest, same seed/params): resampling touches TRAIN only; the
    threshold is chosen on the untouched validation set; test is scored once per strategy."""
    rng = np.random.default_rng(seed)
    pos, neg = np.where(y_tr == 1)[0], np.where(y_tr == 0)[0]
    strategies = {"none": (X_tr, y_tr, None), "class_weight": (X_tr, y_tr, "balanced")}
    k = min(len(pos), len(neg))
    keep = np.sort(np.concatenate([rng.choice(pos, k, replace=False), rng.choice(neg, k, replace=False)]))
    strategies["random_undersample"] = (X_tr[keep], y_tr[keep], None)
    minority, maj = (pos, neg) if len(pos) < len(neg) else (neg, pos)
    extra = rng.choice(minority, len(maj) - len(minority), replace=True) if len(minority) else minority
    ov = np.concatenate([np.arange(len(y_tr)), extra])
    strategies["random_oversample"] = (X_tr[ov], y_tr[ov], None)
    results = {}
    for name, (Xs, ys, cw) in strategies.items():
        est = RandomForestClassifier(n_estimators=40 if quick else 120, min_samples_leaf=2, class_weight=cw,
                                     n_jobs=1, random_state=seed)
        pipe, _ = fit_model("supervised", est, Xs, ys)
        f = score_fn("supervised", pipe)
        sel = select_threshold(y_va, f(X_va), method)
        results[name] = {"train_rows_used": int(len(ys)), "threshold": sel["threshold"],
                         "validation": sel["validation_metrics"], "test": metrics_at(y_te, f(X_te), sel["threshold"])}
    if SMOTE is None:
        results["smote"] = {"status": "unavailable", "reason": "imbalanced-learn is not installed"}
    else:
        try:
            Xs, ys = SMOTE(random_state=seed).fit_resample(X_tr, y_tr)
            est = RandomForestClassifier(n_estimators=40 if quick else 120, min_samples_leaf=2, n_jobs=1,
                                         random_state=seed)
            pipe, _ = fit_model("supervised", est, Xs, ys)
            f = score_fn("supervised", pipe)
            sel = select_threshold(y_va, f(X_va), method)
            results["smote"] = {"train_rows_used": int(len(ys)), "threshold": sel["threshold"],
                                "validation": sel["validation_metrics"],
                                "test": metrics_at(y_te, f(X_te), sel["threshold"])}
        except Exception as e:             # report, never hide
            results["smote"] = {"status": "failed", "reason": str(e)}
    results["_note"] = ("Single reference model (RandomForest) and single seed: differences between strategies "
                        "are indicative, not statistically established. Resampling is not assumed to help.")
    return results


# ----------------------------------------------------------------------------------------------- orchestration
def run_evaluation(X, labels, benign_label="BENIGN", seed=42, quick=False, threshold_method="max_f1",
                   time_values=None, dataset_name="unnamed", dataset_bytes=None, dataset_sha256=None, threshold_params=None,
                   models=None, include_imbalance=True):
    """X: DataFrame of model features (no labels/IPs). labels: original multiclass label per row."""
    X = X.reset_index(drop=True)
    labels = np.asarray(labels).astype(str)
    y = (np.char.upper(labels) != benign_label.upper()).astype(int)
    names = list(X.columns)
    parts = split_data(X, y, labels, seed=seed, time_values=time_values)
    split_cfg = {"mode": parts["mode"], "seed": seed, "val_size": 0.2, "test_size": 0.2,
                 "train_rows": int(len(parts["train"])), "val_rows": int(len(parts["val"])),
                 "test_rows": int(len(parts["test"]))}
    dsha = dataset_sha256 or (hashlib.sha256(dataset_bytes).hexdigest() if dataset_bytes else
        hashlib.sha256(pd.util.hash_pandas_object(X, index=False).to_numpy().tobytes() + labels.astype("S").tobytes()
                       ).hexdigest())
    Xn = np.array(X.to_numpy(dtype=float))
    Xn[~np.isfinite(Xn)] = np.nan                       # imputer (fitted on train) handles these
    Xtr, Xva, Xte = Xn[parts["train"]], Xn[parts["val"]], Xn[parts["test"]]
    ytr, yva, yte = y[parts["train"]], y[parts["val"]], y[parts["test"]]
    lab_te, lab_tr = labels[parts["test"]], labels[parts["train"]]
    limitations = []
    for nm, yy in (("train", ytr), ("validation", yva), ("test", yte)):
        if not 0 < yy.sum() < len(yy):
            limitations.append(f"{nm} partition lacks one class; metrics needing both classes are null")
    if parts["mode"] == "stratified":
        limitations.append("Split is random-stratified: no time/scenario hold-out was used, so results can be "
                           "optimistic versus new capture days or unseen attack families.")
    if len(parts["test"]) < 200:
        limitations.append(f"Test partition has only {len(parts['test'])} rows; metrics have wide uncertainty.")
    overlap = partition_overlap_report(X, parts)
    dups = {k: v for k, v in overlap.items() if k.endswith("_duplicate_rows") and v}
    if dups:
        limitations.append(f"Identical feature rows appear in more than one partition ({dups}); test results are "
                           "inflated by near-memorisation. De-duplicate or use a time/scenario split before "
                           "quoting performance.")
    report = {"schema_version": SCHEMA_VERSION, "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "dataset": {"name": dataset_name, "sha256": dsha, "rows": int(len(X)), "n_features": len(names),
                          "features": names, "class_counts": pd.Series(labels).value_counts().to_dict()},
              "split": split_cfg, "overlap_checks": overlap,
              "environment": {"scikit_learn": sklearn.__version__, "numpy": np.__version__},
              "threshold_selection": {"method": threshold_method, "selected_on": "validation only",
                                      "test_set_used_for_selection": False},
              "metric_semantics": {
                  "supervised": "HistGradientBoosting/RandomForest/ExtraTrees use labels in training; score = P(attack).",
                  "anomaly": "IsolationForest is trained on benign train rows only (no labels); score = -score_samples; "
                             "binary prediction = score > validation-selected threshold.",
                  "binary_task": "positive class = any non-benign label"},
              "models": {}, "limitations": limitations}
    tparams = threshold_params or {}
    for name, (kind, factory) in model_registry(seed, quick).items():
        if models and name not in models:
            continue
        est = factory()
        pipe, train_s = fit_model(kind, est, Xtr, ytr)
        f = score_fn(kind, pipe)
        s_tr, s_va = f(Xtr), f(Xva)
        t0 = time.perf_counter()
        s_te = f(Xte)
        pred_s = time.perf_counter() - t0
        try:
            sel = select_threshold(yva, s_va, threshold_method, **tparams)
        except ValueError as e:
            report["models"][name] = {"kind": kind, "status": "not_evaluated", "reason": str(e)}
            continue
        thr = sel["threshold"]
        test_m = metrics_at(yte, s_te, thr)
        imp = native_importance(pipe, names) or None
        report["models"][name] = {
            "kind": kind, "status": "evaluated", "model_version": model_version(name, est, seed, dsha, split_cfg),
            "dataset_size": int(len(X)), "n_features": len(names),
            "training_time_s": train_s, "training_rows_used": int((ytr == 0).sum() if kind == "anomaly" else len(ytr)),
            "prediction_time_s_test": pred_s, "prediction_time_per_row_ms": 1000 * pred_s / max(len(Xte), 1),
            "threshold": sel, "train": metrics_at(ytr, s_tr, thr),
            "validation": metrics_at(yva, s_va, thr), "test": test_m,
            "curves_test": curves(yte, s_te),
            "per_attack_test": per_attack_metrics(lab_te, s_te, thr, benign_label),
            "feature_importance_native": imp,
            "feature_importance_permutation_validation": permutation_importance_score(f, Xva, yva, names, seed),
            "shap_global": shap_global_importance(pipe, Xva, names, seed=seed),
        }
    if include_imbalance and 0 < ytr.sum() < len(ytr) and 0 < yva.sum() < len(yva):
        report["imbalance_comparison"] = imbalance_comparison(Xtr, ytr, Xva, yva, Xte, yte, seed, quick,
                                                              threshold_method)
    report["note_train_vs_test"] = "'train' metrics are in-sample and must not be presented as independent performance."
    return report


# ----------------------------------------------------------------------------------------------- exports
def comparison_rows(report):
    rows = []
    for name, m in report["models"].items():
        if m.get("status") != "evaluated":
            rows.append({"model": name, "status": m.get("status"), "reason": m.get("reason")})
            continue
        for part in ("train", "validation", "test"):
            r = m[part]
            rows.append({"model": name, "kind": m["kind"], "partition": part, "model_version": m["model_version"],
                         "dataset_size": m["dataset_size"], "n_features": m["n_features"],
                         "threshold_method": m["threshold"]["method"], "threshold": r["threshold"],
                         **{k: r.get(k) for k in ("accuracy", "precision", "recall", "f1_score", "specificity",
                                                  "false_positive_rate", "false_negative_rate", "roc_auc", "pr_auc")},
                         "training_time_s": m["training_time_s"],
                         "prediction_time_per_row_ms": m["prediction_time_per_row_ms"], **r["confusion_matrix"]})
    return pd.DataFrame(rows)


def per_attack_rows(report):
    rows = []
    for name, m in report["models"].items():
        for lab, v in (m.get("per_attack_test") or {}).items():
            rows.append({"model": name, "attack_category": lab, **v})
    return pd.DataFrame(rows)


def save_report(report, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "model_evaluation.json").write_text(json.dumps(report, indent=2, default=float))
    comparison_rows(report).to_csv(out / "model_comparison.csv", index=False)
    per_attack_rows(report).to_csv(out / "per_attack_evaluation.csv", index=False)
    return out


def load_features_from_csv(path):
    """Use the project's own cleaning + feature builder so evaluation matches the production feature set."""
    from ml.features import build_features
    from ml.preprocessing import clean_flows
    raw = pd.read_csv(path, low_memory=False)
    df, _ = clean_flows(raw)
    X, ctx = build_features(df)
    time_vals = pd.to_datetime(df["Timestamp"], errors="coerce").to_numpy() if "Timestamp" in df else None
    return X, df["Label"].astype(str).to_numpy(), time_vals


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Leakage-free model evaluation")
    ap.add_argument("csv")
    ap.add_argument("--out", default="ml/artifacts/evaluation_suite")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--time-split", action="store_true", help="chronological split if a Timestamp column exists")
    ap.add_argument("--threshold-method", default="max_f1", choices=THRESHOLD_METHODS)
    a = ap.parse_args()
    Xf, lab, tv = load_features_from_csv(a.csv)
    rep = run_evaluation(Xf, lab, seed=a.seed, quick=a.quick, threshold_method=a.threshold_method,
                         time_values=tv if a.time_split and tv is not None and not pd.isna(tv).any() else None,
                         dataset_name=Path(a.csv).name, dataset_bytes=Path(a.csv).read_bytes())
    print("wrote", save_report(rep, a.out))
