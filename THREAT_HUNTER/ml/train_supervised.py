"""
Supervised + unsupervised model comparison on CICIDS2017 behavioural features, with a leakage-aware split.

Usage (from the project root):
    python ml/train_supervised.py [features.joblib] [--quick]

Split strategy ("blocked chronological"): inside every (capture file, label) group the rows are kept in file
order and cut into the first 60 % (train), next 20 % (validation) and last 20 % (test). Random row shuffling
would put near-identical neighbouring flows of the same attack burst in train AND test and inflate scores.
ASSUMPTION: rows inside each CSV are in approximately chronological order (CICFlowMeter output order).

Rules enforced here:
  * the test block is never used for fitting, model selection or threshold tuning;
  * the threshold is tuned on validation data only (max recall subject to validation FPR <= TARGET_FPR);
  * the unsupervised Isolation Forest is fitted on BENIGN training rows only (attack labels never used);
  * scores are NOT calibrated probabilities (predict_proba of tree ensembles is a vote share / raw model output).
"""
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ml.anomaly import AnomalyDetector                                        # noqa: E402
from ml.evaluation import (binary_metrics, best_f1_threshold, family_of, per_attack_recall,  # noqa: E402
                           threshold_for_fpr)
from ml.features import FEATURE_NAMES                                         # noqa: E402

ART = ROOT / "ml" / "artifacts"
TARGET_FPR = 0.01
SEED = 42
BENIGN_TRAIN_CAP, ATTACK_TRAIN_CAP = 250_000, 40_000


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def blocked_split(ctx):
    """Return integer arrays of positional indices for train / val / test."""
    pos = np.arange(len(ctx))
    key = ctx["source_file"].astype(str) + "||" + ctx["Label"].astype(str)
    tr, va, te = [], [], []
    for _, idx in pd.Series(pos).groupby(key.to_numpy()):
        idx = idx.to_numpy()
        n = len(idx)
        a, b = int(n * 0.6), int(n * 0.8)
        tr.append(idx[:a]); va.append(idx[a:b]); te.append(idx[b:])
    return np.concatenate(tr), np.concatenate(va), np.concatenate(te)


def cap_train(ctx, idx, rng):
    lab = ctx["Label"].to_numpy()[idx]
    keep = []
    for l in np.unique(lab):
        sub = idx[lab == l]
        cap = BENIGN_TRAIN_CAP if str(l).upper() == "BENIGN" else ATTACK_TRAIN_CAP
        if len(sub) > cap:
            sub = rng.choice(sub, cap, replace=False)
        keep.append(sub)
    return np.sort(np.concatenate(keep))


def attack_score(model, X, classes):
    """1 - P(Benign): a RANKING score for 'not benign', not a calibrated attack probability."""
    p = model.predict_proba(X)
    return 1.0 - p[:, list(classes).index("Benign")]


def make_models(quick):
    n = 25 if quick else 60
    return {
        "RandomForest": RandomForestClassifier(n_estimators=n, max_depth=22, min_samples_leaf=3, max_samples=0.5,
                                               class_weight="balanced_subsample", n_jobs=-1, random_state=SEED),
        "ExtraTrees": ExtraTreesClassifier(n_estimators=n, max_depth=22, min_samples_leaf=3, max_samples=0.5,
                                           bootstrap=True, class_weight="balanced_subsample", n_jobs=-1,
                                           random_state=SEED),
        "HistGradientBoosting": HistGradientBoostingClassifier(max_iter=40 if quick else 100, learning_rate=0.1,
                                                               max_leaf_nodes=31, class_weight="balanced",
                                                               random_state=SEED),
    }


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    quick = "--quick" in sys.argv
    fpath = Path(args[0]) if args else ROOT / "data" / "processed" / "features.joblib"
    rng = np.random.default_rng(SEED)
    log("loading", fpath)
    d = joblib.load(fpath)
    X_all, ctx = d["features"][FEATURE_NAMES].reset_index(drop=True), d["context"].reset_index(drop=True)
    ctx["Label"] = ctx["Label"].astype(str)
    del d
    ctx["family"] = ctx["Label"].map(family_of)
    y_bin = (ctx["Label"].str.upper() != "BENIGN").to_numpy().astype(int)

    tr, va, te = blocked_split(ctx)
    tr_fit = cap_train(ctx, tr, rng)
    log(f"split sizes train={len(tr)} (fit subset {len(tr_fit)}) val={len(va)} test={len(te)}")
    imbalance = {
        "overall_attack_share": float(y_bin.mean()),
        "labels": ctx["Label"].value_counts().to_dict(),
        "train_fit_family_counts": ctx["family"].iloc[tr_fit].value_counts().to_dict(),
        "test_label_counts": ctx["Label"].iloc[te].value_counts().to_dict(),
        "benign_to_attack_ratio": float((1 - y_bin.mean()) / max(y_bin.mean(), 1e-9)),
    }

    Xtr, ytr = X_all.iloc[tr_fit], ctx["family"].iloc[tr_fit]
    Xva, yva_b, lva = X_all.iloc[va], y_bin[va], ctx["Label"].to_numpy()[va]
    Xte, yte_b, lte = X_all.iloc[te], y_bin[te], ctx["Label"].to_numpy()[te]

    results, fitted = {}, {}

    # ---- unsupervised baseline: the EXISTING saved Isolation Forest, scored on the same test block
    log("scoring existing Isolation Forest artifact")
    old = AnomalyDetector.load(ART / "isolation_forest.joblib")
    s_te_old = old.score(Xte)
    results["IsolationForest (existing artifact, saved threshold)"] = {
        "type": "unsupervised", "test": binary_metrics(yte_b, s_te_old, old.threshold),
        "per_attack_recall": per_attack_recall(lte, s_te_old, old.threshold),
        "note": "Existing artifact. Its 200k benign training rows were drawn from the whole dataset, so a few benign "
                "rows of this test block may have been seen in training (affects only the false-positive side)."}

    # ---- unsupervised refit, benign-only training rows from the train block, threshold from validation benign
    log("fitting Isolation Forest on benign train rows")
    benign_tr = tr_fit[ctx["Label"].to_numpy()[tr_fit].astype(str) == "BENIGN"]
    ifo = AnomalyDetector(n_estimators=200, max_samples=512, target_fpr=TARGET_FPR).fit(X_all.iloc[benign_tr[:200_000]])
    s_va, s_te = ifo.score(Xva), ifo.score(Xte)
    thr = threshold_for_fpr(yva_b, s_va, TARGET_FPR)
    results["IsolationForest (refit, benign-only, val-tuned threshold)"] = {
        "type": "unsupervised", "threshold_source": f"validation benign scores, FPR<={TARGET_FPR}",
        "test": binary_metrics(yte_b, s_te, thr), "per_attack_recall": per_attack_recall(lte, s_te, thr)}
    fitted["IsolationForest"] = (ifo, thr)

    # ---- supervised models
    CK = ROOT / "data" / "processed" / "ckpt"
    CK.mkdir(parents=True, exist_ok=True)
    for name, model in make_models(quick).items():
        ck = CK / f"{name}_{'quick' if quick else 'full'}.joblib"
        t0 = time.time()
        if ck.exists():                                   # resume after an interrupted run
            log("loading checkpoint", name)
            model, fit_s = joblib.load(ck)
        else:
            log("fitting", name)
            model.fit(Xtr, ytr)
            fit_s = time.time() - t0
            joblib.dump((model, fit_s), ck)
        classes = list(model.classes_)
        sv, st = attack_score(model, Xva, classes), attack_score(model, Xte, classes)
        thr = threshold_for_fpr(yva_b, sv, TARGET_FPR)           # tuned on validation ONLY
        f1thr = best_f1_threshold(yva_b, sv, max_fpr=0.02)
        results[name] = {
            "type": "supervised", "fit_seconds": round(fit_s, 1), "classes": classes,
            "threshold_rule": f"smallest validation threshold with benign FPR <= {TARGET_FPR}",
            "validation": binary_metrics(yva_b, sv, thr),
            "test": binary_metrics(yte_b, st, thr),
            "test_at_val_best_f1_threshold(fpr<=2%)": binary_metrics(yte_b, st, f1thr),
            "per_attack_recall": per_attack_recall(lte, st, thr)}
        fitted[name] = (model, thr, classes)
        log(name, "test recall", round(results[name]["test"]["recall"], 4), "FPR",
            round(results[name]["test"]["false_positive_rate"], 4), "PR-AUC", results[name]["test"]["pr_auc"])

    # ---- model selection on VALIDATION pr_auc only
    sup = {k: v for k, v in results.items() if v["type"] == "supervised"}
    best = max(sup, key=lambda k: sup[k]["validation"]["pr_auc"])
    log("selected (by validation PR-AUC):", best)
    model, thr, classes = fitted[best]

    # ---- leave-one-family-out ("unseen attack") experiment with the selected algorithm family (small, honest check)
    log("leave-one-family-out experiment")
    loo = {}
    for fam in ["DoS", "DDoS", "PortScan", "Brute Force", "Web Attack"]:
        m2 = make_models(True)[best].fit(Xtr[ytr != fam], ytr[ytr != fam])
        cl2 = list(m2.classes_)
        sv2, st2 = attack_score(m2, Xva, cl2), attack_score(m2, Xte, cl2)
        keep_va = (ctx["family"].to_numpy()[va] != fam)               # tune threshold without the unseen family
        t2 = threshold_for_fpr(yva_b[keep_va], sv2[keep_va], TARGET_FPR)
        mask = ctx["family"].to_numpy()[te] == fam
        loo[fam] = {"test_samples": int(mask.sum()), "supervised_recall_when_family_unseen": float((st2[mask] > t2).mean()),
                    "isolation_forest_recall_same_samples": float((fitted["IsolationForest"][0].score(Xte[mask]) >
                                                                   fitted["IsolationForest"][1]).mean())}
        log("LOO", fam, loo[fam])

    # ---- persist
    version = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    bundle = {"version": version, "algorithm": best, "model": model, "classes": classes, "threshold": thr,
              "feature_names": FEATURE_NAMES,
              "preprocessing": {"description": "Features built by ml.features.build_features (clip<0 to 0, inf/NaN->0, "
                                               "float32). Tree ensembles are scale-invariant so no scaler is applied; this "
                                               "is a deliberate, documented choice.",
                                "scaler": None},
              "score_semantics": "attack_score = 1 - P(Benign) from the ensemble; a ranking score, NOT a calibrated probability.",
              "trained_on": "CICIDS2017 blocked-chronological 60% train subset (capped per class)"}
    joblib.dump(bundle, ART / "supervised_model.joblib", compress=3)
    size_mb = (ART / "supervised_model.joblib").stat().st_size / 1e6
    log("saved supervised_model.joblib", round(size_mb, 1), "MB")

    before = results["IsolationForest (existing artifact, saved threshold)"]["test"]
    after = results[best]["test"]
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": "CICIDS2017 (MachineLearningCVE) - 21 behavioural features from ml.features",
        "split": {"strategy": "blocked chronological per (file,label): 60/20/20 train/val/test",
                  "rows": {"train_total": int(len(tr)), "train_fit": int(len(tr_fit)), "val": int(len(va)), "test": int(len(te))},
                  "assumption": "rows in each CSV are approximately chronological"},
        "class_imbalance": imbalance, "target_fpr": TARGET_FPR, "quick_mode": quick,
        "models": results, "selected_model": best, "selection_criterion": "highest validation PR-AUC",
        "leave_one_family_out": loo,
        "before_after_on_same_test_block": {"before": {"model": "existing Isolation Forest artifact", **before},
                                            "after": {"model": best, **after}},
        "caveats": [
            "Blocked chronological split reduces but does not eliminate temporal/near-duplicate leakage within a burst.",
            "CICIDS2017 is a lab dataset: results do not prove real-world or zero-day performance.",
            "Per-attack recall for groups with fewer than %d test samples is flagged unreliable." % 30,
            "Scores are ranking scores, not calibrated probabilities."]}
    (ART / "evaluation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    # model_metrics.json keeps the top-level keys the existing API/dashboard validate.
    legacy = json.loads((ART / "model_metrics.json").read_text(encoding="utf-8")) if (ART / "model_metrics.json").exists() else {}
    if "before_snapshot" not in legacy and "selected_model" not in legacy:
        (ART / "model_metrics_isolation_forest_original.json").write_text(json.dumps(legacy, indent=2), encoding="utf-8")
    top = {k: after[k] for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc", "pr_auc", "false_positive_rate",
                                  "threshold", "confusion_matrix")}
    top.update({
        "model": best, "model_version": version, "dataset_name": "CICIDS2017",
        "evaluation_samples": after["n"], "attack_evaluation_samples": after["n_attack"],
        "evaluation_method": "Held-out blocked-chronological TEST split (last 20% of every file/label group). Threshold tuned "
                             "on the validation split only; test split never used for fitting or tuning.",
        "per_attack_recall": results[best]["per_attack_recall"],
        "before": {"model": "Isolation Forest (original artifact)", **{k: before[k] for k in
                   ("accuracy", "precision", "recall", "f1_score", "roc_auc", "pr_auc", "false_positive_rate")}},
        "timestamp_utc": report["generated_utc"],
        "limitations": "Offline CICIDS2017 results do not prove real-world or zero-day detection. Scores are ranking scores, "
                       "not calibrated probabilities. See evaluation_report.json for per-model and leave-one-family-out results."})
    (ART / "model_metrics.json").write_text(json.dumps(top, indent=2), encoding="utf-8")
    log("done")


if __name__ == "__main__":
    main()
