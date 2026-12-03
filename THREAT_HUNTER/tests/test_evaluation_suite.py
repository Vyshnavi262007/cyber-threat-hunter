"""Phase 1 evaluation-suite tests (framework-free; run: python tests/test_evaluation_suite.py)."""
import sys, tempfile, json
sys.path.insert(0, ".")
import numpy as np, pandas as pd
from sklearn.preprocessing import StandardScaler
from ml.evaluation_suite import (split_data, metrics_at, select_threshold, per_attack_metrics, run_evaluation,
                                 make_pipeline, fit_model, model_registry, save_report, THRESHOLD_METHODS,
                                 partition_overlap_report, permutation_importance_score, score_fn)

rng = np.random.default_rng(0)
n = 1200
lab = rng.choice(["BENIGN", "DoS", "PortScan", "Bot"], n, p=[.7, .15, .1, .05])
shift = {"BENIGN": 0, "DoS": 3, "PortScan": 2, "Bot": 0.3}      # Bot barely separable on purpose
X = pd.DataFrame({f"f{i}": rng.normal(0, 1, n) + np.array([shift[l] for l in lab]) * (i < 3) for i in range(6)})
X["f5"] = rng.normal(0, 1, n)                                    # pure noise feature
y = (lab != "BENIGN").astype(int)

# 1. split before fitting: disjoint, complete, stratified
p = split_data(X, y, lab, seed=1)
allidx = np.concatenate([p["train"], p["val"], p["test"]])
assert len(set(allidx)) == n == len(allidx)
for k in ("train", "val", "test"):
    assert abs(y[p[k]].mean() - y.mean()) < 0.03, k
assert split_data(X, y, lab, seed=1)["test"].tolist() == p["test"].tolist()          # reproducible
t = np.arange(n); pt = split_data(X, y, lab, time_values=t)                          # time split is chronological
assert pt["train"].max() < pt["val"].min() and pt["val"].max() < pt["test"].min()

# 2. preprocessing fitted on TRAIN only (scaler mean equals train mean, not full-data mean)
Xn = X.to_numpy(); pipe, _ = fit_model("supervised", model_registry(1, True)["RandomForest"][1](), Xn[p["train"]], y[p["train"]])
assert np.allclose(pipe.named_steps["scaler"].mean_, Xn[p["train"]].mean(0))
assert not np.allclose(pipe.named_steps["scaler"].mean_, Xn.mean(0))

# 3. metrics vs hand-computed confusion matrix
m = metrics_at([1, 1, 1, 0, 0, 0, 0, 0], [.9, .8, .2, .1, .6, .3, .2, .1], 0.5)
assert m["confusion_matrix"] == {"tn": 4, "fp": 1, "fn": 1, "tp": 2}
assert abs(m["precision"] - 2/3) < 1e-9 and abs(m["recall"] - 2/3) < 1e-9 and abs(m["specificity"] - .8) < 1e-9
assert abs(m["false_positive_rate"] - .2) < 1e-9 and abs(m["false_negative_rate"] - 1/3) < 1e-9
assert metrics_at([0, 0], [.1, .2], .5)["roc_auc"] is None and metrics_at([0, 0], [.1, .2], .5)["precision"] is None

# 4. threshold selection uses validation only and honours each method's constraint
yv = y[p["val"]]; sv = np.random.default_rng(2).normal(size=len(yv)) + 2.0 * yv
for meth in THRESHOLD_METHODS:
    s = select_threshold(yv, sv, meth, min_recall=.8, min_precision=.8, target_fpr=.05)
    vm = s["validation_metrics"]
    if meth == "target_fpr": assert vm["false_positive_rate"] <= .05
    if meth == "min_fpr_for_recall" and not s["note"]: assert vm["recall"] >= .8
    if meth == "recall_for_precision" and not s["note"]: assert vm["precision"] >= .8
try: select_threshold(np.zeros(5), np.arange(5.), "max_f1"); raise SystemExit("one-class validation accepted")
except ValueError: pass

# 5. per-attack metrics: counts add up, poor/unreliable flagged
pa = per_attack_metrics(["BENIGN"]*4 + ["Bot"]*3 + ["DoS"]*40, [.1,.1,.9,.1, .2,.2,.9] + [.9]*40, .5)
assert pa["Bot"]["true_positives"] == 1 and pa["Bot"]["false_negatives"] == 2 and pa["Bot"]["poor_detection"]
assert not pa["Bot"]["reliable"] and pa["DoS"]["reliable"] and pa["DoS"]["recall"] == 1.0
assert set(pa) == {"Bot", "DoS"}                                  # only labels present in the data

# 6. full run: 4 real registry models, leakage guard, test labels never influence thresholds
rep = run_evaluation(X, lab, seed=3, quick=True, dataset_name="synthetic-unit-test")
assert set(rep["models"]) == {"HistGradientBoosting", "RandomForest", "ExtraTrees", "IsolationForest"}
assert rep["threshold_selection"]["test_set_used_for_selection"] is False
assert rep["models"]["IsolationForest"]["kind"] == "anomaly" and rep["models"]["IsolationForest"]["training_rows_used"] < len(p["train"])
for name, mm in rep["models"].items():
    assert mm["test"]["n"] == rep["split"]["test_rows"] and mm["threshold"]["validation_metrics"]["n"] == rep["split"]["val_rows"]
    cm = mm["test"]["confusion_matrix"]; assert sum(cm.values()) == mm["test"]["n"]
    assert sum(v["records"] for v in mm["per_attack_test"].values()) == mm["test"]["n_attack"]
    assert mm["feature_importance_permutation_validation"]["features"][0]["rank"] == 1
rep_b = run_evaluation(X, np.where(np.arange(n) % 2 == 0, lab, lab), seed=3, quick=True)   # identical call, same seed
assert rep_b["models"]["RandomForest"]["test"]["confusion_matrix"] == rep["models"]["RandomForest"]["test"]["confusion_matrix"]
# changing ONLY test labels must not change thresholds (proves test is not used for tuning)
lab2 = lab.copy(); te = split_data(X, y, lab, seed=3)["test"]; lab2[te] = np.where(lab2[te] == "BENIGN", "DoS", "BENIGN")
rep2 = run_evaluation(X, lab2, seed=3, quick=True)
# NOTE: stratified split depends on labels, so use time split to keep partitions fixed for this check
tv = np.arange(n); a = run_evaluation(X, lab, seed=3, quick=True, time_values=tv, include_imbalance=False)
labt = lab.copy(); labt[int(n*.8):] = np.where(labt[int(n*.8):] == "BENIGN", "DoS", "BENIGN")
b = run_evaluation(X, labt, seed=3, quick=True, time_values=tv, include_imbalance=False)
for k in ("RandomForest", "HistGradientBoosting"):
    assert a["models"][k]["threshold"]["threshold"] == b["models"][k]["threshold"]["threshold"], k

# 7. duplicate-across-partition detection + exports + important feature outranks noise
Xd = X.copy(); Xd.iloc[p["test"][:5]] = Xd.iloc[p["train"][:5]].to_numpy()
assert partition_overlap_report(Xd, p)["train_test_duplicate_rows"] >= 5
imp = rep["models"]["RandomForest"]["feature_importance_native"]["features"]
assert imp[0]["feature"] in ("f0", "f1", "f2") and abs(sum(f["relative_importance"] for f in imp) - 1) < 1e-6
out = save_report(rep, tempfile.mkdtemp())
assert (out / "model_comparison.csv").exists() and json.loads((out / "model_evaluation.json").read_text())["split"]["seed"] == 3
print("evaluation suite tests passed")
