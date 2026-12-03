"""Dataset validation, CICIDS preprocessing, feature consistency, thresholds, metrics, ModelService. No network needed."""
import glob, os, sys, tempfile
sys.path.insert(0, ".")
import numpy as np, pandas as pd
from ml.dataset import DatasetError, inspect_csv, iter_clean_chunks, normalise_columns, count_rows
from ml.evaluation import binary_metrics, best_f1_threshold, per_attack_recall, threshold_for_fpr, family_of
from ml.features import FEATURE_NAMES, REQUIRED_COLUMNS, build_features
from ml.service import ModelService

tmp = tempfile.mkdtemp()
SAMPLE = "data/sample_flows_with_ips.csv"

# --- validation: type, empty, missing columns, aliases, duplicates
open(f"{tmp}/a.txt", "w").write("x"); 
for name, content, msg in [("a.txt", "x", "csv"), ("empty.csv", "", "empty"), ("bad.csv", "a,b\n1,2\n", None)]:
    p = f"{tmp}/{name}"; open(p, "w").write(content)
    try:
        r = inspect_csv(p)
        assert name == "bad.csv" and r["valid"] is False and "Flow Duration" in r["missing_required"]
    except DatasetError as e:
        assert msg and msg in str(e).lower(), (name, e)
try: inspect_csv(SAMPLE, max_bytes=100); raise SystemExit("size limit not enforced")
except DatasetError as e: assert "limit" in str(e)
assert normalise_columns([" Dst Port ", "Packet Length Mean"]) == ["Destination Port", "Average Packet Size"]
assert normalise_columns(["Packet Length Mean", "Average Packet Size"]) == ["Packet Length Mean", "Average Packet Size"]   # real CICIDS has both: no duplicate created
ok = inspect_csv(SAMPLE); assert ok["valid"] and ok["has_label"] and ok["has_ip"] and not ok["missing_required"]

# --- chunked cleaning drops malformed / non-finite rows and counts them
df = pd.read_csv(SAMPLE); n = len(df)
df.loc[0, "Flow Duration"] = np.inf; df.loc[1, "Total Fwd Packets"] = np.nan
df["Flow Packets/s"] = df["Flow Packets/s"].astype(object); df.loc[2, "Flow Packets/s"] = "oops"
p = f"{tmp}/dirty.csv"; df.to_csv(p, index=False)
with open(p, "a") as f: f.write("1,2,3\n")                                          # malformed line (wrong field count)
chunks = list(iter_clean_chunks(p, chunksize=300))
assert len(chunks) >= 3 and sum(r["rows_dropped_invalid"] for _, r in chunks) == 4 and sum(len(c) for c, _ in chunks) == n - 3   # 3 injected + the short malformed line
assert all(np.isfinite(c[REQUIRED_COLUMNS].to_numpy()).all() for c, _ in chunks) and count_rows(p) == n + 1

# --- feature consistency: same builder for CSV rows and live flows; fixed column set and order
X, ctx = build_features(pd.read_csv(SAMPLE))
assert list(X.columns) == FEATURE_NAMES and len(FEATURE_NAMES) == 21 and np.isfinite(X.to_numpy()).all() and (X.to_numpy() >= 0).all()
from capture import MonitorEngine, PcapFileProvider
import time
got = []
m = MonitorEngine(PcapFileProvider("fixtures/test_traffic.pcap"), lambda b: got.extend(b), window_seconds=0.05); m.start()
while m.alive: time.sleep(0.05)
Xl, _ = build_features(pd.DataFrame([g.to_cicids_row() for g in got]))
assert list(Xl.columns) == list(X.columns) and Xl.dtypes.equals(X.dtypes)

# --- real CICIDS2017 CSV (if present): header validates, features build, ranges sane
files = sorted(glob.glob("data/MachineLearningCVE/*.csv"))
if files:
    f = sorted(files, key=os.path.getsize)[0]
    info = inspect_csv(f); assert info["valid"] and info["has_label"] and not info["has_ip"], info
    c, rep = next(iter_clean_chunks(f, 20000))
    assert rep["rows_in"] >= rep["rows_out"] and set(c["Label"]) and np.isfinite(build_features(c)[0].to_numpy()).all()
    print("real CICIDS2017 file checked:", os.path.basename(f), rep)
else:
    print("NOTE: no data/MachineLearningCVE files present - real CICIDS check skipped (NOT EXECUTED)")

# --- thresholds & metrics
rng = np.random.default_rng(0)
y = np.r_[np.zeros(9000), np.ones(1000)].astype(int); s = np.r_[rng.normal(0.2, 0.1, 9000), rng.normal(0.7, 0.15, 1000)]
t = threshold_for_fpr(y, s, 0.01); m1 = binary_metrics(y, s, t)
assert m1["false_positive_rate"] <= 0.0101 and 0.8 < m1["recall"] <= 1 and m1["roc_auc"] > 0.95 and m1["pr_auc"] > 0.8
assert m1["confusion_matrix"]["tp"] + m1["confusion_matrix"]["fn"] == 1000 and abs(m1["accuracy"] - (m1["confusion_matrix"]["tp"] + m1["confusion_matrix"]["tn"]) / 10000) < 1e-9
assert best_f1_threshold(y, s, max_fpr=0.02) > 0.2
assert binary_metrics(np.zeros(10, int), np.zeros(10), 0.5)["roc_auc"] is None             # undefined when one class only
lab = np.array(["BENIGN"] * 5 + ["PortScan"] * 40 + ["Heartbleed"] * 2); sc = np.r_[np.zeros(5), np.ones(40), [1, 0]]
r = per_attack_recall(lab, sc, 0.5); assert r["PortScan"]["recall"] == 1 and r["PortScan"]["reliable"] and r["Heartbleed"]["recall"] == 0.5 and not r["Heartbleed"]["reliable"] and "BENIGN" not in r
try: threshold_for_fpr(np.ones(5, int), np.ones(5), 0.01); raise SystemExit("must reject")
except ValueError: pass
assert family_of("DoS Hulk") == "DoS" and family_of("Web Attack - XSS") == "Web Attack" and family_of("BENIGN") == "Benign" and family_of("New-Thing") == "Other Attack"

# --- threshold is tuned on VALIDATION only (static check of the training script) 
src = open("ml/train_supervised.py").read()
assert "threshold_for_fpr(yva_b, sv" in src and "threshold_for_fpr(yte" not in src and "best_f1_threshold(yte" not in src
assert "fit(Xtr, ytr)" in src and "Xte" not in src.split("model.fit(")[1].split("\n")[0]

# --- ModelService with the shipped artifacts
ms = ModelService("ml/artifacts"); st = ms.status(); assert st["isolation_forest"], st
out = ms.score_features(X)
assert len(out) == len(X) and {"anomaly_score", "anomaly_flag"} <= set(out.columns)
if st["supervised"]:
    assert {"attack_score", "attack_flag", "predicted_family"} <= set(out.columns) and out.attack_score.between(0, 1).all()
    lbl = pd.read_csv(SAMPLE)["Label"].to_numpy()
    print("supervised model present: flagged", int(out.attack_flag.sum()), "of", len(out), "synthetic flows (domain-shifted data; informational only)")
else:
    print("NOTE: supervised model not installed - supervised ModelService checks NOT EXECUTED")
print("dataset/ml tests passed")
