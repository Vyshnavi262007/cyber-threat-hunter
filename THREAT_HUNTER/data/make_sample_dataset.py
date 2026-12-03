"""Generate data/sample_flows_with_ips.csv: a SMALL synthetic labelled dataset (documentation IP ranges) built by the same
flow assembler used for live capture. Labels come from the generator (not from a model). NOT real traffic.
Run: python data/make_sample_dataset.py"""
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from capture import MonitorEngine, SyntheticProvider          # noqa: E402
import time                                                    # noqa: E402


def label_for(f):
    if f.src_ip == "203.0.113.50":
        return "PortScan"
    if f.src_ip.startswith("198.51.100."):
        return "DoS Hulk"
    if f.src_ip == "203.0.113.77":
        return "SSH-Patator"
    return "BENIGN"


def main(out=ROOT / "data" / "sample_flows_with_ips.csv"):
    got = []
    m = MonitorEngine(SyntheticProvider("mixed", 120, seed=11, realtime=False), lambda b: got.extend(b), window_seconds=0.05)
    m.start()
    while m.alive:
        time.sleep(0.05)
    rows = []
    for f in got:
        r = f.to_cicids_row()
        rows.append({"Source IP": f.src_ip, "Destination IP": f.dst_ip, "Source Port": f.src_port, "Protocol": f.protocol,
                     "Timestamp": pd.to_datetime(f.start_ts, unit="s", utc=True).strftime("%Y-%m-%d %H:%M:%S"), **r, "Label": label_for(f)})
    df = pd.DataFrame(rows)
    df.to_csv(out, index=False)
    print(f"wrote {out}: {len(df)} flows", df.Label.value_counts().to_dict())


if __name__ == "__main__":
    main()
