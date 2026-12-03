# Evaluation results (measured; `ml/artifacts/evaluation_report.json`)
Held-out test block, 499,646 flows, same rows for every model. Threshold from validation only (target FPR 1 %).

| Model | Recall | Precision | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|
| Isolation Forest, original artifact (**before**) | 4.03 % | 72.14 % | 7.63 % | 0.32 % | 0.906 | 0.624 |
| Isolation Forest, refit benign-only, validation threshold | 26.37 % | 89.25 % | 40.71 % | 0.65 % | 0.926 | 0.689 |
| Random Forest | 97.57 % | 94.30 % | 95.90 % | 1.21 % | 0.996 | 0.992 |
| Extra Trees | 78.73 % | 93.25 % | 85.38 % | 1.17 % | 0.971 | 0.911 |
| **HistGradientBoosting (selected, after)** | **98.79 %** | **95.00 %** | **96.86 %** | **1.07 %** | **0.999** | **0.995** |

Per-attack recall (selected model): DDoS 99.8 %, DoS Hulk 98.4 %, DoS GoldenEye 100 %, slowloris 99.4 %, Slowhttptest 99.6 %, PortScan 99.9 %, FTP-Patator 99.1 %, SSH-Patator 99.5 %, Web-Attack Brute Force 100 %, XSS 96.9 %; **Bot 0.0 % (390 flows)**; unreliable (n<30): Heartbleed 3, SQL injection 5, Infiltration 8.
**Unseen-attack check** (family removed from training; supervised recall / Isolation Forest recall): DoS 21 % / 52 % · DDoS 55 % / 9 % · PortScan 1.6 % / 0 % · Brute Force 0.5 % / 0 % · Web Attack 11 % / 0 %. Conclusion: **no zero-day capability is demonstrated**; both model families mostly miss unseen attack types in this test.
Why the "after" numbers are high: CICIDS2017 attacks are very separable and burst-structured; the blocked split reduces but does not remove near-duplicate leakage. Treat them as an upper bound.
Other measured facts: a real 170,231-flow CICIDS file (Thursday web attacks) processed in 8 s with 9 alerts, 126 agent runs, 0 failures (recall 99.8 %, FPR 1.19 %, precision 52 % because attacks are 1.3 % of that file; the model trained on this data, so optimistic). The supervised model flagged 0/750 flows of the synthetic generator (domain shift).
