# Model Evaluation Report — Threat Hunter

## Evaluation methodology

The project uses `ml/evaluation_suite.py` for reproducible, leakage-aware evaluation:

1. The dataset is split into training, validation and independent test partitions before fitting.
2. Imputation and scaling are fitted only on training rows inside the model pipeline.
3. Supervised estimators are trained on training labels; Isolation Forest is trained on benign training rows only.
4. Decision thresholds are selected using validation labels/scores only.
5. Final metrics and ROC/PR curves are calculated on the held-out test partition.
6. Duplicate overlap, class counts, per-attack sample reliability and reliability warnings are recorded.
7. Imbalance strategies operate on training rows only; validation and test partitions remain untouched.

Threshold selection was optimized to compute confusion-derived metrics across candidate thresholds and calculate ROC/PR metrics only once for the selected threshold. This preserves the validation-only threshold-selection rule while avoiding unnecessary repeated curve computation.

## Application integration added

- `EvaluationDataset` stores owner, original filename, SHA-256, size, row count, feature count and columns.
- `ModelEvaluation` stores model/version/hash, split details, metrics, curves, confusion matrix, threshold method, imbalance strategy, train/evaluation duration, warnings, status and result payload.
- Evaluation uploads are checked against the required flow schema and must contain `Label`.
- Evaluation work is submitted to a single background worker; it does not run inside the normal dashboard request.
- Evaluation history, status, detail, comparison, JSON export and CSV export are exposed through authenticated APIs.
- The React Model Performance page provides upload, history, status polling, detail, metrics, curve/confusion display, feature importance and exports.
- Evaluated model versions are registered as inactive. They are never automatically promoted or used to replace production models.

## Explainability

TreeSHAP is optional and opt-in via `THREAT_HUNTER_ENABLE_SHAP=1`. It is attempted only for compatible RandomForest/ExtraTrees estimators and returns an explicit unavailable/unsupported state otherwise. It stores mean absolute SHAP global importance and a small set of validation-row local examples when available. Contributions are associational explanations, not causal proof. Production-flow explanation records can also expose the existing stored anomaly/attack/rule evidence without fabricating SHAP values.

## Bundled sample caveat

`data/sample_flows_with_ips.csv` is synthetic generator output. Previous evaluation found identical feature rows shared across train/test partitions; the resulting high scores are inflated and are not a research or real-world result. No real CICIDS2017 dataset was supplied for this continuation, so no real CICIDS2017 benchmark is claimed.

## Running an evaluation

Use the Model Performance page to upload a labelled CSV, or run the existing CLI:

```bash
python ml/evaluation_suite.py path/to/flows.csv --quick --time-split
```

For the full model registry, omit `--quick`. Use the time split only when a valid `Timestamp` column is present. Results should always be read together with `limitations`, `overlap_checks`, class counts and per-attack reliability fields.
