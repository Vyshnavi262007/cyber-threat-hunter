# Dataset processing guide

## Supported input
The pipeline accepts CICIDS2017-style CSVs. Required columns are the 22 flow features documented in `README.md` and `ml/features.py`. `Label`, `Source IP`, `Destination IP`, `Source Port`, `Protocol` and `Timestamp` are optional metadata. Header aliases are normalised by `ml/dataset.py`.

## Upload and run
1. Sign in as Analyst or Administrator.
2. Open Dataset Analysis and upload a CSV or register a file already under the configured data directories.
3. Review the validation response and column list.
4. Set chunk size. Leave Max rows blank to process the full file. A non-empty Max rows value limits the first N source records, including invalid records.
5. Start detection. A new ProcessingJob is created for each run; an existing running job prevents a concurrent run for the same dataset.
6. Select the dataset and then a specific processing job from Processing history. Results are job-scoped; older runs remain selectable.

## Row accounting
- `total_source_rows`: source CSV records counted before processing.
- `source_rows_sampled`: source records actually read under the optional source-row cap.
- `valid_rows`: rows with finite required feature values that were scored.
- `invalid_rows`: malformed/invalid feature rows that were excluded.
- `duplicate_rows`: exact repeated parsed rows observed in the input. Duplicates are counted but retained as separate observations.
- `stored_rows`: successfully scored flow records persisted for that job.
- `unaccounted_source_rows`: source records not read because Max rows limited the run.
- `complete_dataset_processed`: true only when the whole source file was read and accounted for.

Malformed CSV structure that pandas cannot parse stops the job with an explicit error rather than silently skipping the file. A failed job remains in history; start a new job to retry. Existing alerts are deduplicated by incident fingerprint and preserve all observing job associations.

## Isolation and history
Dataset Analysis queries `/api/jobs/?dataset=<dataset_id>`. Flow queries use the selected job. Alerts and investigations support both `dataset` and `job` filters. A deduplicated alert retains its original dataset and has `observed_jobs` associations for every job that observed it. An investigation similarly retains all observed workflows. Job JSON export includes alerts, investigations and observed workflows associated with that job, plus flows from that exact job; job CSV export contains the flow rows with dataset/job IDs. Alert CSV export supports the same scope filters.

## Model metrics
Per-job ground-truth metrics are computed only when labels and both classes are present. These are file-level comparisons using the saved threshold; if the file overlaps training data, they are not independent evaluation. Use `ml/artifacts/evaluation_report.json` for the saved holdout evaluation. Anomaly metrics are not supervised-classification metrics. Scores are ranking scores, not calibrated probabilities.

## Full CICIDS2017
The supplied package contains small synthetic sample files, not the complete CICIDS2017 release. Download the dataset from its authorised source and place the CSVs under `data/MachineLearningCVE/`. Process each CSV as a separate dataset. Do not merge results from distinct CSVs unless you intentionally create a combined dataset. Record per-file totals and model limitations; do not infer zero-day performance from anomaly scores alone.
