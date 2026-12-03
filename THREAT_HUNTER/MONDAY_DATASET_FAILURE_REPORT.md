# Monday-WorkingHours dataset failure — diagnosis and fix

## Evidence (screenshot + code)
- Job FAILED at "529,481 / 529,918 rows". `rows_processed` counts rows that passed cleaning, so 529,918 − 529,481 = **437 = rows dropped as invalid**
  (non-finite values; real CICIDS Monday files contain `Infinity`/`NaN` in rate columns). The progress bar being full means **every chunk was read, scored and stored**; nothing stopped at a row or chunk boundary.
- The job therefore failed **after the loop, in the finalisation step**, not while parsing.

## Root cause (reproduced by execution of the same Python scoping construct; not by running Django)
`backend/hunter/services/jobs.py::run_job` used `Q(...)` at line ~136 (`summary["suspicious_flows"]`) and later executed
`from django.db.models import Q` inside the same function (line ~155). Python then treats `Q` as a **local variable of the whole function**, so the first use raised
`UnboundLocalError: cannot access local variable 'Q'`. The generic handler turned that into `"Unexpected error (UnboundLocalError); see backend log."`,
status FAILED. Any dataset that reaches finalisation hits it (small files too), which is why the failure is at the very end and deterministic.
Confirmed: a symtable check flags `('run_job','Q')` in the ORIGINAL file from your ZIP and nothing in the fixed file. Not a CSV, encoding, memory or model problem (CSV streaming verified below).
Caveat: I could not read your ProcessingJob.error / backend log (no screenshot of it, no Django here). Expected text if I am right: `Unexpected error (UnboundLocalError)`. If yours differs, send it.

## Fix (`backend/hunter/services/jobs.py`, `ml/dataset.py`)
1. Removed the shadowing local import (root cause).
2. Auditable malformed-record policy (`summary.invalid_row_policy`): invalid rows are not stored and not silently ignored — counted (`invalid_rows`), per column (`invalid_by_column`),
   first 200 source row numbers listed (`invalid_row_numbers_sample`, 1-based, header excluded), and `source_rows_reconciled` asserts valid + invalid = source rows. Structurally malformed CSV still stops the job as FAILED.
3. Failure messages now include the exception type and message; the log records stage and rows processed. Failed jobs are never marked completed; scored rows of a failed job are kept.
4. Retry safety: after a later job for the same full dataset COMPLETES, flows of earlier failed/cancelled jobs of that dataset are removed as superseded
   (count in `summary.superseded_partial_flows_removed`). Alerts were already de-duplicated by fingerprint.
Your existing failed Monday job cannot be repaired in place: just press **Run detection** again on the fixed code.

## Verification actually executed
| Check | Result |
|---|---|
| `python -m unittest tests.test_job_regression` (4 tests: scoping guard, invalid-row accounting across chunk edges, malformed-structure failure) | 4 passed |
| Same scoping check on ORIGINAL jobs.py | flags `run_job / Q` (detects the bug) |
| Synthetic Monday-like file: 529,918 rows, 209 MB, 440 invalid rows, 50,000-row chunks — real `count_rows`, `iter_clean_chunks`, `build_features` | 11 chunks, 529,478 valid + 440 invalid = 529,918, row numbers exact, ~4 s, peak RSS ~600 MB (incl. generator) |
| Undefined-name scan of views/pipeline/jobs/monitoring/cloud | none |
| Full job (model scoring + DB + six agents) on the large file | **NOT RUN** (no Django, no trained model artifacts in this sandbox) |
| `DatasetJobFinalisationRegressionTests` (3 Django tests) and the 11 workflow tests | written, **NOT RUN** |
Representative-data caveat: the file above is synthetic, not your real Monday CSV.

## Windows verification
```
cd backend
python manage.py test hunter.tests.DatasetJobFinalisationRegressionTests hunter.tests.AgentWorkflowRegressionTests
cd ..
python -m unittest tests.test_job_regression
```
Then Dataset Analysis -> Monday -> Run detection; expect `completed`, and in Results: invalid rows 437 with row numbers.
