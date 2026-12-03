"""Regression tests for the Monday-WorkingHours dataset-job failure (job died after the last chunk with UnboundLocalError).
Framework-free: runnable with `python -m unittest tests.test_job_regression` (no Django needed)."""
import ast
import symtable
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from ml.dataset import count_rows, iter_clean_chunks
from ml.features import REQUIRED_COLUMNS

ROOT = Path(__file__).resolve().parents[1]


def make_csv(path, n, bad_rows=(), chunk_edge_bad=()):
    """CICIDS-style file: required columns + Label; selected 1-based data rows get NaN / inf / text like the real Monday file."""
    rng = np.random.default_rng(1)
    df = pd.DataFrame(rng.random((n, len(REQUIRED_COLUMNS))) * 100, columns=REQUIRED_COLUMNS)
    df["Destination Port"] = rng.integers(1, 65535, n)
    df["Label"] = "BENIGN"
    df[" Label"] = None
    df = df.drop(columns=[" Label"])
    for k, r in enumerate(list(bad_rows) + list(chunk_edge_bad)):
        col = REQUIRED_COLUMNS[k % len(REQUIRED_COLUMNS)]
        df[col] = df[col].astype(object)
        df.loc[r - 1, col] = ["Infinity", "NaN", "", "inf"][k % 4]
    df.to_csv(path, index=False)


class JobScopingRegression(unittest.TestCase):
    def test_run_job_never_uses_a_name_before_a_later_local_import(self):
        """Root cause: `from django.db.models import Q` inside run_job (after Q was already used) made Q local to the whole
        function -> UnboundLocalError in the finalisation step of EVERY job that reached the end."""
        src = (ROOT / "backend/hunter/services/jobs.py").read_text()
        top = symtable.symtable(src, "jobs.py", "exec")
        module_names = {s.get_name() for s in top.get_symbols() if s.is_imported()}
        offenders = []
        for fn in top.get_children():
            if fn.get_type() != "function":
                continue
            for s in fn.get_symbols():
                if s.is_imported() and s.is_local() and s.get_name() in module_names:
                    offenders.append((fn.get_name(), s.get_name()))
        self.assertEqual(offenders, [], f"function-level re-import shadows a module-level import: {offenders}")

    def test_every_module_level_name_used_in_run_job_is_defined(self):
        tree = ast.parse((ROOT / "backend/hunter/services/jobs.py").read_text())
        self.assertIn("Q", {a.asname or a.name for n in tree.body if isinstance(n, ast.ImportFrom) for a in n.names})


class InvalidRowPolicy(unittest.TestCase):
    def test_invalid_rows_are_counted_located_and_reconciled_across_chunk_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.csv"
            n = 2503
            bad = [1, 1000, 1001, 2000, 2503]          # first row, around a 1000-row chunk edge, and the last row
            make_csv(p, n, bad_rows=bad)
            self.assertEqual(count_rows(p), n)
            tot_in = tot_out = tot_bad = 0
            by_col, rows = {}, []
            for chunk, rep in iter_clean_chunks(p, chunksize=1000):
                tot_in += rep["rows_in"]; tot_out += rep["rows_out"]; tot_bad += rep["rows_dropped_invalid"]
                rows += rep["invalid_row_numbers"]
                for c, k in rep["invalid_by_column"].items():
                    by_col[c] = by_col.get(c, 0) + k
                self.assertEqual(rep["rows_in"], rep["rows_out"] + rep["rows_dropped_invalid"])
            self.assertEqual(tot_in, n)                                  # no source row vanishes
            self.assertEqual(tot_bad, len(bad))
            self.assertEqual(tot_out + tot_bad, n)
            self.assertEqual(sorted(rows), bad)                          # exact source row numbers (1-based, header excluded)
            self.assertEqual(sum(by_col.values()), len(bad))

    def test_structurally_malformed_csv_fails_loudly_instead_of_skipping(self):
        from ml.dataset import DatasetError
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.csv"
            make_csv(p, 50)
            with open(p, "a") as f:
                f.write("1,2,3,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra,extra\n")
            with self.assertRaises(DatasetError):
                list(iter_clean_chunks(p, chunksize=20))


if __name__ == "__main__":
    unittest.main()
