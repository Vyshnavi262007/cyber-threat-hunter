"""Source-row cap and duplicate accounting regression tests for the chunk reader."""
import tempfile, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd
from ml.dataset import iter_clean_chunks, count_rows
from ml.features import REQUIRED_COLUMNS


def test_source_row_cap_counts_invalid_rows_and_preserves_duplicates():
    rows = []
    for i in range(6):
        row = {c: 1 for c in REQUIRED_COLUMNS}
        row["Destination Port"] = 443
        row["Flow Duration"] = i if i != 1 else float("inf")
        rows.append(row)
    rows.append(rows[0].copy())  # exact duplicate, intentionally preserved
    frame = pd.DataFrame(rows)
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "flows.csv"
        frame.to_csv(path, index=False)
        assert count_rows(path) == 7
        chunks = list(iter_clean_chunks(path, chunksize=2, max_rows=4))
        assert sum(r["rows_in"] for _, r in chunks) == 4  # source rows, not valid rows
        assert sum(r["rows_dropped_invalid"] for _, r in chunks) == 1
        assert sum(r["rows_duplicate"] for _, r in chunks) == 0
        all_chunks = list(iter_clean_chunks(path, chunksize=2))
        assert sum(r["rows_duplicate"] for _, r in all_chunks) == 1
        assert sum(len(c) for c, _ in all_chunks) == 6  # duplicate remains an observation


if __name__ == "__main__":
    test_source_row_cap_counts_invalid_rows_and_preserves_duplicates()
    print("source-cap and duplicate-accounting tests passed")
