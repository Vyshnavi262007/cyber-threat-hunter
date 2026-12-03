"""Dataset validation and chunked reading for CICIDS2017-style CSV files (framework-free, no network needed)."""
import io
import csv
import sqlite3
import tempfile
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

import numpy as np
import pandas as pd

from ml.features import REQUIRED_COLUMNS

ALIASES = {"Packet Length Mean": "Average Packet Size", "Dst Port": "Destination Port", "Src IP": "Source IP",
           "Dst IP": "Destination IP", "Src Port": "Source Port", "Tot Fwd Pkts": "Total Fwd Packets",
           "Tot Bwd Pkts": "Total Backward Packets", "Flow Byts/s": "Flow Bytes/s", "Flow Pkts/s": "Flow Packets/s",
           "TotLen Fwd Pkts": "Total Length of Fwd Packets", "TotLen Bwd Pkts": "Total Length of Bwd Packets",
           "Pkt Len Std": "Packet Length Std", "Init Fwd Win Byts": "Init_Win_bytes_forward",
           "Init Bwd Win Byts": "Init_Win_bytes_backward", "SYN Flag Cnt": "SYN Flag Count",
           "RST Flag Cnt": "RST Flag Count", "FIN Flag Cnt": "FIN Flag Count", "PSH Flag Cnt": "PSH Flag Count",
           "ACK Flag Cnt": "ACK Flag Count"}
OPTIONAL_META = ["Source IP", "Destination IP", "Source Port", "Protocol", "Timestamp", "Label"]
MAX_COLUMNS = 200


class DatasetError(ValueError):
    pass


def normalise_columns(cols) -> List[str]:
    """Strip names and apply aliases, but never when the canonical column already exists (real CICIDS2017 files
    contain both 'Packet Length Mean' and 'Average Packet Size')."""
    stripped = [str(c).strip() for c in cols]
    present = set(stripped)
    return [ALIASES[c] if (c in ALIASES and ALIASES[c] not in present) else c for c in stripped]


def inspect_csv(path, max_bytes=None) -> Dict:
    """Validate type/size/columns cheaply (reads only the header and a few rows)."""
    p = Path(path)
    if p.suffix.lower() != ".csv":
        raise DatasetError("Only .csv files are supported.")
    if not p.is_file():
        raise DatasetError("File not found.")
    size = p.stat().st_size
    if size == 0:
        raise DatasetError("File is empty.")
    if max_bytes and size > max_bytes:
        raise DatasetError(f"File is {size/1e6:.0f} MB; the limit is {max_bytes/1e6:.0f} MB.")
    try:
        head = pd.read_csv(p, nrows=5, low_memory=False)
    except UnicodeDecodeError:
        head = pd.read_csv(p, nrows=5, low_memory=False, encoding="latin-1")
    except (pd.errors.ParserError, pd.errors.EmptyDataError) as e:
        raise DatasetError(f"Not a valid CSV: {e}")
    if head.shape[1] > MAX_COLUMNS:
        raise DatasetError("Too many columns for a flow dataset.")
    cols = normalise_columns(head.columns)
    if len(set(cols)) != len(cols):
        raise DatasetError("Duplicate column names after normalisation.")
    missing = [c for c in REQUIRED_COLUMNS if c not in cols]
    return {"size_bytes": size, "columns": cols, "missing_required": missing,
            "has_label": "Label" in cols, "has_ip": "Source IP" in cols and "Destination IP" in cols,
            "has_protocol": "Protocol" in cols, "valid": not missing, "sample_rows": len(head)}


def count_rows(path) -> int:
    """Count CSV records (not physical newline bytes), streaming without loading the file into memory."""
    p = Path(path)
    try:
        with p.open("r", encoding="utf-8-sig", newline="") as f:
            return max(0, sum(1 for _ in csv.reader(f, strict=True)) - 1)
    except UnicodeDecodeError:
        with p.open("r", encoding="latin-1", newline="") as f:
            return max(0, sum(1 for _ in csv.reader(f, strict=True)) - 1)
    except csv.Error as e:
        raise DatasetError(f"Malformed CSV structure while counting rows: {e}") from e


def iter_clean_chunks(path, chunksize=50_000, max_rows=None) -> Iterator[Tuple[pd.DataFrame, Dict]]:
    """Yield cleaned chunks and source-row accounting.

    ``max_rows`` caps SOURCE records (including invalid records), not successfully
    parsed rows. Duplicate rows are counted using a disk-backed hash index but are
    retained as observations; no source record is silently discarded as a duplicate.
    """
    info = inspect_csv(path)
    if info["missing_required"]:
        raise DatasetError(f"Missing required columns: {info['missing_required']}")
    if max_rows is not None and int(max_rows) < 1:
        raise DatasetError("max_rows must be a positive integer")
    enc = "utf-8-sig"
    try:
        with open(path, encoding="utf-8-sig") as f:
            f.read(1 << 16)
    except UnicodeDecodeError:
        enc = "latin-1"
    # SQLite keeps the duplicate index on disk so memory remains bounded for large CSVs.
    with tempfile.TemporaryDirectory(prefix="threat-hunter-dedupe-") as td:
        db = sqlite3.connect(str(Path(td) / "seen.sqlite3"))
        db.execute("CREATE TABLE seen (row_hash TEXT PRIMARY KEY)")
        try:
            reader = pd.read_csv(path, chunksize=chunksize, nrows=max_rows, low_memory=False,
                                 encoding=enc, on_bad_lines="error", skip_blank_lines=False)
            offset = 0                                   # source data rows consumed before this chunk (header excluded)
            for chunk in reader:
                chunk.columns = normalise_columns(chunk.columns)
                rows_in = len(chunk)
                chunk_offset, offset = offset, offset + rows_in
                # Hash original parsed records before validation; exact duplicates are counted,
                # but deliberately preserved in the returned frame and downstream flow store.
                hashes = pd.util.hash_pandas_object(chunk, index=False).astype("uint64")
                before = db.total_changes
                db.executemany("INSERT OR IGNORE INTO seen(row_hash) VALUES (?)",
                               ((f"{int(v):016x}",) for v in hashes.to_numpy()))
                duplicate_count = rows_in - (db.total_changes - before)
                db.commit()
                for c in REQUIRED_COLUMNS:
                    chunk[c] = pd.to_numeric(chunk[c], errors="coerce")
                vals = chunk[REQUIRED_COLUMNS].to_numpy(dtype="float64")
                finite = np.isfinite(vals)
                bad = ~finite.all(axis=1)
                invalid_by_column = {c: int((~finite[:, i]).sum()) for i, c in enumerate(REQUIRED_COLUMNS) if (~finite[:, i]).any()}
                invalid_rows = (np.flatnonzero(bad) + chunk_offset + 1).tolist()[:200]
                chunk = chunk.loc[~bad].reset_index(drop=True)
                if "Label" in chunk.columns:
                    chunk["Label"] = chunk["Label"].astype(str).str.strip().str.replace("\ufffd", "-", regex=False)
                for c in REQUIRED_COLUMNS:
                    chunk[c] = chunk[c].astype("float64")
                yield chunk, {"rows_in": rows_in, "rows_dropped_invalid": int(bad.sum()),
                              "rows_duplicate": int(duplicate_count), "rows_out": len(chunk),
                              "invalid_by_column": invalid_by_column, "invalid_row_numbers": invalid_rows}
        except pd.errors.ParserError as e:
            raise DatasetError(f"Malformed CSV row encountered; processing stopped rather than silently skipping records: {e}") from e
        finally:
            db.close()

