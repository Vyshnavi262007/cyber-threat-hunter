"""Convert assembled network flows into the exact 21-feature model input plus flow metadata.

This module is deliberately framework-independent so capture -> feature extraction -> model
inference can be tested without starting Django or a database.
"""
from __future__ import annotations

import pandas as pd

from ml.features import build_features


def flows_to_frame(batch):
    """Return one row per FlowRecord with model features and the metadata needed by alerts."""
    if not batch:
        return pd.DataFrame()

    raw = pd.DataFrame([flow.to_cicids_row() for flow in batch])
    features, _context = build_features(raw)
    frame = features.reset_index(drop=True)
    frame["dst_port"] = [flow.dst_port for flow in batch]
    frame["src_ip"] = [flow.src_ip for flow in batch]
    frame["dst_ip"] = [flow.dst_ip for flow in batch]
    frame["src_port"] = [flow.src_port for flow in batch]
    frame["protocol"] = [flow.protocol for flow in batch]
    frame["start_ts"] = [flow.start_ts for flow in batch]
    frame["label"] = None
    frame["source_type"] = [flow.source_type for flow in batch]
    return frame
