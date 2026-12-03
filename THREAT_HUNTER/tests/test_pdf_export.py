"""Standalone regression test for the evaluation PDF renderer (no Django required)."""
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from hunter.services.pdf_export import render_evaluation_pdf


def main():
    dataset = SimpleNamespace(name="independent-test.csv", row_count=1200, feature_count=22, sha256="a" * 64)
    evaluation = SimpleNamespace(
        pk=42, status="completed", dataset=dataset, created_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc), model_name="RandomForest", model_version_id=None,
        model_version=None, model_version_label="rf-v2", threshold_method="target_fpr",
        imbalance_strategy="train-only comparison",
        result={"models": {"RandomForest": {
            "train": {"precision": .91, "recall": .94},
            "validation": {"precision": .88, "recall": .92},
            "test": {"precision": .86, "recall": .90, "f1_score": .88},
        }}},
        metrics={"roc_auc": .97, "pr_auc": .89},
        confusion_matrix={"tp": 90, "fn": 10, "fp": 15, "tn": 1085},
        curves={"roc": {"fpr": [0, .1, 1], "tpr": [0, .9, 1]},
                "pr": {"recall": [0, .5, 1], "precision": [1, .9, .7]}},
        reliability_warnings=["Test set has limited unseen attack-family coverage."],
    )
    payload = render_evaluation_pdf(evaluation)
    assert payload.startswith(b"%PDF-"), "not a PDF file"
    assert b"%%EOF" in payload[-2048:], "PDF EOF marker missing"
    assert len(payload) > 1500, "unexpectedly small PDF"
    print(f"PASS: generated valid PDF bytes ({len(payload)} bytes), evaluation #{evaluation.pk}")


if __name__ == "__main__":
    main()
