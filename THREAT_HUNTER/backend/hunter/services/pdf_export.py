"""Pure PDF renderer for stored model-evaluation results.

This module deliberately accepts a model-like object and has no Django dependency,
so PDF layout can be regression-tested even when the Django runtime is unavailable.
"""
from io import BytesIO
from xml.sax.saxutils import escape


def render_evaluation_pdf(evaluation):
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether
    except ImportError as exc:
        raise RuntimeError("PDF export requires reportlab>=4.0,<5.") from exc

    result = evaluation.result or {}
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=15*mm, leftMargin=15*mm,
                            topMargin=14*mm, bottomMargin=14*mm)
    styles = getSampleStyleSheet()
    body = styles["BodyText"]

    def safe(value):
        return escape(str(value if value not in (None, "") else "Unavailable"))

    story = [
        Paragraph("Threat Hunter — Model Evaluation Report", styles["Title"]),
        Spacer(1, 3*mm),
        Paragraph(f"Evaluation #{evaluation.pk} · Status: {safe(evaluation.status)}", styles["Heading2"]),
        Paragraph(f"Dataset: {safe(evaluation.dataset.name)}", body),
        Paragraph(f"Rows: {safe(evaluation.dataset.row_count)} · Features: {safe(evaluation.dataset.feature_count)} · "
                  f"SHA-256: {safe(evaluation.dataset.sha256)}", body),
        Paragraph(f"Created: {safe(evaluation.created_at)} · Finished: {safe(evaluation.finished_at)}", body),
        Paragraph(f"Selected model: {safe(evaluation.model_name)} · Model version: "
                  f"{safe(evaluation.model_version.version if evaluation.model_version_id and evaluation.model_version else evaluation.model_version_label)}", body),
        Paragraph(f"Threshold strategy: {safe(evaluation.threshold_method)} · Imbalance strategy: {safe(evaluation.imbalance_strategy)}", body),
        Spacer(1, 4*mm),
    ]

    metrics = [["Model", "Partition", "Metric", "Value"]]
    for model_name, record in (result.get("models") or {}).items():
        for partition in ("train", "validation", "test"):
            for metric, value in (record.get(partition) or {}).items():
                if isinstance(value, (int, float)) or value is None:
                    metrics.append([safe(model_name), partition, safe(metric), "Unavailable" if value is None else f"{value:.6g}"])
    if len(metrics) == 1:
        metrics.append(["—", "—", "No metric results available", "—"])
    story.append(Paragraph("Model metrics", styles["Heading2"]))
    metric_table = Table(metrics, repeatRows=1, colWidths=[38*mm, 24*mm, 70*mm, 30*mm])
    metric_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#18324b")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#b8c4ce")),
        ("VALIGN", (0,0), (-1,-1), "TOP"), ("FONTSIZE", (0,0), (-1,-1), 7),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f2f6f9")]),
        ("LEFTPADDING", (0,0), (-1,-1), 4), ("RIGHTPADDING", (0,0), (-1,-1), 4),
    ]))
    story.append(metric_table)

    confusion = evaluation.confusion_matrix or (evaluation.metrics or {}).get("confusion_matrix") or {}
    story += [Spacer(1, 4*mm), Paragraph("Selected model — held-out test confusion matrix", styles["Heading2"])]
    story.append(Table([
        ["", "Predicted attack", "Predicted benign"],
        ["Actual attack", safe(confusion.get("tp")), safe(confusion.get("fn"))],
        ["Actual benign", safe(confusion.get("fp")), safe(confusion.get("tn"))],
    ], colWidths=[45*mm, 55*mm, 55*mm], style=TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#e8eef4")),
        ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#b8c4ce")),
        ("FONTSIZE", (0,0), (-1,-1), 8), ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
    ])))

    curves = evaluation.curves or {}
    story += [Spacer(1, 4*mm), Paragraph("ROC / precision-recall information", styles["Heading2"])]
    curve_rows = [["Curve", "Points", "AUC"]]
    for key, label in (("roc", "ROC"), ("pr", "Precision-recall")):
        curve = curves.get(key) or {}
        x_key = "fpr" if key == "roc" else "recall"
        y_key = "tpr" if key == "roc" else "precision"
        points = min(len(curve.get(x_key) or []), len(curve.get(y_key) or []))
        auc = (evaluation.metrics or {}).get("roc_auc" if key == "roc" else "pr_auc")
        curve_rows.append([label, str(points) if points else "Unavailable", "Unavailable" if auc is None else f"{auc:.6g}"])
    story.append(Table(curve_rows, colWidths=[55*mm, 45*mm, 45*mm], style=TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#e8eef4")),
        ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#b8c4ce")),
        ("FONTSIZE", (0,0), (-1,-1), 8),
    ])))

    warnings = evaluation.reliability_warnings or result.get("limitations") or []
    story += [Spacer(1, 4*mm), Paragraph("Reliability warnings and limitations", styles["Heading2"])]
    if warnings:
        for warning in warnings:
            story.append(Paragraph("• " + safe(warning), body))
    else:
        story.append(Paragraph("No reliability warnings were recorded in this evaluation result.", body))

    story += [Spacer(1, 4*mm), Paragraph(
        "Metrics are reproduced from the stored evaluation result. ROC/PR point counts are shown only when curve arrays "
        "were saved. This report does not establish real-world generalization unless the evaluation dataset is independent "
        "and representative. Synthetic sample data is not a benchmark.", styles["Italic"])]
    doc.build(story)
    return output.getvalue()
