"""Agent 2 - Anomaly Detection: interprets unsupervised (Isolation Forest) and supervised model outputs."""
import statistics
from collections import Counter

import numpy as np

from .base import AgentResult, AnalysisContext, BaseAgent, add_finding, clamp, severity_from_strength

EXPLAIN_TOP = 5


class AnomalyDetectionAgent(BaseAgent):
    agent_id = "anomaly_detection"
    name = "Anomaly Detection Agent"
    responsibility = ("Runs/interprets the ML models: unsupervised Isolation Forest anomaly scores (unusual vs. benign "
                      "training traffic) and the supervised attack classifier, and explains which features deviate.")

    def analyze(self, ctx: AnalysisContext, upstream):
        res = AgentResult(self.agent_id, self.name)
        flows = ctx.flows
        if not flows:
            res.status, res.summary = "skipped", "No flows supplied."
            return res
        # If upstream scoring was not done, score now through the shared ModelService (same preprocessing as training).
        missing = [f for f in flows if "anomaly_score" not in f.ml and "attack_score" not in f.ml]
        if missing and ctx.model_service is not None:
            ctx.model_service.annotate(missing)
        scored = [f for f in flows if f.ml]
        if not scored:
            res.status, res.summary = "skipped", "No ML model available or no scores present."
            res.explanation = "Train/provide model artifacts (ml/artifacts) to enable this agent."
            return res

        an = np.array([f.ml.get("anomaly_score", np.nan) for f in scored], dtype=float)
        at = np.array([f.ml.get("attack_score", np.nan) for f in scored], dtype=float)
        an_flag = np.array([bool(f.ml.get("anomaly_flag")) for f in scored])
        at_flag = np.array([bool(f.ml.get("attack_flag")) for f in scored])
        fam = Counter(f.ml.get("predicted_family") for f in scored if f.ml.get("predicted_family") not in (None, "Benign"))
        have_an, have_at = not np.isnan(an).all(), not np.isnan(at).all()
        data = {"unsupervised": {"available": have_an}, "supervised": {"available": have_at}}

        if have_an:
            data["unsupervised"].update({
                "model": "IsolationForest (trained on benign flows only)",
                "flagged_share": round(float(an_flag.mean()), 4), "flagged": int(an_flag.sum()),
                "median_score": round(float(np.nanmedian(an)), 4), "p95_score": round(float(np.nanpercentile(an, 95)), 4),
                "threshold": scored[0].ml.get("anomaly_threshold"),
                "interpretation": "Higher score = statistically more unusual versus benign training traffic. An anomaly is NOT "
                                  "necessarily an attack; rare legitimate traffic is also flagged."})
        if have_at:
            data["supervised"].update({
                "model": scored[0].ml.get("model_name", "supervised classifier"),
                "flagged_share": round(float(at_flag.mean()), 4), "flagged": int(at_flag.sum()),
                "median_attack_score": round(float(np.nanmedian(at)), 4),
                "p90_attack_score": round(float(np.nanpercentile(at, 90)), 4),
                "predicted_families": dict(fam.most_common(5)), "threshold": scored[0].ml.get("attack_threshold"),
                "interpretation": "attack_score = 1 - P(benign) from a tree ensemble: a ranking score, NOT a calibrated "
                                  "probability. The threshold was tuned on validation data for a target false-positive rate."})

        # novelty hint: unusual behaviour that the supervised model (known attacks) considers benign
        novel = int((an_flag & ~at_flag).sum()) if (have_an and have_at) else 0
        agree = int((an_flag & at_flag).sum()) if (have_an and have_at) else 0
        data["agreement"] = {"both_flag": agree, "unsupervised_only": novel,
                             "supervised_only": int((~an_flag & at_flag).sum()) if (have_an and have_at) else 0}

        # feature deviation vs benign reference (median / robust scale from the training set)
        if ctx.model_service is not None and getattr(ctx.model_service, "reference", None):
            ref = ctx.model_service.reference
            devs = []
            for name, (med, scale) in ref.items():
                vals = [f.features.get(name, 0.0) for f in scored]
                z = (statistics.median(vals) - med) / (scale or 1.0)
                devs.append((name, float(statistics.median(vals)), float(med), float(z)))
            devs.sort(key=lambda t: -abs(t[3]))
            data["top_deviating_features"] = [{"feature": n, "cluster_median": round(v, 4), "benign_median": round(m, 4),
                                               "robust_z": round(z, 2)} for n, v, m, z in devs[:EXPLAIN_TOP]]

        # evidence strength from the two model families, kept separate (no probability claim)
        s_sup = clamp(float(np.nanpercentile(at, 90))) if have_at else 0.0
        s_uns = clamp(float(an_flag.mean()) * 1.0) if have_an else 0.0
        strength = clamp(max(s_sup, 0.6 * s_uns) if have_at else 0.6 * s_uns)
        res.evidence_strength, res.severity = round(strength, 3), severity_from_strength(strength)
        data["component_strengths"] = {"supervised": round(s_sup, 3), "unsupervised": round(0.6 * s_uns, 3)}
        if have_at and at_flag.any():
            add_finding(res, "supervised_flag", "Supervised classifier flags flows as not benign",
                        f"{int(at_flag.sum())}/{len(scored)} flows exceed the validation-tuned threshold; most common family: "
                        f"{fam.most_common(1)[0][0] if fam else 'n/a'}.", severity_from_strength(s_sup),
                        {"p90_attack_score": round(s_sup, 3)})
        if have_an and an_flag.any():
            add_finding(res, "unsupervised_flag", "Flows are statistically unusual",
                        f"{int(an_flag.sum())}/{len(scored)} flows score above the Isolation Forest threshold. This indicates "
                        "unusual behaviour, not a confirmed attack.", severity_from_strength(0.6 * s_uns),
                        {"flagged_share": round(float(an_flag.mean()), 3)})
        if novel:
            add_finding(res, "possible_novel_behaviour", "Unusual but not matching known attack classes",
                        f"{novel} flow(s) are anomalous while the supervised model considers them benign: a possible "
                        "previously-unseen behaviour or a rare legitimate pattern. UNCONFIRMED - needs analyst review.",
                        "low", {"flows": novel})
        res.status = "completed_with_findings" if res.findings else "completed"
        res.data = data
        res.summary = (f"{len(scored)} flows scored; supervised flags {int(at_flag.sum()) if have_at else 'n/a'}, "
                       f"anomaly flags {int(an_flag.sum()) if have_an else 'n/a'}.")
        res.explanation = ("Supervised and unsupervised models are reported separately. Neither score is a calibrated "
                           "probability, and an anomaly is not proof of an attack.")
        return res
