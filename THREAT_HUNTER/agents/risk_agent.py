"""Agent 5 - Risk Assessment: transparent, configurable 0-100 priority score that combines independent evidence.

Method (documented, deterministic):
  contribution_i = MAX_CONTRIB[i] * strength_i              for every evidence source that is available
  combined       = 1 - prod(1 - contribution_i)             (independent-evidence combination: agreement accumulates)
  score          = 100 * combined * impact_multiplier       (clamped to 100)
  cap            : if fewer than MIN_SOURCES_FOR_HIGH independent sources have strength >= SOURCE_PRESENT,
                   the score is capped at SINGLE_SOURCE_CAP so uncorroborated ML output cannot reach High/Critical.
De-duplication: the same behaviour (e.g. "port_scan") seen by both the Traffic and Attack-Pattern agents is credited once
(to the Attack-Pattern agent). External reputation counts only when a provider really answered.
The score is a triage priority, NOT an attack probability, and model confidence is never treated as probability.
"""
import json
import os
from typing import Dict

from .base import (SENSITIVE_PORTS, AgentResult, AnalysisContext, BaseAgent, canonical_indicator, clamp)

DEFAULT_CONFIG = {
    "max_contribution": {"supervised_ml": 0.60, "anomaly_unsupervised": 0.25, "attack_pattern": 0.70,
                         "traffic_behaviour": 0.40, "threat_intel_external": 0.50},
    "source_present_strength": 0.30,
    "min_sources_for_high": 2,
    "single_source_cap": 59.0,
    "impact_multiplier_sensitive_port": 1.10,
    "bands": {"low": 0, "medium": 30, "high": 55, "critical": 75},
}


def load_config(override: Dict = None) -> Dict:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    path = os.environ.get("RISK_CONFIG_PATH", "").strip()
    if path and os.path.isfile(path):
        try:
            _merge(cfg, json.load(open(path, encoding="utf-8")))
        except (OSError, ValueError):
            pass                                     # bad file -> keep defaults (never crash scoring)
    if override:
        _merge(cfg, override)
    return cfg


def _merge(a, b):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            _merge(a[k], v)
        else:
            a[k] = v


def level_for(score, bands):
    out = "Low"
    for name in ("medium", "high", "critical"):
        if score >= bands[name]:
            out = name.title()
    return out


class RiskAssessmentAgent(BaseAgent):
    agent_id = "risk_assessment"
    name = "Risk Assessment Agent"
    responsibility = "Combines ML, pattern, traffic and threat-intel evidence into a transparent 0-100 risk score with severity."

    def analyze(self, ctx: AnalysisContext, upstream: Dict[str, AgentResult]):
        cfg = load_config(ctx.config.get("risk"))
        res = AgentResult(self.agent_id, self.name)
        comps, notes = [], []

        an = upstream.get("anomaly_detection")
        if an and an.status != "failed" and an.status != "skipped":
            cs = an.data.get("component_strengths", {})
            if an.data.get("supervised", {}).get("available"):
                comps.append(("supervised_ml", cs.get("supervised", 0.0), "Supervised classifier attack_score (p90 of flows, ranking score)", "anomaly_detection"))
            if an.data.get("unsupervised", {}).get("available"):
                comps.append(("anomaly_unsupervised", cs.get("unsupervised", 0.0), "Isolation Forest flagged share (unusual, not necessarily hostile)", "anomaly_detection"))
        ap = upstream.get("attack_pattern")
        pattern_canon = set()
        if ap and ap.status not in ("failed", "skipped"):
            for h in ap.data.get("hypotheses", []):
                if h["strength"] > 0:
                    pattern_canon.add(canonical_indicator(h["rule"]))
            comps.append(("attack_pattern", ap.evidence_strength, f"Strongest rule-based hypothesis: {ap.data.get('top_category')}", "attack_pattern"))
        tr = upstream.get("network_traffic")
        if tr and tr.status not in ("failed", "skipped"):
            kept = []
            for ind in tr.data.get("indicators", []):
                c = canonical_indicator(ind["id"])
                if c in pattern_canon or any(c == canonical_indicator(p) for p in pattern_canon):
                    notes.append(f"Traffic indicator '{ind['id']}' not counted separately: same behaviour ('{c}') already credited to Attack Pattern.")
                else:
                    kept.append(ind["strength"])
            comps.append(("traffic_behaviour", max(kept) if kept else 0.0,
                          f"{len(kept)} traffic indicator(s) not already explained by an attack-pattern rule", "network_traffic"))
        ti = upstream.get("threat_intel")
        if ti and ti.data.get("external_status") == "enriched":
            comps.append(("threat_intel_external", ti.evidence_strength, "External reputation from configured provider(s)", "threat_intel"))
        else:
            notes.append("Threat-intelligence component excluded: no external provider verified any indicator (not treated as 'clean' either).")

        if not comps:
            res.status, res.summary = "skipped", "No upstream evidence available to score."
            res.data = {"risk_score": 0.0, "severity": "Low", "contributions": [], "notes": notes}
            return res

        contribs, prod = [], 1.0
        for key, s, desc, src in comps:
            c = cfg["max_contribution"].get(key, 0.3) * clamp(s)
            prod *= (1 - c)
            contribs.append({"component": key, "strength": round(float(s), 3), "max_contribution": cfg["max_contribution"].get(key),
                             "points": round(c * 100, 1), "evidence_source": src, "description": desc})
        combined = 1 - prod
        ports = {f.dst_port for f in ctx.flows}
        mult = cfg["impact_multiplier_sensitive_port"] if ports & SENSITIVE_PORTS else 1.0
        score = min(100.0, 100.0 * combined * mult)
        present = sum(1 for _k, s, _d, _s in comps if s >= cfg["source_present_strength"])
        capped = False
        if present < cfg["min_sources_for_high"] and score > cfg["single_source_cap"]:
            score, capped = cfg["single_source_cap"], True
        if present < cfg["min_sources_for_high"]:
            notes.append(f"Only {present} independent evidence source(s) at strength >= {cfg['source_present_strength']}: "
                         f"score cannot exceed {cfg['single_source_cap']} until corroborated.")
        sev = level_for(score, cfg["bands"])
        res.evidence_strength, res.severity = round(score / 100, 3), {"Low": "low", "Medium": "medium", "High": "high", "Critical": "critical"}[sev]
        res.data = {"risk_score": round(score, 1), "severity": sev, "contributions": contribs, "independent_sources_present": present,
                    "impact_multiplier": mult, "capped_for_single_source": capped, "notes": notes, "config": cfg,
                    "evidence_sources": sorted({c["evidence_source"] for c in contribs}),
                    "interpretation": "Priority score for analyst triage. Not a probability that an attack occurred."}
        res.status = "completed"
        top = sorted(contribs, key=lambda c: -c["points"])[:3]
        res.summary = f"Risk {round(score, 1)}/100 ({sev})."
        res.explanation = ("Score = independent-evidence combination of: " + "; ".join(f"{c['component']} ({c['points']} pts)" for c in top)
                           + (f"; x{mult} for a sensitive target port" if mult != 1 else "") + (". Capped: uncorroborated." if capped else "."))
        return res
