"""Unified detection pipeline used by dataset jobs, live monitoring and cloud ingestion.

batch DataFrame -> (ML scores already present) -> candidate selection (ML flags + rule hits) -> clustering ->
orchestrator (6 agents) -> alert upsert (deduplicated) -> investigation -> persistence.
"""
import hashlib
import logging
import uuid
from collections import defaultdict
from typing import Dict, List, Optional

import numpy as np
import pandas as pd
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from agents import AgentOrchestrator, AnalysisContext, FlowEvidence
from agents.base import AUTH_PORTS
from ml.features import FEATURE_NAMES
from hunter.models import (AgentFinding, AgentRun, AlertAction, Investigation, NetworkFlow, ThreatAlert, WorkflowRun)
from .common import get_llm, get_model_service, get_ti_service, ts_to_dt

log = logging.getLogger("hunter.pipeline")
ALERT_MIN_RISK = float(__import__("os").environ.get("ALERT_MIN_RISK", "0"))
META_COLS = ["dst_port", "src_ip", "dst_ip", "src_port", "protocol", "start_ts", "label"]
_orch = AgentOrchestrator()


def rule_hits(df: pd.DataFrame) -> Dict[str, List[str]]:
    """Explicit behavioural rules over (possibly historical) flows. Needs src_ip/dst_ip. Returns src_ip -> rule names."""
    hits: Dict[str, List[str]] = defaultdict(list)
    if df.empty or "src_ip" not in df or df["src_ip"].isna().all():
        return hits
    d = df.dropna(subset=["src_ip"]).copy()
    if "total_packets" not in d or "dst_ip" not in d or "dst_port" not in d:       # e.g. cloud records without CICIDS features
        return hits
    d["tiny"] = d["total_packets"].fillna(np.inf) <= 3
    g = d.groupby(["src_ip", "dst_ip"]).agg(ports=("dst_port", "nunique"), tiny=("tiny", "mean"))
    for (s, _), r in g[(g.ports >= 15) & (g.tiny >= 0.6)].iterrows():
        hits[s].append("port_scan")
    c = d[d.dst_port.isin(list(AUTH_PORTS))].groupby(["src_ip", "dst_ip", "dst_port"]).size()
    for (s, _, _), n in c[c >= 20].items():
        hits[s].append("repeated_auth_connections")
    f = d.groupby(["dst_ip", "dst_port"]).agg(n=("tiny", "size"), tiny=("tiny", "mean"))
    for (dip, dport), r in f[(f.n >= 100) & (f.tiny >= 0.6)].iterrows():
        for s in d[(d.dst_ip == dip) & (d.dst_port == dport)].src_ip.unique():
            hits[s].append("flood_like")
    return {k: sorted(set(v)) for k, v in hits.items()}


def _evidence(rows: List[dict], source_type: str) -> List[FlowEvidence]:
    out = []
    for i, r in enumerate(rows):
        ml = {}
        for k in ("anomaly_score", "anomaly_flag", "anomaly_threshold", "attack_score", "attack_flag", "predicted_family",
                  "attack_threshold", "model_name"):
            if k in r and r[k] is not None and not (isinstance(r[k], float) and np.isnan(r[k])):
                ml[k] = r[k]
        feats = {k: float(r[k]) for k in FEATURE_NAMES if k in r and r[k] is not None and not (isinstance(r[k], float) and np.isnan(r[k]))}
        sp = r.get("src_port")
        out.append(FlowEvidence(id=r.get("_id", i), features=feats, dst_port=int(r["dst_port"]), src_ip=r.get("src_ip") or None,
                                dst_ip=r.get("dst_ip") or None, src_port=int(sp) if sp is not None and not pd.isna(sp) else None,
                                protocol=int(r["protocol"]) if r.get("protocol") is not None and not pd.isna(r.get("protocol")) else None,
                                start_ts=r.get("start_ts") if r.get("start_ts") is not None and not pd.isna(r.get("start_ts")) else None,
                                label=r.get("label") if isinstance(r.get("label"), str) else None, ml=ml, source_type=source_type))
    return out


def save_workflow(wf, trigger, scope, job=None, session=None, user=None) -> WorkflowRun:
    """Persist one workflow with all agent runs/findings atomically (no half-written workflow on failure)."""
    with transaction.atomic():
        return _save_workflow(wf, trigger, scope, job, session, user)


def _save_workflow(wf, trigger, scope, job=None, session=None, user=None) -> WorkflowRun:
    from django.utils.dateparse import parse_datetime
    run = WorkflowRun.objects.create(execution_id=wf.execution_id, trigger=trigger, status=wf.status, scope=_jsonable(scope),
                                     started_at=parse_datetime(wf.started_at), finished_at=parse_datetime(wf.finished_at),
                                     job=job, session=session, created_by=user if getattr(user, "pk", None) else None)
    tot = 0.0
    for aid in wf.order:
        r = wf.results[aid]
        tot += r.duration_ms
        ar = AgentRun.objects.create(workflow=run, agent_id=r.agent_id, agent_name=r.name, status=r.status, severity=r.severity,
                                     evidence_strength=r.evidence_strength, summary=r.summary, explanation=r.explanation,
                                     input_summary=r.input_summary, output=_jsonable(r.data), error=r.error, attempts=r.attempts,
                                     started_at=parse_datetime(r.started_at), finished_at=parse_datetime(r.finished_at), duration_ms=r.duration_ms)
        AgentFinding.objects.bulk_create([AgentFinding(agent_run=ar, finding_id=str(f["id"])[:120], title=str(f["title"])[:300],
                                                       detail=f.get("detail", ""), severity=f.get("severity", "info"),
                                                       evidence=_jsonable(f.get("evidence", {}))) for f in r.findings])
    run.duration_ms = round(tot, 2)
    run.save(update_fields=["duration_ms"])
    return run


def _jsonable(o):
    import json
    return json.loads(json.dumps(o, default=lambda x: float(x) if isinstance(x, (np.floating, np.integer)) else str(x)))


def fingerprint(mode, scope_id, src, category):
    return hashlib.sha256(f"{mode}|{scope_id}|{src}|{category}".encode()).hexdigest()[:40]


def upsert_alert(inv_wf, run, *, fp, mode, source, category, src_ip, dst_ip, dst_port, flow_count, first_seen, last_seen,
                 dataset=None, job=None, session=None, analysed_count=None):
    risk = inv_wf.risk
    inv = inv_wf.investigation
    now = timezone.now()
    evidence = _jsonable({"hypotheses": inv["hypotheses"] if inv else [], "analysed_flow_count": analysed_count or flow_count,
                          "agent_summaries": {k: v.summary for k, v in inv_wf.results.items()}, "risk_notes": risk.get("notes", [])})
    with transaction.atomic():
        alert = ThreatAlert.objects.select_for_update().filter(fingerprint=fp).exclude(status__in=["resolved", "false_positive"]).first()
        created = alert is None
        if created:
            alert = ThreatAlert.objects.create(fingerprint=fp, title=(inv or {}).get("title", category)[:300], category=category[:80],
                                               severity=risk["severity"], risk_score=risk["risk_score"], source_ip=src_ip, destination_ip=dst_ip,
                                               destination_port=dst_port, detection_source=source, mode=mode, detected_at=now,
                                               first_seen=first_seen or now, last_seen=last_seen or now, flow_count=flow_count,
                                               evidence=evidence, dataset=dataset, job=job, session=session, workflow=run)
            if job is not None:
                alert.observed_jobs.add(job)
            AlertAction.objects.create(alert=alert, actor="system", action="created", to_status="new",
                                       note=f"Created by agent workflow {run.execution_id}")
        else:
            alert.occurrences += 1
            alert.flow_count += flow_count
            alert.last_seen = last_seen or now
            alert.evidence = {**alert.evidence, **evidence}
            if risk["risk_score"] >= alert.risk_score:
                alert.risk_score, alert.severity, alert.workflow = risk["risk_score"], risk["severity"], run
            # Keep the historical observer relation in addition to the compatibility
            # primary/latest job foreign key.
            if job is not None:
                alert.job = job
                alert.observed_jobs.add(job)
            if dataset is not None:
                alert.dataset = dataset
            if session is not None:
                alert.session = session
            alert.detection_source = source
            alert.save()
            AlertAction.objects.create(alert=alert, actor="system", action="updated", from_status=alert.status,
                                       to_status=alert.status, note=f"Detection updated by workflow {run.execution_id}; {flow_count} additional flow(s) analysed.")
        if inv:
            investigation, _ = Investigation.objects.update_or_create(alert=alert, defaults=dict(
                title=inv["title"][:300], summary=inv["deterministic_summary"], timeline=_jsonable(inv["timeline"]),
                hypotheses=_jsonable(inv["hypotheses"]), evidence=_jsonable(inv["evidence"]), risk=_jsonable(inv["risk"]),
                recommended_actions=_jsonable(inv["recommended_actions"]), llm=_jsonable(inv["llm"]),
                llm_sections=_jsonable(inv.get("llm_sections", {})), workflow=run))
            investigation.observed_workflows.add(run)
    return alert, created


def analyze_frame(df: pd.DataFrame, *, mode: str, source_type: str, trigger: str, scope_id="", dataset=None, job=None,
                  session=None, user=None, history: Optional[pd.DataFrame] = None, max_clusters=20,
                  incident_budget: Optional[list] = None, ml_expected=True, force=False) -> Dict:
    """df columns: FEATURE_NAMES (partial allowed for cloud) + META_COLS + optional ML columns. Returns counters.
    incident_budget: single-element list [remaining] shared across calls (job-wide cap)."""
    stats = {"flows": len(df), "suspicious": 0, "attack_flagged": 0, "anomaly_flagged": 0, "rule_flagged": 0,
             "alerts_created": 0, "alerts_updated": 0, "workflows": 0, "workflow_ids": [], "candidate_idx": [], "rule_idx": [], "clusters_skipped_budget": 0, "high_risk": 0,
             "alert_ids": []}
    if df.empty:
        return stats
    df = df.copy()
    for c in ("attack_flag", "anomaly_flag"):
        if c not in df:
            df[c] = False
        df[c] = df[c].fillna(False).astype(bool)
    stats["attack_flagged"], stats["anomaly_flagged"] = int(df.attack_flag.sum()), int(df.anomaly_flag.sum())
    # rule hits: over history (live) or the batch; only meaningful when IPs exist
    hits = rule_hits(history if history is not None else df)
    df["rule_hit"] = df["src_ip"].map(lambda s: ",".join(hits.get(s, [])) if isinstance(s, str) else "") if "src_ip" in df else ""
    stats["rule_flagged"] = int((df.rule_hit != "").sum())
    fam = df.get("predicted_family", pd.Series("Benign", index=df.index)).fillna("Benign")
    df["_cat"] = np.where(df.attack_flag, fam, np.where(df.rule_hit != "", "RuleMatch", np.where(df.anomaly_flag, "Anomaly", "")))
    cand = df[df["_cat"] != ""]
    stats["suspicious"] = len(cand)
    stats["candidate_idx"] = list(cand.index)
    stats["rule_idx"] = list(df.index[df.rule_hit != ""])
    if cand.empty:
        return stats
    src = cand.get("src_ip", pd.Series(None, index=cand.index)).fillna("unknown") if "src_ip" in cand else pd.Series("unknown", index=cand.index)
    cand = cand.assign(_src=src)
    if "dst_ip" in cand:                       # distributed floods are one incident per TARGET, not one per rotating source
        fl = cand["rule_hit"].str.contains("flood_like") & (cand["_cat"] == "RuleMatch") & cand["dst_ip"].notna()
        cand.loc[fl, "_src"] = "->" + cand.loc[fl, "dst_ip"].astype(str) + ":" + cand.loc[fl, "dst_port"].astype(str)
    clusters = []
    for (s, cat), g in cand.groupby(["_src", "_cat"]):
        score = float(len(g)) * float(np.nanmax(g.get("attack_score", pd.Series([0.2])).fillna(0.2).to_numpy().tolist() + [0.2]))
        clusters.append((score, s, cat, g))
    clusters.sort(key=lambda t: -t[0])
    ms = get_model_service()
    for _, s, cat, g in clusters[:max_clusters]:
        if incident_budget is not None:
            if incident_budget[0] <= 0:
                stats["clusters_skipped_budget"] += 1
                continue
        src_ip = None if (s == "unknown" or s.startswith("->")) else s
        fp = fingerprint(mode, scope_id if mode == "dataset" else "", s, cat)
        existing = ThreatAlert.objects.filter(fingerprint=fp).exclude(status__in=["resolved", "false_positive"]).first()
        n_true = int(len(g))
        first = ts_to_dt(g["start_ts"].min()) if "start_ts" in g and g["start_ts"].notna().any() else None
        last = ts_to_dt(g["start_ts"].max()) if "start_ts" in g and g["start_ts"].notna().any() else None
        top_port = int(g["dst_port"].mode().iloc[0]); top_dst = g["dst_ip"].mode().iloc[0] if "dst_ip" in g and g["dst_ip"].notna().any() else None
        if existing is not None and not force:
            analysed = existing.evidence.get("analysed_flow_count", existing.flow_count)
            if existing.flow_count + n_true < 2 * max(analysed, 1):          # cheap update: no new workflow needed yet
                existing.occurrences += 1; existing.flow_count += n_true
                existing.last_seen = last or timezone.now()
                fields = ["occurrences", "flow_count", "last_seen"]
                if job is not None:
                    existing.job = job; fields.append("job")
                if dataset is not None:
                    existing.dataset = dataset; fields.append("dataset")
                if session is not None:
                    existing.session = session; fields.append("session")
                existing.save(update_fields=fields)
                AlertAction.objects.create(alert=existing, actor="system", action="occurrence_update", from_status=existing.status,
                                           to_status=existing.status, note=f"{n_true} additional matching flow(s) observed; no new agent workflow required.")
                stats["alerts_updated"] += 1
                stats["alert_ids"].append(existing.id)
                continue
        sample = g.sample(min(len(g), settings.MAX_EVIDENCE_FLOWS), random_state=1) if len(g) > settings.MAX_EVIDENCE_FLOWS else g
        rows = sample.to_dict("records")
        window_rows = []
        if src_ip and (history is not None or "src_ip" in df):
            base = history if history is not None else df
            window_rows = base[base.src_ip == src_ip].head(5000).to_dict("records")
        ctx = AnalysisContext(flows=_evidence(rows, source_type), window_flows=_evidence(window_rows, source_type) if window_rows else [],
                              scope={"mode": mode, "source_type": source_type, "cluster": f"{s}/{cat}", "true_flow_count": n_true,
                                     "evidence_sampled": len(sample) < n_true, "rule_hits": sorted({x for h in sample["rule_hit"] for x in h.split(",") if x})},
                              model_service=ms if ml_expected else None, ti=get_ti_service(), llm=get_llm())
        wf = _orch.run(ctx)
        run = save_workflow(wf, trigger, {**ctx.scope, "scope_id": scope_id}, job=job, session=session, user=user)
        stats["workflows"] += 1
        stats["workflow_ids"].append(run.id)
        if incident_budget is not None:
            incident_budget[0] -= 1
        risk = wf.risk
        if risk["risk_score"] < ALERT_MIN_RISK:
            # Workflow and findings remain recorded; configured threshold explains why no alert was raised.
            continue
        ap = wf.results["attack_pattern"].data
        category = ap.get("top_category") if ap.get("hypotheses") else ({"RuleMatch": "Suspicious behaviour (rule match)", "Anomaly": "Anomalous traffic"}.get(cat, f"{cat} (ML-suggested)"))
        has_ml = "attack_score" in g
        source = f"{mode}:" + ("ml+rules" if has_ml and (g.rule_hit != "").any() else "ml" if has_ml else "rules")
        alert, created = upsert_alert(wf, run, fp=fp, mode=mode, source=source, category=category, src_ip=src_ip, dst_ip=top_dst, dst_port=top_port,
                                      flow_count=n_true, first_seen=first, last_seen=last, dataset=dataset, job=job, session=session,
                                      analysed_count=n_true + (existing.flow_count if existing else 0))
        stats["alerts_created" if created else "alerts_updated"] += 1
        stats["alert_ids"].append(alert.id)
        stats["high_risk"] += int(risk["severity"] in ("High", "Critical"))
    return stats


def persist_flows(df: pd.DataFrame, *, mode, dataset=None, job=None, session=None, limit=None) -> int:
    """Store scored flows in bounded DB batches; dataset callers pass every row in the chunk."""
    if df.empty:
        return 0
    if limit:
        df = df.head(limit)
    total = 0
    for offset in range(0, len(df), 1000):
        batch = df.iloc[offset:offset + 1000]
        objs = []
        for r in batch.to_dict("records"):
            def g(k):
                v = r.get(k)
                return None if v is None or (isinstance(v, float) and np.isnan(v)) else v
            feats = {k: float(r[k]) for k in FEATURE_NAMES if k in r and g(k) is not None}
            objs.append(NetworkFlow(mode=mode, dataset=dataset, job=job, session=session, flow_start=ts_to_dt(g("start_ts")),
                                    source_ip=g("src_ip"), destination_ip=g("dst_ip"), source_port=int(g("src_port")) if g("src_port") is not None else None,
                                    destination_port=int(r["dst_port"]), protocol=int(g("protocol")) if g("protocol") is not None else None,
                                    rule_flag=bool(g("rule_flag") or False), features=feats, anomaly_score=g("anomaly_score"), anomaly_flag=bool(g("anomaly_flag") or False),
                                    attack_score=g("attack_score"), attack_flag=bool(g("attack_flag") or False),
                                    predicted_family=str(g("predicted_family") or "") if g("predicted_family") != "Benign" else "Benign",
                                    ground_truth_label=str(g("label") or "")[:60]))
        NetworkFlow.objects.bulk_create(objs, batch_size=1000)
        total += len(objs)
    return total

