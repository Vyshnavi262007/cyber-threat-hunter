"""Builds the read-only APPLICATION DATA block that Gemini receives, per dashboard module.

Only aggregates and analyst-relevant fields of THIS application's own records are included. Never included: passwords, tokens,
API keys, auth tables, raw uploaded files, cloud credentials, audit log. Every text field is passed through redact_secrets.
A builder never invents data: when nothing exists it says so ("available": False) so Gemini can tell the user.
"""
import json
import logging

from django.db.models import Count

from agents.gemini_client import redact_secrets
from hunter import models as M
from .common import get_llm, get_model_service

log = logging.getLogger("hunter.gemini_context")

MODULES = ("overview", "dataset", "realtime", "agents", "alerts", "investigations", "cloud", "model", "settings", "general")
MODULE_LABELS = {"overview": "Overview", "dataset": "Dataset Analysis", "realtime": "Real-Time Monitoring", "agents": "AI Agents",
                 "alerts": "Alerts", "investigations": "Investigations", "cloud": "Hybrid Cloud", "model": "Model Performance",
                 "settings": "Settings", "general": "General"}
MAX_CONTEXT_CHARS = 14000
OPEN = ["new", "acknowledged", "investigating"]
JOB_SUMMARY_KEYS = ("valid_rows", "invalid_rows", "total_source_rows", "stored_rows", "suspicious_flows", "attack_flagged", "anomaly_flagged",
                    "rule_flagged", "alerts_total", "alerts_by_severity", "findings_by_severity", "families", "ground_truth_categories",
                    "ground_truth_metrics", "metrics_note", "false_positives_on_benign", "invalid_by_column", "source_rows_reconciled",
                    "complete_dataset_processed", "duplicate_rows", "workflows", "high_risk", "max_rows_limit_applied")


def _t(v, n=400):
    return redact_secrets(str(v))[:n] if v not in (None, "") else v


def _iso(d):
    return d.isoformat() if d else None


def _int(params, key):
    try:
        return int(params[key]) if params.get(key) not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _job_json(j):
    s = j.summary or {}
    return {"job_id": j.id, "dataset_id": j.dataset_id, "dataset": j.dataset.name, "status": j.status, "stage": j.stage, "progress": round(j.progress, 3),
            "rows_total": j.rows_total, "rows_processed": j.rows_processed, "error": _t(j.error), "finished_at": _iso(j.finished_at),
            "summary": {k: s[k] for k in JOB_SUMMARY_KEYS if k in s}}


def _alert_brief(a):
    return {"alert_id": a.id, "title": _t(a.title, 200), "category": a.category, "severity": a.severity, "risk_score": a.risk_score, "status": a.status,
            "source_ip": a.source_ip, "destination_ip": a.destination_ip, "destination_port": a.destination_port, "flow_count": a.flow_count,
            "occurrences": a.occurrences, "detection_source": a.detection_source, "first_seen": _iso(a.first_seen), "last_seen": _iso(a.last_seen)}


def _agent_json(a):
    out = a.output or {}
    d = {"agent": a.agent_name, "agent_id": a.agent_id, "status": a.status, "severity": a.severity, "evidence_strength": a.evidence_strength,
         "summary": _t(a.summary, 600), "error": _t(a.error),
         "findings": [{"title": _t(f.title, 200), "severity": f.severity, "detail": _t(f.detail, 400)} for f in list(a.findings.all())[:8]]}
    if a.agent_id == "risk_assessment":
        d["risk"] = {k: out.get(k) for k in ("risk_score", "severity", "notes") if k in out}
    return d


def _workflow_json(w):
    return {"workflow_id": w.id, "status": w.status, "trigger": w.trigger, "job_id": w.job_id, "session_id": w.session_id, "duration_ms": w.duration_ms,
            "started_at": _iso(w.started_at), "agents": [_agent_json(a) for a in w.agent_runs.prefetch_related("findings")]}


# ---------------------------------------------------------------- per-module builders
def _overview(p):
    alerts = M.ThreatAlert.objects
    open_alerts = alerts.filter(status__in=OPEN)
    last = M.ProcessingJob.objects.select_related("dataset").filter(status="completed").first()
    sess = M.MonitoringSession.objects.first()
    return {"alerts_total": alerts.count(), "open_alerts": open_alerts.count(),
            "open_alerts_by_severity": {r["severity"]: r["n"] for r in open_alerts.values("severity").annotate(n=Count("id"))},
            "alerts_by_status": {r["status"]: r["n"] for r in alerts.values("status").annotate(n=Count("id"))},
            "datasets": M.Dataset.objects.count(), "jobs_by_status": {r["status"]: r["n"] for r in M.ProcessingJob.objects.values("status").annotate(n=Count("id"))},
            "latest_completed_job": _job_json(last) if last else None,
            "latest_monitoring_session": {"id": sess.id, "status": sess.status, "source_type": sess.source_type, "started_at": _iso(sess.started_at)} if sess else None,
            "workflows_total": M.WorkflowRun.objects.count(), "recent_workflows": [{"id": w.id, "status": w.status, "trigger": w.trigger} for w in M.WorkflowRun.objects.all()[:5]],
            "top_open_alerts": [_alert_brief(a) for a in open_alerts.order_by("-risk_score")[:5]],
            "trend_note": "No time-series is supplied; only the counts above. Do not describe trends that are not in this data."}


def _dataset(p):
    jid = _int(p, "job_id")
    jobs = M.ProcessingJob.objects.select_related("dataset")
    chosen = jobs.filter(pk=jid) if jid else jobs[:3]
    return {"datasets": [{"id": d.id, "name": d.name, "rows": d.row_count, "status": d.status, "has_label": d.has_label, "has_ip": d.has_ip}
                         for d in M.Dataset.objects.all()[:8]],
            "jobs": [_job_json(j) for j in chosen],
            "note": "false positives / false negatives are only computable when the file has labels (ground_truth_metrics present)."}


def _realtime(p):
    sid = _int(p, "session_id")
    sessions = M.MonitoringSession.objects.filter(pk=sid) if sid else M.MonitoringSession.objects.all()[:3]
    out = []
    for s in sessions:
        flows = M.NetworkFlow.objects.filter(session=s)
        flagged = flows.filter(attack_flag=True) | flows.filter(anomaly_flag=True) | flows.filter(rule_flag=True)
        out.append({"session_id": s.id, "status": s.status, "source_type": s.source_type, "interface": _t(s.interface, 100), "started_at": _iso(s.started_at),
                    "stopped_at": _iso(s.stopped_at), "error": _t(s.error), "hint": _t(s.error_hint),
                    "stats": {k: v for k, v in (s.stats or {}).items() if isinstance(v, (int, float, str, bool)) or v is None},
                    "stored_flows": flows.count(), "flagged_flows": flagged.distinct().count(),
                    "top_destination_ports_of_flagged": [{"port": r["destination_port"], "flows": r["n"]} for r in
                                                         flagged.distinct().values("destination_port").annotate(n=Count("id")).order_by("-n")[:8]],
                    "alerts": [_alert_brief(a) for a in M.ThreatAlert.objects.filter(session=s).order_by("-risk_score")[:5]]})
    return {"sessions": out, "available": bool(out),
            "note": "source_type tells whether traffic is live capture, PCAP replay or synthetic test traffic; do not present replay/synthetic as live."}


def _agents(p):
    wid, jid = _int(p, "workflow_id"), _int(p, "job_id")
    qs = M.WorkflowRun.objects.all()
    if wid:
        qs = qs.filter(pk=wid)
    elif jid:
        qs = qs.filter(job_id=jid)
    w = qs.first()
    return {"available": bool(w), "workflow": _workflow_json(w) if w else None,
            "note": "Six deterministic agents (not LLMs). Gemini is only used inside the Investigation agent and in this assistant."}


def _alerts(p):
    aid = _int(p, "alert_id")
    if aid:
        a = M.ThreatAlert.objects.filter(pk=aid).first()
        if not a:
            return {"available": False, "note": "Alert not found."}
        ev = a.evidence or {}
        return {"available": True, "alert": {**_alert_brief(a), "analysed_flow_count": ev.get("analysed_flow_count"),
                                              "hypotheses": ev.get("hypotheses", [])[:6], "agent_summaries": {k: _t(v, 400) for k, v in (ev.get("agent_summaries") or {}).items()},
                                              "risk_notes": ev.get("risk_notes", [])[:8],
                                              "analyst_actions": [{"action": x.action, "from": x.from_status, "to": x.to_status, "note": _t(x.note, 200), "at": _iso(x.created_at)}
                                                                  for x in a.actions.all()[:8]]}}
    qs = M.ThreatAlert.objects.filter(status__in=OPEN).order_by("-risk_score")[:10]
    return {"available": qs.exists(), "open_alerts": [_alert_brief(a) for a in qs]}


def _investigations(p):
    iid, aid = _int(p, "investigation_id"), _int(p, "alert_id")
    qs = M.Investigation.objects.select_related("alert")
    inv = qs.filter(pk=iid).first() if iid else qs.filter(alert_id=aid).first() if aid else None
    if inv:
        return {"available": True, "investigation": {"id": inv.id, "status": inv.status, "title": _t(inv.title, 200), "summary": _t(inv.summary, 1200),
                "alert": _alert_brief(inv.alert), "timeline": inv.timeline[:15] if isinstance(inv.timeline, list) else inv.timeline,
                "hypotheses": inv.hypotheses[:6] if isinstance(inv.hypotheses, list) else inv.hypotheses, "risk": inv.risk,
                "recommended_actions": inv.recommended_actions[:8] if isinstance(inv.recommended_actions, list) else inv.recommended_actions,
                "explanation_source": (inv.llm or {}).get("source"),
                "analyst_notes": [{"author": n.author, "text": _t(n.text, 300)} for n in inv.notes.all()[:6]]}}
    rows = qs.exclude(status="closed")[:8]
    return {"available": rows.exists(), "open_investigations": [{"id": i.id, "title": _t(i.title, 160), "status": i.status, "severity": i.alert.severity,
                                                                 "risk_score": i.alert.risk_score} for i in rows]}


def _cloud(p):
    conns = list(M.CloudConnection.objects.all())
    return {"connections": [{"provider": c.provider, "last_test_ok": c.last_test_ok, "last_checked_at": _iso(c.last_checked_at), "last_sync_at": _iso(c.last_sync_at),
                             "events_imported": c.events_imported, "last_error": _t(c.last_error, 300)} for c in conns],
            "events_by_provider": {r["provider"]: r["n"] for r in M.CloudEvent.objects.values("provider").annotate(n=Count("id"))},
            "recent_log": [{"provider": l.provider, "level": l.level, "message": _t(l.message, 200)} for l in M.CloudLog.objects.all()[:5]],
            "available": bool(conns) or M.CloudEvent.objects.exists(),
            "note": "Account identifiers and credentials are intentionally not shared. If no connection test succeeded, the provider is NOT connected."}


def _model(p):
    st = get_model_service().status()
    evals = M.ModelEvaluation.objects.filter(status="completed").select_related("dataset")[:3]
    return {"model_service": {k: st.get(k) for k in ("isolation_forest", "supervised", "supervised_algorithm", "supervised_version", "anomaly_threshold", "attack_threshold")},
            "model_service_errors": [_t(e, 200) for e in (st.get("errors") or [])[:3]],
            "registered_models": [{"name": m.name, "kind": m.kind, "algorithm": m.algorithm, "version": m.version, "active": m.is_active, "metrics": m.metrics}
                                  for m in M.ModelVersion.objects.all()[:6]],
            "evaluations": [{"id": e.id, "dataset": e.dataset.name, "rows": e.dataset.row_count, "model": e.model_name, "metrics": e.metrics, "threshold_method": e.threshold_method,
                             "imbalance_strategy": e.imbalance_strategy, "reliability_warnings": e.reliability_warnings[:6], "confusion_matrix": e.confusion_matrix}
                            for e in evals],
            "note": "Metrics shown are exactly those stored. If a metric (e.g. ROC-AUC) is missing it was not computed. Scores are not calibrated probabilities."}


def _settings(p):
    st = get_llm().status()
    return {"gemini": {"configured": st["configured"], "model": st["model"]}, "note": "No secrets are shared with the assistant."}


def _general(p):
    return {"overview": _overview(p), "latest_workflow": _agents({}), "model": {k: v for k, v in _model(p).items() if k != "evaluations"}}


BUILDERS = {"overview": _overview, "dataset": _dataset, "realtime": _realtime, "agents": _agents, "alerts": _alerts, "investigations": _investigations,
            "cloud": _cloud, "model": _model, "settings": _settings, "general": _general}


def build_context(module, params=None):
    """Returns (text, sections, problems). Never raises: builder failures are logged and reported to the model and the user."""
    module = module if module in BUILDERS else "general"
    params = params if isinstance(params, dict) else {}
    problems = []
    try:
        data = BUILDERS[module](params)
    except Exception as exc:                          # noqa: BLE001 - logged with traceback; surfaced, not hidden
        log.exception("Gemini context builder failed module=%s", module)
        data, problems = {"context_error": f"Application data for '{module}' could not be loaded ({type(exc).__name__})."}, [f"Context for {MODULE_LABELS[module]} could not be loaded."]
    text = json.dumps({"dashboard_module": MODULE_LABELS[module], "data": data}, default=str, indent=1)
    if len(text) > MAX_CONTEXT_CHARS:
        text = text[:MAX_CONTEXT_CHARS] + "\n...[truncated: context too large; say so if the answer depends on the missing part]"
    return text, sorted(data.keys()) if isinstance(data, dict) else [], problems
