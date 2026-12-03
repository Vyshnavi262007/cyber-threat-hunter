"""
LLM analysis + analyst investigation endpoints.

  GET  /api/llm/status/                    provider configured? (never returns keys or URLs)
  POST /api/alerts/<id>/analyze/           on-demand analysis of a STORED alert ({"refresh": bool} only)
  GET  /api/alerts/<id>/analysis/          latest stored LLM analysis (404 if none)
  GET/PUT /api/alerts/<id>/investigation/  human analyst status + note

The anomaly score, risk score and level always come from the stored Alert; the client cannot supply them.
Nothing here blocks, isolates or changes anything outside this application's database.
"""
import json
from pathlib import Path

from django.conf import settings
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from ml.llm_analysis import AnalysisService, RequestError, load_llm_config, parse_analyze_request
from .models import Alert, AlertAnalysis, AlertInvestigation
from .serializers import AlertDetailSerializer
from .views import _metrics_payload_ok, error

NOTE_MAX_CHARS = 2000
STATUSES = [c[0] for c in AlertInvestigation.STATUS_CHOICES]


def _config():
    """Environment variables first, then backend/.env (kept out of Git)."""
    return load_llm_config(dotenv_path=Path(settings.BASE_DIR) / ".env")


# Created once; tests replace SERVICE (or patch its transport) to avoid any real network call.
SERVICE = AnalysisService(config_loader=_config)


class OrmAnalysisStore:
    def get_cached(self, alert_id, input_hash):
        row = AlertAnalysis.objects.filter(alert_id=alert_id, input_hash=input_hash).first()
        return {"analysis": row.analysis, "generated_at": row.created_at.isoformat()} if row else None

    def save(self, alert_id, input_hash, provider, model, prompt_version, analysis, generated_at):
        AlertAnalysis.objects.update_or_create(
            alert_id=alert_id, input_hash=input_hash,
            defaults={"provider": provider, "model": model, "prompt_version": prompt_version, "analysis": analysis})


def _saved_metrics():
    path = Path(settings.ML_ARTIFACTS_DIR) / "model_metrics.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if _metrics_payload_ok(data) else None


def _threshold(metrics):
    """Decision threshold of the deployed model; falls back to the saved evaluation file."""
    try:
        from .pipeline_loader import get_pipeline
        return float(get_pipeline().detector.threshold), "deployed model"
    except Exception:
        value = (metrics or {}).get("threshold")
        return (float(value), "saved evaluation") if isinstance(value, (int, float)) else (None, None)


def _alert_or_404(pk):
    alert = Alert.objects.select_related("flow").filter(pk=pk).first()
    if alert is None:
        return None, error("Alert not found.", http_status=status.HTTP_404_NOT_FOUND)
    return alert, None


class LlmStatusView(APIView):
    def get(self, request):
        cfg = _config()
        body = cfg.public()
        body["note"] = ("Hosted providers (OpenAI, Anthropic, ...) bill per use. A local OpenAI-compatible server "
                        "(for example Ollama) is free. Without configuration a labelled rule-based fallback is used.")
        return Response(body)


class AlertAnalyzeView(APIView):
    def post(self, request, pk):
        try:
            refresh = parse_analyze_request(request.data)
        except RequestError as e:
            return error(str(e))
        alert, not_found = _alert_or_404(pk)
        if not_found:
            return not_found
        detail = AlertDetailSerializer(alert).data
        metrics = _saved_metrics()
        threshold, source = _threshold(metrics)
        code, body = SERVICE.analyze(json.loads(json.dumps(detail, default=str)), OrmAnalysisStore(), metrics=metrics,
                                     threshold=threshold, threshold_source=source, refresh=refresh)
        return Response(body, status=code)


class AlertAnalysisView(APIView):
    def get(self, request, pk):
        alert, not_found = _alert_or_404(pk)
        if not_found:
            return not_found
        row = alert.analyses.first()
        if row is None:
            return error("No LLM analysis has been stored for this alert.", http_status=status.HTTP_404_NOT_FOUND)
        return Response({"alert_id": alert.id, "source": "llm", "cached": True, "llm_status": "ok", "llm_error": None,
                         "provider": {"name": row.provider, "model": row.model},
                         "generated_at": row.created_at.isoformat(), "analysis": row.analysis})


class AlertInvestigationView(APIView):
    @staticmethod
    def _payload(alert, inv):
        audit = [{"created_at": e.created_at.isoformat(), "event_type": e.event_type,
                  "actor_type": e.actor_type, "details": e.details}
                 for e in alert.audit_events.all()[:50]]
        return {"alert_id": alert.id, "status": inv.status if inv else "new",
                "analyst_note": inv.analyst_note if inv else "",
                "updated_at": inv.updated_at.isoformat() if inv else None,
                "recorded_by": "human analyst", "audit_trail": audit}

    def get(self, request, pk):
        alert, not_found = _alert_or_404(pk)
        if not_found:
            return not_found
        return Response(self._payload(alert, AlertInvestigation.objects.filter(alert=alert).first()))

    def put(self, request, pk):
        alert, not_found = _alert_or_404(pk)
        if not_found:
            return not_found
        data = request.data
        if not isinstance(data, dict):
            return error("Request body must be a JSON object.")
        extra = sorted(set(data) - {"status", "analyst_note"})
        if extra:
            return error(f"Unsupported fields: {extra}.")
        new_status = data.get("status", "new")
        note = data.get("analyst_note", "")
        if new_status not in STATUSES:
            return error("Invalid status.", {"allowed": STATUSES})
        if not isinstance(note, str) or len(note) > NOTE_MAX_CHARS:
            return error(f"analyst_note must be text of at most {NOTE_MAX_CHARS} characters.")
        previous = AlertInvestigation.objects.filter(alert=alert).first()
        inv, _ = AlertInvestigation.objects.update_or_create(
            alert=alert, defaults={"status": new_status, "analyst_note": note.strip()})
        from .models import InvestigationAuditEvent
        if previous is None or previous.status != inv.status or previous.analyst_note != inv.analyst_note:
            InvestigationAuditEvent.objects.create(
                alert=alert, event_type="analyst_verdict_updated", actor_type="human_analyst",
                details={"status": inv.status, "analyst_note": inv.analyst_note})
        return Response(self._payload(alert, inv))


class AlertOrchestratedInvestigationView(APIView):
    """Run and persist deterministic evidence -> validation -> context -> response planning."""
    def post(self, request, pk):
        from ml.investigation import investigate
        from .models import InvestigationRun, InvestigationAuditEvent
        alert, not_found = _alert_or_404(pk)
        if not_found:
            return not_found
        if request.data not in ({}, None):
            return error("This endpoint accepts an empty JSON object; alert evidence is loaded server-side.")
        detail = json.loads(json.dumps(AlertDetailSerializer(alert).data, default=str))
        detail["id"] = alert.pk
        try:
            result = investigate(detail)
        except (TypeError, ValueError) as exc:
            return error("Investigation could not validate the stored alert evidence.", str(exc), status.HTTP_422_UNPROCESSABLE_ENTITY)
        run = InvestigationRun.objects.create(alert=alert, playbook_version=result["playbook_version"], result=result)
        InvestigationAuditEvent.objects.create(alert=alert, event_type="orchestrated_investigation", actor_type="system",
                                                details={"run_id": run.id, "playbook_version": run.playbook_version,
                                                         "priority": result["priority"]})
        result["run_id"] = run.id
        result["persisted_at"] = run.created_at.isoformat()
        return Response(result, status=status.HTTP_201_CREATED)

    def get(self, request, pk):
        from .models import InvestigationRun
        alert, not_found = _alert_or_404(pk)
        if not_found:
            return not_found
        run = alert.investigation_runs.first()
        if run is None:
            return error("No orchestrated investigation has been run for this alert.", http_status=status.HTTP_404_NOT_FOUND)
        result = dict(run.result)
        result.update({"run_id": run.id, "persisted_at": run.created_at.isoformat(), "cached": True})
        return Response(result)
