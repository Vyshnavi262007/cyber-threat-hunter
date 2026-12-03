"""Shared singletons and helpers for the service layer."""
import datetime as dt
import threading

from django.conf import settings
from django.utils import timezone

_lock = threading.Lock()
_state = {}


def get_model_service():
    with _lock:
        if "ms" not in _state:
            from ml.service import ModelService
            _state["ms"] = ModelService(settings.ML_ARTIFACTS_DIR)
        return _state["ms"]


def reset_model_service():
    with _lock:
        _state.pop("ms", None)


class DbCache:
    """ThreatIntelService cache backed by ThreatIntelEnrichment rows (survives restarts; audit of lookups)."""

    def get(self, key, ttl):
        from hunter.models import ThreatIntelEnrichment
        _, provider, ip = key.split(":", 2)
        row = ThreatIntelEnrichment.objects.filter(ip=ip, provider=provider).first()
        if row and (timezone.now() - row.fetched_at).total_seconds() < ttl and row.status == "ok":
            return row.data
        return None

    def set(self, key, value):
        from hunter.models import ThreatIntelEnrichment
        _, provider, ip = key.split(":", 2)
        ThreatIntelEnrichment.objects.update_or_create(ip=ip, provider=provider,
                                                       defaults={"status": value.get("status", "ok"), "data": value, "fetched_at": timezone.now()})


def get_ti_service():
    with _lock:
        if "ti" not in _state:
            from agents.threat_intel import ThreatIntelService
            _state["ti"] = ThreatIntelService(cache=DbCache())
        return _state["ti"]


def get_llm():
    with _lock:
        if "llm" not in _state:
            from agents.gemini_client import GeminiExplainer
            _state["llm"] = GeminiExplainer()
        return _state["llm"]


def set_llm(obj):                       # tests
    with _lock:
        _state["llm"] = obj


def set_ti(obj):                        # tests
    with _lock:
        _state["ti"] = obj


def audit(request_or_actor, action, target_type="", target_id="", **details):
    from hunter.models import AuditLog
    actor, addr = "system", ""
    if hasattr(request_or_actor, "user"):
        actor = getattr(request_or_actor.user, "username", "anonymous")
        addr = request_or_actor.META.get("REMOTE_ADDR", "")
    elif request_or_actor:
        actor = str(request_or_actor)
    AuditLog.objects.create(actor=actor, action=action, target_type=target_type, target_id=str(target_id), details=details, remote_addr=addr)


def ts_to_dt(ts):
    return dt.datetime.fromtimestamp(float(ts), tz=dt.timezone.utc) if ts else None
