"""Cloud connection state, event import and analysis through the same agent pipeline (rules only: cloud records
do not carry the CICIDS feature schema, so ML scores are NOT produced for them and this is stated in the output)."""
import logging
from typing import Dict, List

import numpy as np
import pandas as pd
from django.utils import timezone

from integrations.cloud.providers import PROVIDERS
from hunter.models import CloudConnection, CloudEvent, CloudLog
from .pipeline import analyze_frame

log = logging.getLogger("hunter.cloud")
CONNECTED_FRESH_SECONDS = 3600


def _log(provider, level, msg):
    CloudLog.objects.create(provider=provider, level=level, message=msg[:1000])


def provider_state(pid) -> Dict:
    p = PROVIDERS[pid]
    cfg = p.config_status()
    conn, _ = CloudConnection.objects.get_or_create(provider=pid)
    state = cfg["state"]
    if cfg["configured"]:
        fresh = conn.last_checked_at and (timezone.now() - conn.last_checked_at).total_seconds() < CONNECTED_FRESH_SECONDS
        state = "connected" if (conn.last_test_ok and fresh) else "error" if conn.last_test_ok is False else "configured_untested"
    else:
        state = "not_configured"
    return {**cfg, "state": state, "label_ui": {"not_configured": "Not configured", "configured_untested": "Configured - not tested",
                                                "connected": "Connected", "error": "Connection error"}[state],
            "last_checked_at": conn.last_checked_at, "last_sync_at": conn.last_sync_at, "last_error": conn.last_error,
            "events_imported": CloudEvent.objects.filter(provider=pid).count(), "identity": conn.identity}


def test_connection(pid) -> Dict:
    p = PROVIDERS[pid]
    if not p.config_status()["configured"]:
        return {"ok": False, "message": "Not configured", "missing": p.missing_env()}
    conn, _ = CloudConnection.objects.get_or_create(provider=pid)
    try:
        r = p.test_connection()
    except Exception as e:
        r = {"ok": False, "message": f"{type(e).__name__}: {str(e)[:200]}"}
    conn.last_checked_at, conn.last_test_ok = timezone.now(), bool(r["ok"])
    conn.last_error = "" if r["ok"] else r["message"]
    conn.identity = r.get("identity", conn.identity if r["ok"] else "")
    conn.save()
    _log(pid, "info" if r["ok"] else "error", f"connection test: {r['message']}")
    return r


def import_events(pid, events: List[Dict], mode="api_ingest", analyse=True, user=None) -> Dict:
    objs = [CloudEvent(provider=pid, event_time=(pd.to_datetime(e["event_time"], unit="s", utc=True).to_pydatetime() if e.get("event_time") else None),
                       source_ip=e["source_ip"], destination_ip=e["destination_ip"], source_port=e.get("source_port"),
                       destination_port=e.get("destination_port"), protocol=e.get("protocol"), packets=e.get("packets", 0),
                       bytes=e.get("bytes", 0), action=e.get("action", ""), duration_seconds=e.get("duration_seconds", 0.0),
                       collection_mode=mode, raw_ref=e.get("raw_ref", {})) for e in events]
    CloudEvent.objects.bulk_create(objs, batch_size=500)
    conn, _ = CloudConnection.objects.get_or_create(provider=pid)
    conn.last_sync_at = timezone.now(); conn.events_imported += len(objs); conn.save()
    _log(pid, "info", f"imported {len(objs)} event(s) via {mode}")
    res = {"imported": len(objs), "analysis": None}
    if analyse and events:
        res["analysis"] = analyse_events(pid, events, user)
        CloudEvent.objects.filter(pk__in=[o.pk for o in objs if o.pk]).update(analysed=True)
    return res


def events_to_frame(events: List[Dict]) -> pd.DataFrame:
    rows = []
    for e in events:
        pk, by, dur = max(e.get("packets", 0), 1), e.get("bytes", 0), float(e.get("duration_seconds") or 0)
        f = {"total_packets": float(pk), "total_bytes": float(by), "flow_duration_s": dur, "avg_packet_size": by / pk,
             "packets_per_sec": pk / dur if dur > 0 else 0.0, "bytes_per_sec": by / dur if dur > 0 else 0.0}
        rows.append({**f, "dst_port": e.get("destination_port") or 0, "src_ip": e["source_ip"], "dst_ip": e["destination_ip"],
                     "src_port": e.get("source_port"), "protocol": e.get("protocol"), "start_ts": e.get("event_time"), "label": None})
    return pd.DataFrame(rows)


def analyse_events(pid, events, user=None):
    df = events_to_frame(events)
    r = analyze_frame(df, mode="cloud", source_type=f"cloud_{pid}", trigger="cloud_sync", scope_id=pid, user=user, history=df,
                      ml_expected=False)
    r["note"] = ("Cloud flow records lack the CICIDS feature schema: ML models were not applied. Findings come from rule-based "
                 "traffic and attack-pattern agents only.")
    return r


def sync(pid, user=None, limit=1000) -> Dict:
    p = PROVIDERS[pid]
    if not p.config_status()["configured"]:
        return {"ok": False, "message": "Not configured", "missing": p.missing_env()}
    conn, _ = CloudConnection.objects.get_or_create(provider=pid)
    try:
        events = p.fetch_events(limit)
    except Exception as e:
        msg = f"{type(e).__name__}: {str(e)[:200]}"
        CloudConnection.objects.filter(provider=pid).update(last_error=msg, last_test_ok=False, last_checked_at=timezone.now())
        _log(pid, "error", f"sync failed: {msg}")
        return {"ok": False, "message": msg}
    r = import_events(pid, events, mode=f"{pid}_pull", user=user)
    CloudConnection.objects.filter(provider=pid).update(last_test_ok=True, last_checked_at=timezone.now(), last_error="")
    return {"ok": True, **r}
