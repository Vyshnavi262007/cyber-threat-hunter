"""Real-time monitoring manager: capture thread -> bounded queue -> analysis worker -> DB + SSE events.
Capture never waits for ML/agents. One session at a time."""
import atexit
import collections
import logging
import queue
import threading
import time
from pathlib import Path

import pandas as pd
from django.conf import settings
from django.db import close_old_connections, connection
from django.utils import timezone

from capture import MonitorEngine, get_provider
from capture.features import flows_to_frame
from capture.providers import capabilities
from capture.providers import CaptureUnavailable
from ml.features import FEATURE_NAMES
from hunter.models import MonitoringSession, ThreatAlert
from .common import get_model_service
from .eventbus import bus
from .pipeline import analyze_frame, persist_flows

log = logging.getLogger("hunter.monitor")
HISTORY_SECONDS = 120
MAX_SESSION_FLOWS = 200_000


def resolve_pcap(name):
    """Only files inside the configured PCAP directories can be replayed (no arbitrary paths)."""
    for d in settings.PCAP_DIRS:
        p = (Path(d) / Path(name).name)
        if p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap"):
            return p
    return None


def list_pcaps():
    out = []
    for d in settings.PCAP_DIRS:
        if Path(d).is_dir():
            out += [{"name": f.name, "size_bytes": f.stat().st_size} for f in sorted(Path(d).iterdir())
                    if f.suffix.lower() in (".pcap", ".pcapng", ".cap")]
    return out



class MonitoringManager:
    def __init__(self):
        self._lock = threading.Lock()
        self.engine = None
        self.session = None
        self._q = queue.Queue(maxsize=200)
        self._worker = None
        self._stop_worker = threading.Event()
        self.counters = {}
        self._history = pd.DataFrame()
        self.user = None
        atexit.register(self.shutdown)

    # ---- public API
    def active(self):
        return bool(self.engine and self.engine.alive) or bool(self._worker and self._worker.is_alive())

    def start(self, user, *, kind, interface="", bpf_filter=None, pcap_name=None, scenario="mixed", window_seconds=2.0,
              idle_timeout=30.0, realtime_replay=False):
        with self._lock:
            if self.active():
                raise RuntimeError("A monitoring session is already running. Stop it first.")
            if kind == "pcap_file":
                path = resolve_pcap(pcap_name or "")
                if not path:
                    raise ValueError("Unknown PCAP file (must be inside the fixtures/pcaps directories).")
                factory = lambda: get_provider("pcap_file", path=str(path), realtime=realtime_replay)
            elif kind == "synthetic_test":
                factory = lambda: get_provider("synthetic_test", scenario=scenario, realtime=True)
            elif kind == "live":
                if not interface:
                    raise ValueError("Select a network interface.")
                factory = lambda: get_provider("auto_live", interface=interface, bpf_filter=bpf_filter)
            else:
                raise ValueError("Unknown monitoring kind.")
            provider = factory()
            self.session = MonitoringSession.objects.create(
                interface=interface, provider=provider.name, source_type=provider.source_type, status="starting",
                started_by=user if getattr(user, "pk", None) else None,
                params={"kind": kind, "bpf_filter": bpf_filter, "pcap": pcap_name, "scenario": scenario, "window_seconds": window_seconds,
                        "idle_timeout": idle_timeout, "privacy": "flow metadata and header fields only; payloads are never stored"})
            self.user = user
            self.counters = {"flows_analysed": 0, "benign": 0, "suspicious": 0, "alerts": 0, "high_risk": 0, "dropped_batches": 0,
                             "analysis_batches": 0, "last_processed": None, "analysis_errors": 0,
                             "processing_latency_ms_avg": 0.0, "processing_latency_ms_last": 0.0,
                             "throughput_flows_per_second": 0.0}
            self._history = pd.DataFrame()
            self._q = queue.Queue(maxsize=200)
            self._stop_worker.clear()
            self.engine = MonitorEngine(provider, self._enqueue, window_seconds=window_seconds, idle_timeout=idle_timeout,
                                        provider_factory=factory if kind == "live" else None)
            self.engine.start()
            self._worker = threading.Thread(target=self._analysis_loop, args=(self.session.id,), name="monitor-analysis", daemon=True)
            self._worker.start()
            bus.publish("status", self.status())
            return self.session

    def stop(self, timeout=15.0):
        with self._lock:
            eng, w = self.engine, self._worker
        if not eng:
            return False
        stopped = eng.stop(timeout)       # flushes partial flows into the queue
        if not stopped:
            # Do not stop the analysis worker while capture may still enqueue its final batch.
            return False
        self._stop_worker.set()
        if w:
            w.join(timeout)
            if w.is_alive():
                return False
        if self.session:
            try:
                self.session.refresh_from_db()
            except Exception:
                log.exception("could not refresh stopped monitoring session")
        return True

    def shutdown(self):
        try:
            self.stop(5.0)
        except Exception:
            pass

    def status(self):
        eng, s = self.engine, self.session
        if not s:
            configured=bool(capabilities().get("live_capture_possible"))
            return {"active": False, "status": "stopped", "state": "STOPPED" if configured else "NOT CONFIGURED"}
        st = eng.stats() if eng else {}
        raw_status=st.get("status") or s.status
        state={"idle":"STOPPED","starting":"STARTING","running":"RUNNING","recovering":"STARTING","failed":"ERROR","finished":"STOPPED","stopped":"STOPPED"}.get(raw_status,"ERROR")
        return {"active": self.active(), "session_id": s.id, "status": raw_status, "state": state, "interface": s.interface,
                "provider": s.provider, "source_type": s.source_type,
                "is_live_traffic": s.source_type == "live", "label": {"live": "LIVE CAPTURE", "pcap_replay": "PCAP REPLAY (recorded traffic)",
                                                                    "synthetic_test": "SYNTHETIC TEST TRAFFIC - not live"}[s.source_type],
                **st, **self.counters, "queue_depth": self._q.qsize()}

    # ---- internals
    def _enqueue(self, batch):
        try:
            self._q.put_nowait(batch)
        except queue.Full:
            try:
                self._q.get_nowait(); self._q.put_nowait(batch)
            except queue.Empty:
                pass
            self.counters["dropped_batches"] = self.counters.get("dropped_batches", 0) + 1

    def _analysis_loop(self, session_id):
        close_old_connections()
        ms = get_model_service()
        last_stats = 0.0
        try:
            while True:
                try:
                    batch = self._q.get(timeout=0.5)
                except queue.Empty:
                    if self._stop_worker.is_set() or (self.engine and not self.engine.alive and self._q.empty()):
                        break
                    batch = None
                if batch:
                    try:
                        self._process(batch, session_id, ms)
                    except Exception:
                        self.counters["analysis_errors"] += 1
                        log.exception("batch analysis failed")
                if time.time() - last_stats > 1.0:
                    bus.publish("stats", self.status()); last_stats = time.time()
        finally:
            st = self.engine.stats() if self.engine else {}
            final_status = st.get("status", "stopped")
            if final_status in ("running", "starting", "recovering", "idle"):
                final_status = "stopped"
            MonitoringSession.objects.filter(pk=session_id).update(
                status=final_status, stopped_at=timezone.now(), stats={**st, **self.counters},
                error=st.get("error", ""), error_hint=st.get("error_hint", ""))
            if self.session and self.session.pk == session_id:
                try:
                    self.session.refresh_from_db()
                except Exception:
                    log.exception("could not refresh persisted monitoring session")
            bus.publish("status", self.status())
            connection.close()

    def _process(self, batch, session_id, ms):
        process_started = time.perf_counter()
        fr = flows_to_frame(batch)
        if ms.available:
            sc = ms.score_features(fr[FEATURE_NAMES])
            for c in sc.columns:
                fr[c] = sc[c].to_numpy()
        for c in ("attack_flag", "anomaly_flag"):
            if c not in fr:
                fr[c] = False
        sess = MonitoringSession.objects.get(pk=session_id)
        mode = sess.source_type
        # rolling per-source history for rules that span several windows
        now = fr["start_ts"].max()
        self._history = pd.concat([self._history, fr[["src_ip", "dst_ip", "dst_port", "total_packets"]]]) if len(self._history) else fr[["src_ip", "dst_ip", "dst_port", "total_packets"]].copy()
        hist_cols = pd.concat([self._history]).reset_index(drop=True)
        if len(hist_cols) > 20000:
            hist_cols = hist_cols.tail(20000)
        self._history = hist_cols
        res = analyze_frame(fr, mode=mode, source_type=mode, trigger="live_monitor", scope_id=str(session_id), session=sess, user=self.user,
                            history=self._history.assign(), ml_expected=ms.available)
        fr["rule_flag"] = False
        fr.loc[res["rule_idx"], "rule_flag"] = True
        persist_flows(fr, mode=mode, session=sess, limit=MAX_SESSION_FLOWS)
        susp = int((fr.attack_flag | fr.anomaly_flag | fr.rule_flag).sum())
        c = self.counters
        c["flows_analysed"] += len(fr); c["suspicious"] += susp; c["benign"] += len(fr) - susp
        c["alerts"] += res["alerts_created"]; c["high_risk"] += res["high_risk"]; c["last_processed"] = timezone.now().isoformat()
        elapsed_ms = (time.perf_counter() - process_started) * 1000
        c["processing_latency_ms_last"] = round(elapsed_ms, 2)
        batches = c.get("analysis_batches", 0) + 1
        c["analysis_batches"] = batches
        c["processing_latency_ms_avg"] = round(
            (c.get("processing_latency_ms_avg", 0.0) * (batches - 1) + elapsed_ms) / batches, 2)
        started = self.engine.started_at if self.engine else None
        c["throughput_flows_per_second"] = round(c["flows_analysed"] / max(time.time() - started, 1), 2) if started else 0.0
        for aid in set(res["alert_ids"]):
            a = ThreatAlert.objects.filter(pk=aid).first()
            if a:
                bus.publish("alert", {"id": a.id, "title": a.title, "severity": a.severity, "risk_score": a.risk_score, "category": a.category,
                                      "source_ip": a.source_ip, "destination_ip": a.destination_ip, "destination_port": a.destination_port,
                                      "status": a.status, "flow_count": a.flow_count, "source_type": mode, "detected_at": a.detected_at.isoformat()})
        bus.publish("flows", {"count": len(fr), "suspicious": susp, "source_type": mode,
                              "sample": [{"src": r.src_ip, "dst": r.dst_ip, "dport": r.dst_port, "proto": r.protocol,
                                          "attack": bool(r.attack_flag), "family": getattr(r, "predicted_family", "") if "predicted_family" in fr else ""}
                                         for r in fr.head(8).itertuples()]})


manager = MonitoringManager()
