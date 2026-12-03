"""MonitorEngine: runs a capture provider on a background thread, assembles flows and delivers batches."""
import logging
import threading
import time
from typing import Callable, Dict, List, Optional

from .flows import FlowAssembler, FlowRecord
from .providers import CaptureProvider, CaptureUnavailable

log = logging.getLogger("capture.monitor")


class MonitorEngine:
    """
    Capture never blocks on analysis: `on_flows(batch)` is called from this thread but is expected to be cheap
    (the Django layer just enqueues the batch for its analysis worker). Callback exceptions are caught so a
    downstream bug can never kill the capture thread.
    """

    def __init__(self, provider: CaptureProvider, on_flows: Callable[[List[FlowRecord]], None],
                 window_seconds=2.0, idle_timeout=30.0, max_flow_duration=120.0, max_flows=50_000,
                 max_restarts=3, provider_factory: Optional[Callable[[], CaptureProvider]] = None):
        self.provider, self.on_flows = provider, on_flows
        self.window = float(window_seconds)
        self.assembler = FlowAssembler(idle_timeout, max_flow_duration, max_flows, source_type=provider.source_type)
        self.max_restarts, self.provider_factory = max_restarts, provider_factory
        self._stop, self._thread = threading.Event(), None
        self._lock = threading.Lock()
        self.status, self.error, self.error_hint = "idle", "", ""
        self.started_at = self.stopped_at = None
        self.packets_captured = self.flows_generated = self.restarts = 0
        self.last_packet_ts = None

    # -- control
    def start(self):
        if self._thread and self._thread.is_alive():
            raise RuntimeError("Monitor already running.")
        self._stop.clear()
        self.status, self.started_at, self.stopped_at = "starting", time.time(), None
        self._thread = threading.Thread(target=self._run, name="capture-monitor", daemon=True)
        self._thread.start()

    def stop(self, timeout=10.0):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
        return not (self._thread and self._thread.is_alive())

    @property
    def alive(self):
        return bool(self._thread and self._thread.is_alive())

    def stats(self) -> Dict:
        p = self.provider
        end = self.stopped_at or time.time()
        return {"status": self.status, "provider": p.name, "source_type": p.source_type,
                "packets_captured": self.packets_captured, "packets_processed": p.frames_total, "frames_total": p.frames_total,
                "frames_malformed": p.frames_malformed, "provider_queue_dropped": getattr(p, "dropped", 0), "flows_generated": self.flows_generated,
                "active_flows": self.assembler.active_flows, "evicted_flows": self.assembler.evicted,
                "restarts": self.restarts, "error": self.error, "error_hint": self.error_hint,
                "started_at": self.started_at, "stopped_at": self.stopped_at,
                "duration_seconds": round(end - self.started_at, 1) if self.started_at else 0.0,
                "throughput_packets_per_second": round(self.packets_captured / max(end - self.started_at, 1), 2) if self.started_at else 0.0}

    # -- internals
    def _emit(self, flows: List[FlowRecord]):
        if not flows:
            return
        self.flows_generated += len(flows)
        try:
            self.on_flows(flows)
        except Exception:                                    # downstream failure must not stop capture
            log.exception("on_flows callback failed")

    def _run(self):
        attempt = 0
        while not self._stop.is_set():
            try:
                self.status = "running" if attempt == 0 else "recovering"
                self._consume()
                self.status = "finished" if not self._stop.is_set() else "stopped"
                break
            except CaptureUnavailable as e:                  # environmental: retrying will not help
                self.status, self.error, self.error_hint = "failed", str(e), getattr(e, "hint", "")
                break
            except Exception as e:                           # transient failure -> bounded retry with backoff
                log.exception("capture failure")
                self.error = f"{type(e).__name__}: {e}"
                attempt += 1
                self.restarts = attempt
                if attempt > self.max_restarts or self.provider_factory is None:
                    self.status = "failed"
                    break
                self.status = "recovering"
                if self._stop.wait(min(2 ** attempt, 10)):
                    break
                self.provider = self.provider_factory()
            else:
                pass
        self._emit(self.assembler.flush())                    # never lose partially assembled flows
        if self.status in ("running", "recovering", "starting"):
            self.status = "stopped"
        self.stopped_at = time.time()

    def _consume(self):
        last_tick = time.time()
        pending: List[FlowRecord] = []
        stream_now = 0.0
        for pkt in self.provider.packets(self._stop):
            if pkt is not None:                              # None = idle tick from a live provider
                self.packets_captured += 1
                self.last_packet_ts = pkt.ts
                stream_now = max(stream_now, pkt.ts)
                pending.extend(self.assembler.add_packet(pkt))
            if time.time() - last_tick >= self.window:
                now = stream_now if self.provider.uses_stream_time else time.time()
                pending.extend(self.assembler.expire(now))
                self._emit(pending)
                pending, last_tick = [], time.time()
        # provider finished (file end) or stop requested
        if self.provider.uses_stream_time and not self._stop.is_set():
            pending.extend(self.assembler.expire(stream_now + self.assembler.idle_timeout + 1))
        self._emit(pending)
        if not self.provider.uses_stream_time:
            self._emit(self.assembler.expire(time.time()))
