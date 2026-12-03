"""
Flow assembly: group packets into bidirectional flows and compute CICFlowMeter-compatible statistics.

The output of FlowRecord.to_cicids_row() contains the 22 raw columns that ml.features.REQUIRED_COLUMNS expects,
so live flows pass through exactly the same preprocessing and models as CICIDS2017 CSV rows.

HONEST NOTE: these are an independent re-implementation of CICFlowMeter-style statistics (payload-length based).
They are close to, but not bit-identical with, the CICIDS2017 CSV values, so a model trained on the CSVs can see
a small domain shift on genuinely live traffic. This is documented in the README limitations.
"""
import math
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .packets import ACK, FIN, PSH, PROTO_TCP, RST, SYN, PacketRecord

ACTIVITY_TIMEOUT_US = 5_000_000      # gap that ends an "active" period (CICFlowMeter default: 5 s)


class _Online:
    """Welford running mean / variance / max."""
    __slots__ = ("n", "mean", "m2", "max")

    def __init__(self):
        self.n, self.mean, self.m2, self.max = 0, 0.0, 0.0, 0.0

    def add(self, x):
        self.n += 1
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)
        if x > self.max:
            self.max = x

    @property
    def std(self):
        return math.sqrt(self.m2 / (self.n - 1)) if self.n > 1 else 0.0


@dataclass
class FlowRecord:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    start_ts: float
    end_ts: float
    fwd_packets: int
    bwd_packets: int
    fwd_bytes: int
    bwd_bytes: int
    pkt_len_mean: float
    pkt_len_std: float
    iat_mean_us: float
    iat_std_us: float
    iat_max_us: float
    syn: int
    rst: int
    fin: int
    psh: int
    ack: int
    init_win_fwd: int
    init_win_bwd: int
    active_mean_us: float
    idle_mean_us: float
    end_reason: str = "idle_timeout"
    source_type: str = "live"          # live | pcap_replay | synthetic_test

    @property
    def duration_us(self):
        return max(0.0, (self.end_ts - self.start_ts) * 1e6)

    def to_cicids_row(self) -> Dict[str, float]:
        dur_s = self.duration_us / 1e6
        tp = self.fwd_packets + self.bwd_packets
        tb = self.fwd_bytes + self.bwd_bytes
        return {
            "Destination Port": self.dst_port, "Flow Duration": self.duration_us,
            "Total Fwd Packets": self.fwd_packets, "Total Backward Packets": self.bwd_packets,
            "Total Length of Fwd Packets": self.fwd_bytes, "Total Length of Bwd Packets": self.bwd_bytes,
            "Flow Bytes/s": (tb / dur_s) if dur_s > 0 else 0.0,
            "Flow Packets/s": (tp / dur_s) if dur_s > 0 else 0.0,
            "Average Packet Size": self.pkt_len_mean, "Packet Length Std": self.pkt_len_std,
            "Flow IAT Mean": self.iat_mean_us, "Flow IAT Std": self.iat_std_us, "Flow IAT Max": self.iat_max_us,
            "SYN Flag Count": self.syn, "RST Flag Count": self.rst, "FIN Flag Count": self.fin,
            "PSH Flag Count": self.psh, "ACK Flag Count": self.ack,
            "Init_Win_bytes_forward": self.init_win_fwd, "Init_Win_bytes_backward": self.init_win_bwd,
            "Active Mean": self.active_mean_us, "Idle Mean": self.idle_mean_us,
        }

    def metadata(self) -> Dict:
        return {"source_ip": self.src_ip, "destination_ip": self.dst_ip, "source_port": self.src_port,
                "destination_port": self.dst_port, "protocol": self.protocol, "start_ts": self.start_ts,
                "end_ts": self.end_ts, "end_reason": self.end_reason, "source_type": self.source_type}


class _Flow:
    def __init__(self, p: PacketRecord):
        self.src_ip, self.dst_ip, self.sport, self.dport, self.proto = p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol
        self.start = self.last = p.ts
        self.fp = self.bp = self.fb = self.bb = 0
        self.lens, self.iat = _Online(), _Online()
        self.flags = {"syn": 0, "rst": 0, "fin": 0, "psh": 0, "ack": 0}
        self.win_f, self.win_b = -1, -1
        self.fin_dirs = set()
        self.active, self.idle = [], []
        self.active_start = p.ts
        self.closing = False

    def add(self, p: PacketRecord, fwd: bool):
        if self.fp + self.bp > 0:
            gap = (p.ts - self.last) * 1e6
            if gap < 0:
                gap = 0.0
            self.iat.add(gap)
            if gap > ACTIVITY_TIMEOUT_US:                  # active period ended; idle period recorded
                self.active.append((self.last - self.active_start) * 1e6)
                self.idle.append(gap)
                self.active_start = p.ts
        if p.ts > self.last:
            self.last = p.ts
        if fwd:
            self.fp += 1
            self.fb += p.payload_len
            if p.protocol == PROTO_TCP and self.win_f < 0:
                self.win_f = p.tcp_window
        else:
            self.bp += 1
            self.bb += p.payload_len
            if p.protocol == PROTO_TCP and self.win_b < 0:
                self.win_b = p.tcp_window
        self.lens.add(float(p.payload_len))
        if p.protocol == PROTO_TCP:
            f = p.tcp_flags
            self.flags["syn"] += bool(f & SYN)
            self.flags["rst"] += bool(f & RST)
            self.flags["fin"] += bool(f & FIN)
            self.flags["psh"] += bool(f & PSH)
            self.flags["ack"] += bool(f & ACK)
            if f & RST:
                self.closing = True
            if f & FIN:
                self.fin_dirs.add(fwd)
                if len(self.fin_dirs) == 2:
                    self.closing = True

    def to_record(self, reason, source_type) -> FlowRecord:
        if self.active_start <= self.last:
            self.active.append((self.last - self.active_start) * 1e6)
        n_active = sum(self.active) / len(self.active) if self.active else 0.0
        n_idle = sum(self.idle) / len(self.idle) if self.idle else 0.0
        return FlowRecord(self.src_ip, self.dst_ip, self.sport, self.dport, self.proto, self.start, self.last,
                          self.fp, self.bp, self.fb, self.bb, self.lens.mean, self.lens.std,
                          self.iat.mean, self.iat.std, self.iat.max,
                          self.flags["syn"], self.flags["rst"], self.flags["fin"], self.flags["psh"], self.flags["ack"],
                          self.win_f, self.win_b, n_active, n_idle, reason, source_type)


class FlowAssembler:
    """Thread-safe packet -> flow aggregator with idle timeout, max flow lifetime and a flow-table cap."""

    def __init__(self, idle_timeout=30.0, max_flow_duration=120.0, max_flows=50_000, source_type="live"):
        self.idle_timeout, self.max_flow_duration, self.max_flows = idle_timeout, max_flow_duration, max_flows
        self.source_type = source_type
        self._flows: Dict[Tuple, _Flow] = {}
        self._lock = threading.Lock()
        self.packets_seen = 0
        self.evicted = 0

    @staticmethod
    def _key(p: PacketRecord):
        a, b = (p.src_ip, p.src_port), (p.dst_ip, p.dst_port)
        return (p.protocol,) + ((a, b) if a <= b else (b, a))

    def add_packet(self, p: PacketRecord) -> List[FlowRecord]:
        """Add one packet; returns flows that finished because of it (TCP close / max duration / table cap)."""
        done: List[FlowRecord] = []
        key = self._key(p)
        with self._lock:
            self.packets_seen += 1
            fl = self._flows.get(key)
            if fl is not None and (p.ts - fl.start) > self.max_flow_duration:
                done.append(self._flows.pop(key).to_record("max_duration", self.source_type))
                fl = None
            if fl is None:
                if len(self._flows) >= self.max_flows:           # resource limit: evict the oldest flow
                    oldest = min(self._flows, key=lambda k: self._flows[k].last)
                    done.append(self._flows.pop(oldest).to_record("evicted_table_full", self.source_type))
                    self.evicted += 1
                fl = self._flows[key] = _Flow(p)
            fwd = (p.src_ip, p.src_port) == (fl.src_ip, fl.sport)
            fl.add(p, fwd)
            if fl.closing:
                done.append(self._flows.pop(key).to_record("tcp_close", self.source_type))
        return done

    def expire(self, now: float) -> List[FlowRecord]:
        """Return and remove flows idle for longer than idle_timeout (relative to `now`)."""
        with self._lock:
            stale = [k for k, f in self._flows.items() if now - f.last > self.idle_timeout]
            return [self._flows.pop(k).to_record("idle_timeout", self.source_type) for k in stale]

    def flush(self) -> List[FlowRecord]:
        with self._lock:
            out = [f.to_record("flush", self.source_type) for f in self._flows.values()]
            self._flows.clear()
            return out

    @property
    def active_flows(self):
        with self._lock:
            return len(self._flows)
