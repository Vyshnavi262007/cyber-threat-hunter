"""Common agent interface, evidence containers and helpers (framework-free; no Django imports)."""
import ipaddress
import logging
import time
import traceback
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger("agents")

SEVERITIES = ("info", "low", "medium", "high", "critical")
COMMON_PORTS = {20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 135, 137, 138, 139, 143, 161, 389, 443, 445, 465, 587,
                636, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080, 8443}
AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
              5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM"}
WEB_PORTS = {80, 443, 8080, 8443}
SENSITIVE_PORTS = set(AUTH_PORTS) | {135, 139, 389, 636}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def severity_from_strength(x: float) -> str:
    return "info" if x < 0.15 else "low" if x < 0.4 else "medium" if x < 0.65 else "high" if x < 0.85 else "critical"


def clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, float(x)))


def ip_scope(ip: Optional[str]) -> str:
    """Local classification only (no network lookup): private / loopback / reserved / documentation / public / invalid."""
    if not ip:
        return "unknown"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):     # RFC 5737 documentation ranges
        if a.version == 4 and a in ipaddress.ip_network(net):
            return "documentation"
    if a.is_loopback:
        return "loopback"
    if a.is_private:
        return "private"
    if a.is_multicast or a.is_reserved or a.is_link_local or a.is_unspecified:
        return "reserved"
    return "public"


@dataclass
class FlowEvidence:
    id: Any
    features: Dict[str, float]
    dst_port: int
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    protocol: Optional[int] = None
    start_ts: Optional[float] = None
    end_ts: Optional[float] = None
    raw: Dict[str, float] = field(default_factory=dict)       # fwd_packets, bwd_packets, syn, rst, fin, ack ...
    ml: Dict[str, Any] = field(default_factory=dict)          # anomaly_score/flag, attack_score/flag, predicted_family
    label: Optional[str] = None                               # ground truth - evaluation only, never used for scoring
    source_type: str = "dataset"

    @property
    def total_packets(self):
        return self.features.get("total_packets", 0.0)


@dataclass
class AnalysisContext:
    flows: List[FlowEvidence]                                  # evidence flows of the incident cluster (capped)
    scope: Dict[str, Any] = field(default_factory=dict)       # mode, source_type, dataset_name, cluster_key, window ...
    window_flows: List[FlowEvidence] = field(default_factory=list)   # all flows from the same window (lightweight)
    model_service: Any = None
    ti: Any = None                                             # ThreatIntelService or None
    llm: Any = None                                            # GeminiExplainer or None
    config: Dict[str, Any] = field(default_factory=dict)
    history: Any = None                                        # rolling per-source statistics (live mode)

    @property
    def has_ip(self):
        return any(f.src_ip for f in self.flows)

    def source_ips(self):
        return sorted({f.src_ip for f in self.flows if f.src_ip})


@dataclass
class AgentResult:
    agent_id: str
    name: str
    status: str = "completed"             # completed | completed_with_findings | failed | skipped
    severity: str = "info"
    evidence_strength: float = 0.0        # 0..1 heuristic of how strongly THIS agent's evidence points to hostile activity
    summary: str = ""
    explanation: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)      # {id,title,detail,severity,evidence}
    data: Dict[str, Any] = field(default_factory=dict)                # agent specific structured output
    error: str = ""
    started_at: str = ""
    finished_at: str = ""
    duration_ms: float = 0.0
    attempts: int = 1
    input_summary: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


class BaseAgent:
    agent_id = "base"
    name = "Base Agent"
    responsibility = ""
    max_attempts = 1                       # retry policy: transient-failure agents (e.g. threat intel) raise this

    def analyze(self, ctx: AnalysisContext, upstream: Dict[str, AgentResult]) -> AgentResult:
        raise NotImplementedError

    def input_summary(self, ctx: AnalysisContext) -> Dict[str, Any]:
        return {"flows": len(ctx.flows), "window_flows": len(ctx.window_flows), "has_ip": ctx.has_ip}

    def run(self, ctx: AnalysisContext, upstream: Optional[Dict[str, AgentResult]] = None) -> AgentResult:
        upstream = upstream or {}
        started = utcnow()
        t0 = time.perf_counter()
        last_err = ""
        for attempt in range(1, self.max_attempts + 1):
            try:
                res = self.analyze(ctx, upstream)
                res.attempts = attempt
                break
            except Exception as e:                                       # one agent failing must never crash the workflow
                last_err = f"{type(e).__name__}: {e}"
                log.warning("agent %s failed (attempt %s): %s", self.agent_id, attempt, last_err)
                if attempt == self.max_attempts:
                    log.debug(traceback.format_exc())
                    res = AgentResult(self.agent_id, self.name, status="failed", error=last_err,
                                      summary="Agent failed; other agents continued.", attempts=attempt)
        res.agent_id, res.name = self.agent_id, self.name
        res.started_at, res.finished_at = started, utcnow()
        res.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        res.input_summary = self.input_summary(ctx)
        return res


def add_finding(res: AgentResult, fid, title, detail, severity="info", evidence=None):
    res.findings.append({"id": fid, "title": title, "detail": detail, "severity": severity, "evidence": evidence or {}})


def canonical_indicator(indicator_id: str) -> str:
    """Map agent-specific indicator ids to a canonical behaviour so Risk Assessment counts each behaviour once."""
    i = indicator_id
    if i.startswith(("scan_like", "many_ports_tiny", "port_scan")):
        return "port_scan"
    if i.startswith(("syn_dominant", "burst_", "many_sources", "volumetric", "ddos", "dos_flood")):
        return "flood"
    if i.startswith(("slow_dos",)):
        return "slow_dos"
    if i.startswith(("repeated_attempts_port", "repeat_connections", "brute_force", "repeated_connection")):
        return "repeated_connections"
    if i.startswith("high_reset"):
        return "resets"
    return i
