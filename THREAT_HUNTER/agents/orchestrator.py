"""Agent orchestration: independent analysis agents in parallel -> risk assessment -> investigation."""
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

from .anomaly_agent import AnomalyDetectionAgent
from .attack_agent import AttackPatternAgent
from .base import AgentResult, AnalysisContext, utcnow
from .investigation_agent import InvestigationResponseAgent
from .risk_agent import RiskAssessmentAgent
from .threat_intel_agent import ThreatIntelligenceAgent
from .traffic_agent import NetworkTrafficAgent

AGENT_CLASSES = [NetworkTrafficAgent, AnomalyDetectionAgent, AttackPatternAgent, ThreatIntelligenceAgent,
                 RiskAssessmentAgent, InvestigationResponseAgent]


def agent_catalog():
    return [{"id": c.agent_id, "name": c.name, "responsibility": c.responsibility} for c in AGENT_CLASSES]


class WorkflowResult:
    def __init__(self, execution_id, started_at):
        self.execution_id, self.started_at = execution_id, started_at
        self.finished_at, self.status = "", "completed"
        self.results: Dict[str, AgentResult] = {}
        self.order: List[str] = []

    @property
    def risk(self):
        r = self.results.get("risk_assessment")
        return r.data if r and r.data else {"risk_score": 0.0, "severity": "Low"}

    @property
    def investigation(self):
        r = self.results.get("investigation_response")
        return r.data.get("investigation") if r and r.data else None

    def to_dict(self):
        return {"execution_id": self.execution_id, "status": self.status, "started_at": self.started_at,
                "finished_at": self.finished_at, "agents": [self.results[k].to_dict() for k in self.order if k in self.results]}


class AgentOrchestrator:
    def __init__(self, max_workers=4):
        self.max_workers = max_workers
        self.parallel = [NetworkTrafficAgent(), AnomalyDetectionAgent(), AttackPatternAgent(), ThreatIntelligenceAgent()]
        self.risk = RiskAssessmentAgent()
        self.investigation = InvestigationResponseAgent()

    def run(self, ctx: AnalysisContext, execution_id: Optional[str] = None) -> WorkflowResult:
        wf = WorkflowResult(execution_id or uuid.uuid4().hex, utcnow())
        # stage 1: the four analysis agents are independent -> run concurrently
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futs = {a.agent_id: pool.submit(a.run, ctx, {}) for a in self.parallel}
            for a in self.parallel:
                wf.results[a.agent_id] = futs[a.agent_id].result()
                wf.order.append(a.agent_id)
        # stage 2: risk aggregates their evidence (works with partial results)
        wf.results[self.risk.agent_id] = self.risk.run(ctx, dict(wf.results)); wf.order.append(self.risk.agent_id)
        # stage 3: investigation consumes the final structured results
        wf.results[self.investigation.agent_id] = self.investigation.run(ctx, dict(wf.results)); wf.order.append(self.investigation.agent_id)
        failed = [k for k, r in wf.results.items() if r.status == "failed"]
        wf.status = "failed" if len(failed) == len(wf.results) else "partial" if failed else "completed"
        wf.finished_at = utcnow()
        return wf
