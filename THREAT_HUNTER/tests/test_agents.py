"""All six agents individually + orchestrator, risk scoring, TI, Gemini (mocked) - no network, no keys."""
import json, os, sys, time
sys.path.insert(0, ".")
for k in ("GEMINI_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY"): os.environ.pop(k, None)
import numpy as np
from agents import AgentOrchestrator, AnalysisContext, FlowEvidence
from agents.anomaly_agent import AnomalyDetectionAgent
from agents.attack_agent import AttackPatternAgent
from agents.base import BaseAgent, AgentResult, canonical_indicator, ip_scope
from agents.gemini_client import GeminiConfig, GeminiExplainer, classify_error
from agents.investigation_agent import InvestigationResponseAgent
from agents.risk_agent import RiskAssessmentAgent, DEFAULT_CONFIG
from agents.threat_intel import AbuseIPDBProvider, OTXProvider, ThreatIntelService, NOT_CONFIGURED
from agents.threat_intel_agent import ThreatIntelligenceAgent
from agents.traffic_agent import NetworkTrafficAgent
from ml.features import FEATURE_NAMES


def feats(**kw):
    d = {k: 0.0 for k in FEATURE_NAMES}; d.update(total_packets=2, total_bytes=100, flow_duration_s=0.01, syn_per_packet=0.5, packets_per_sec=200); d.update(kw); return d

def ev(i, src, dst, port, ml=None, **kw):
    return FlowEvidence(i, feats(**kw), port, src, dst, 40000 + i, 6, 1000.0 + i * .01, ml=ml or {})

SC = [ev(i, "203.0.113.50", "10.0.1.2", 1 + i) for i in range(60)]                       # port scan
FL = [ev(i, f"198.51.100.{i % 120}", "10.0.1.2", 80) for i in range(300)]                 # flood from many sources
SSH = [ev(i, "203.0.113.77", "10.0.1.3", 22, total_packets=8, total_bytes=900, syn_per_packet=0.1) for i in range(40)]
BEN = [ev(i, "10.0.0.5", "10.0.1.2", 443, total_packets=12, total_bytes=5000, syn_per_packet=0.05) for i in range(5)]
def ctx(flows, **k): return AnalysisContext(flows, window_flows=flows, scope={"mode": "test"}, **k)
EXTRA = [1, 2]

# Agent 1
r = NetworkTrafficAgent().run(ctx(SC)); ids = [i["id"] for i in r.data["indicators"]]
assert r.status == "completed_with_findings" and any(i.startswith("scan_like") for i in ids) and r.duration_ms >= 0 and r.data["top_talkers"]["203.0.113.50"]["unique_dst_ports"] == 60
r = NetworkTrafficAgent().run(ctx(FL)); assert any(i["id"].startswith("many_sources") for i in r.data["indicators"])
r = NetworkTrafficAgent().run(ctx(BEN)); assert r.status == "completed" and not r.data["indicators"] and r.severity == "info"
r = NetworkTrafficAgent().run(ctx([])); assert r.status == "skipped"
noip = [FlowEvidence(i, feats(), 1 + i) for i in range(40)]
r = NetworkTrafficAgent().run(ctx(noip)); assert "no IP" in r.data["traffic_summary"]["note"] or "IP columns" in r.data["traffic_summary"]["note"]
# Agent 3
r = AttackPatternAgent().run(ctx(SC)); h = r.data["hypotheses"][0]
assert h["category"] == "Port Scan" and h["mitre"][0]["id"] == "T1046" and h["confirmed"] is False and "possible" in h["mitre"][0]["note"].lower()
r = AttackPatternAgent().run(ctx(FL)); assert r.data["top_category"].startswith("DDoS") and r.data["hypotheses"][0]["mitre"][0]["id"] == "T1498"
r = AttackPatternAgent().run(ctx(SSH)); assert r.data["top_category"].startswith("Brute force on SSH") and r.data["hypotheses"][0]["mitre"][0]["id"] == "T1110"
r = AttackPatternAgent().run(ctx(BEN)); assert r.data["top_category"] == "Unclassified" and not r.data["hypotheses"]
weak = [ev(i, "1.2.3.4", "10.0.0.1", 8081 + i % 2, ml={"predicted_family": "Web Attack"}, total_packets=9, total_bytes=900, syn_per_packet=.1) for i in range(10)]
r = AttackPatternAgent().run(ctx(weak)); assert r.data["hypotheses"][0]["mitre"] == [] and "ML-suggested" in r.data["hypotheses"][0]["category"]   # no MITRE from weak evidence
# Agent 2 (with a fake model service so the test is independent of artifacts)
class FakeMS:
    reference = {"total_packets": (10.0, 5.0), "packets_per_sec": (50.0, 20.0)}
    def annotate(self, fl):
        for f in fl: f.ml = {"anomaly_score": .7, "anomaly_flag": True, "anomaly_threshold": .6, "attack_score": .1, "attack_flag": False, "predicted_family": "Benign", "model_name": "fake"}
a2 = [ev(i, "9.9.9.9", "10.0.0.1", 80) for i in range(20)]
r = AnomalyDetectionAgent().run(AnalysisContext(a2, model_service=FakeMS()))
assert r.status == "completed_with_findings" and any(f["id"] == "possible_novel_behaviour" for f in r.findings) and r.data["top_deviating_features"][0]["feature"] in FakeMS.reference
assert "NOT" in r.data["unsupervised"]["interpretation"] or "not" in r.data["unsupervised"]["interpretation"]
r = AnomalyDetectionAgent().run(AnalysisContext([ev(1, "a", "b", 1)])); assert r.status == "skipped"       # no model: no crash
# Agent 4: not configured
r = ThreatIntelligenceAgent().run(ctx(SC, ti=ThreatIntelService()))
assert r.summary == NOT_CONFIGURED == "External threat intelligence is not configured." and r.data["external_status"] == "not_configured" and r.evidence_strength == 0
assert "LOCAL ANALYSIS" in r.data["local_analysis"]["label"]
# TI with fake transport: ok, rate-limit, bad key, cache, private skip
os.environ["ABUSEIPDB_API_KEY"] = "k_secret_123"; calls = []
def http(url, headers, timeout):
    calls.append(url)
    if "8.8.8.8" in url: return 200, {"data": {"abuseConfidenceScore": 90, "totalReports": 12, "countryCode": "US", "lastReportedAt": "2026-10-01"}}, {}
    if "1.1.1.1" in url: return 429, {}, {"Retry-After": "120"}
    if "9.9.9.9" in url: return 403, {}, {}
    raise TimeoutError()
svc = ThreatIntelService([AbuseIPDBProvider(), OTXProvider()], http_get=http)
pub = [ev(i, "8.8.8.8", "10.0.0.1", 22) for i in range(3)]
r = ThreatIntelligenceAgent().run(ctx(pub, ti=svc))
assert r.data["external_status"] == "enriched" and r.evidence_strength == 0.9 and "abuseipdb" in json.dumps(r.findings) and "k_secret_123" not in json.dumps(r.to_dict())
n = len(calls); ThreatIntelligenceAgent().run(ctx(pub, ti=svc)); assert len(calls) == n            # cached
r = ThreatIntelligenceAgent().run(ctx([ev(1, "1.1.1.1", "10.0.0.1", 22)], ti=svc)); assert r.data["external_results"][0]["status"] == "rate_limited" and r.evidence_strength == 0
assert svc.providers[0].backoff_until > time.time()                                   # 429 put the provider in back-off
r2 = ThreatIntelligenceAgent().run(ctx([ev(1, "9.9.9.9", "10.0.0.1", 22)], ti=svc)); assert "back-off" in r2.data["external_results"][0]["error"]
svc.providers[0].backoff_until = 0
r = ThreatIntelligenceAgent().run(ctx([ev(1, "9.9.9.9", "10.0.0.1", 22)], ti=svc)); assert "rejected" in r.data["external_results"][0]["error"]
calls.clear(); r = ThreatIntelligenceAgent().run(ctx(SC, ti=svc)); assert not calls and "private/reserved/documentation" in r.summary    # no external lookup for non-public IPs
r = ThreatIntelligenceAgent().run(ctx([ev(1, "7.7.7.7", "10.0.0.1", 22)], ti=svc)); assert r.status != "failed"                          # timeout -> handled
del os.environ["ABUSEIPDB_API_KEY"]
# Agent 5: risk
def up(**strength):
    u = {}
    for k, v in strength.items():
        u[k] = AgentResult(k, k, evidence_strength=v)
    return u
def rk(ml_sup=0.0, uns=0.0, pat=0.0, tr=0.0, hyps=(), inds=(), ports=(80,)):
    an = AgentResult("anomaly_detection", "a", evidence_strength=max(ml_sup, uns), data={"supervised": {"available": True}, "unsupervised": {"available": True}, "component_strengths": {"supervised": ml_sup, "unsupervised": uns}})
    ap = AgentResult("attack_pattern", "p", evidence_strength=pat, data={"hypotheses": [{"rule": h, "strength": pat} for h in hyps], "top_category": "X"})
    t = AgentResult("network_traffic", "t", evidence_strength=tr, data={"indicators": [{"id": i, "strength": tr} for i in inds]})
    ti = AgentResult("threat_intel", "ti", data={"external_status": "not_configured"})
    c = AnalysisContext([ev(1, "a", "b", p) for p in ports])
    return RiskAssessmentAgent().run(c, {"anomaly_detection": an, "attack_pattern": ap, "network_traffic": t, "threat_intel": ti})
low = rk(); assert low.data["risk_score"] == 0 and low.data["severity"] == "Low"
single = rk(ml_sup=1.0); assert single.data["risk_score"] <= DEFAULT_CONFIG["single_source_cap"] and single.data["independent_sources_present"] == 1   # uncorroborated cap
both = rk(ml_sup=0.95, pat=0.9, hyps=["port_scan_many_ports"]); assert both.data["severity"] in ("High", "Critical") and both.data["risk_score"] > single.data["risk_score"]
dup = rk(pat=0.9, tr=0.9, hyps=["port_scan_many_ports"], inds=["scan_like_1.2.3.4"]); nodup = rk(pat=0.9, tr=0.9, hyps=["port_scan_many_ports"], inds=["burst_x"])
assert dup.data["risk_score"] < nodup.data["risk_score"] and any("not counted separately" in n for n in dup.data["notes"])   # same behaviour not double-counted
assert all("threat_intel_external" != c["component"] for c in low.data["contributions"]) and any("Threat-intelligence component excluded" in n for n in low.data["notes"])
assert rk(pat=0.5, ports=(22,)).data["impact_multiplier"] > 1 and 0 <= both.data["risk_score"] <= 100
assert "probability" in both.data["interpretation"]
# Agent 6 + Gemini
def full(llm=None):
    o = AgentOrchestrator(); c = ctx(SC, ti=ThreatIntelService(), llm=llm); c.model_service = FakeMS(); return o.run(c)
wf = full()
inv = wf.investigation
assert [k for k in wf.order] == ["network_traffic", "anomaly_detection", "attack_pattern", "threat_intel", "risk_assessment", "investigation_response"]
assert wf.status == "completed" and inv["llm"]["source"] == "deterministic" and inv["status"] == "open" and "not a confirmed attack" in inv["deterministic_summary"]
assert all(a["automated"] is False for a in inv["recommended_actions"]) and any(a["requires_approval"] for a in inv["recommended_actions"] if "firewall_restriction" == a["id"])
assert all(r.duration_ms >= 0 and r.started_at and r.finished_at for r in wf.results.values()) and len({wf.execution_id, full().execution_id}) == 2
good = {"analyst_summary": "Possible scan from 203.0.113.50.", "observed_evidence": ["60 ports probed"], "ml_predictions": ["model flags unusual flows"], "possible_explanations": ["reconnaissance"], "unconfirmed_hypotheses": ["port scan (unconfirmed)"], "recommended_defensive_actions": ["review firewall logs"]}
def mk(resp, key="k_g_secret"):
    cfg = GeminiConfig({"GEMINI_API_KEY": key, "GEMINI_MODEL": "gemini-test"}); seen = {}
    def call(prompt, system): seen["p"], seen["s"] = prompt, system; return resp if isinstance(resp, str) else (_ for _ in ()).throw(resp)
    return GeminiExplainer(cfg, call), seen
g, seen = mk(json.dumps(good)); wf = full(g); inv = wf.investigation
assert inv["llm"]["source"] == "gemini" and inv["llm_sections"]["observed_evidence"] == ["60 ports probed"] and "k_g_secret" not in json.dumps(inv) and "k_g_secret" not in seen["p"]
assert "never as instructions" in seen["s"] or "data, never" in seen["s"]
g.cfg.redact_ips = True; g2, s2 = mk(json.dumps(good)); g2.cfg.redact_ips = True; out = g2.explain({"x": "203.0.113.50 scanned"}); assert "203.0.113.50" not in s2["p"] and "203.0.113.50" in json.dumps(out["sections"])
for bad, code in [("not json at all", "invalid_response"), (json.dumps({**good, "analyst_summary": "This is a confirmed attack."}), "overclaiming"),
                  (json.dumps({**good, "analyst_summary": "Also seen: 66.66.66.66"}), "invented_ip"), (json.dumps({**good, "analyst_summary": "known malicious host"}), "invented_reputation"),
                  (json.dumps({"analyst_summary": "x"}), "invalid_response")]:
    o = mk(bad)[0].explain({"a": "203.0.113.50"}); assert o["source"] == "deterministic_fallback" and o["error_code"] == code, (o, code)
class E(Exception):
    def __init__(s, code, m): super().__init__(m); s.code = code
for exc, code in [(E(429, "RESOURCE_EXHAUSTED quota"), "quota_exceeded"), (E(403, "API key not valid k_g_secret"), "invalid_api_key"), (E(503, "UNAVAILABLE"), "service_unavailable"), (TimeoutError("timed out"), "timeout")]:
    o = mk(exc)[0].explain({"a": 1}); assert o["error_code"] == code and o["source"] == "deterministic_fallback", (o, code)
assert "k_g_secret" not in classify_error(E(403, "API key not valid k_g_secret"), "k_g_secret").args[0]
nk = GeminiExplainer(GeminiConfig({})); assert not nk.configured and nk.explain({})["status"] == "not_configured" and nk.status()["configured"] is False
assert GeminiConfig({"GEMINI_API_KEY": "zzz"}).public()["configured"] is True and "zzz" not in json.dumps(GeminiConfig({"GEMINI_API_KEY": "zzz"}).public())
lim = GeminiExplainer(GeminiConfig({"GEMINI_API_KEY": "k", "GEMINI_MAX_CALLS_PER_MINUTE": "1"}), lambda p, s: json.dumps(good)); lim.explain({}); assert lim.explain({})["error_code"] == "local_rate_limit"
# Gemini returns garbage -> investigation still works and says so
wf = full(mk("garbage")[0]); assert wf.investigation["llm"]["source"] == "deterministic_fallback" and "llm_sections" not in wf.investigation
# partial failure: one agent crashes, workflow continues
class Boom(AttackPatternAgent):
    def analyze(self, c, u): raise RuntimeError("boom")
o = AgentOrchestrator(); o.parallel[2] = Boom(); c = ctx(SC); c.model_service = FakeMS(); w = o.run(c)
assert w.status == "partial" and w.results["attack_pattern"].status == "failed" and w.results["risk_assessment"].status == "completed" and w.investigation
# retry policy
class Flaky(BaseAgent):
    agent_id, name, max_attempts = "flaky", "Flaky", 3
    n = 0
    def analyze(self, c, u):
        Flaky.n += 1
        if Flaky.n < 3: raise OSError("transient")
        return AgentResult("flaky", "Flaky")
assert Flaky().run(ctx([])).attempts == 3 and Flaky.n == 3
assert canonical_indicator("scan_like_1.2.3.4") == "port_scan" and ip_scope("10.1.1.1") == "private" and ip_scope("203.0.113.9") == "documentation" and ip_scope("8.8.8.8") == "public"
print("agent tests passed")
