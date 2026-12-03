"""Agent 6 - Investigation and Response: turns the other agents' structured results into an investigation record."""
from .base import SENSITIVE_PORTS, AgentResult, AnalysisContext, BaseAgent, add_finding, utcnow


def recommended_actions(category, severity, src_ips, dst_ips, ports):
    cat = (category or "").lower()
    src = ", ".join(src_ips[:3]) if src_ips else "the source host (IP not recorded in this data)"
    dst = ", ".join(dst_ips[:3]) if dst_ips else "the targeted service"
    acts = [
        {"id": "review_source", "action": f"Review activity of {src} in firewall, proxy and DHCP/asset records.", "requires_approval": False},
        {"id": "inspect_destination", "action": f"Inspect {dst} (ports {sorted(ports)[:5]}) for unexpected exposure or service changes.", "requires_approval": False},
        {"id": "check_firewall_logs", "action": "Check firewall logs for matching connection attempts before and after the event window.", "requires_approval": False}]
    if "brute" in cat or ports & SENSITIVE_PORTS:
        acts.append({"id": "review_auth_logs", "action": "Review authentication logs on the target for failed/successful logins in the same window.", "requires_approval": False})
    if "scan" in cat:
        acts.append({"id": "verify_exposure", "action": "Verify which probed ports are intentionally reachable; close unneeded services.", "requires_approval": False})
    if "dos" in cat or "flood" in cat:
        acts.append({"id": "check_availability", "action": "Check availability/latency of the target service; evaluate upstream rate limiting.", "requires_approval": False})
    if severity in ("High", "Critical"):
        acts.append({"id": "firewall_restriction", "action": f"PROPOSAL (needs analyst approval, audit logging and a rollback plan): restrict {src} at the perimeter firewall.", "requires_approval": True})
    if severity == "Critical":
        acts.append({"id": "isolate_endpoint", "action": "PROPOSAL (needs analyst approval via an authorised EDR/NAC integration): isolate the affected endpoint if compromise is corroborated.", "requires_approval": True})
    for a in acts:
        a["automated"] = False
        a["status"] = "proposed"
    return acts


class InvestigationResponseAgent(BaseAgent):
    agent_id = "investigation_response"
    name = "Investigation and Response Agent"
    responsibility = ("Aggregates all agent findings into a summary, timeline, attack hypotheses, risk explanation and "
                      "analyst-approved response recommendations; optionally uses Gemini for evidence-grounded wording.")

    def analyze(self, ctx: AnalysisContext, upstream):
        res = AgentResult(self.agent_id, self.name)
        tr, an, ap, ti, rk = (upstream.get(k) for k in ("network_traffic", "anomaly_detection", "attack_pattern", "threat_intel", "risk_assessment"))
        flows = ctx.flows
        src_ips = ctx.source_ips()
        dst_ips = sorted({f.dst_ip for f in flows if f.dst_ip})
        ports = {f.dst_port for f in flows}
        risk = (rk.data if rk and rk.data else {}) or {"risk_score": 0, "severity": "Low"}
        hyps = ap.data.get("hypotheses", []) if ap else []
        category = ap.data.get("top_category") if ap and hyps else "Unclassified suspicious behaviour"
        ts = sorted(f.start_ts for f in flows if f.start_ts)
        timeline = []
        if ts:
            timeline.append({"ts": ts[0], "source": "flows", "event": f"First flow in this incident ({len(flows)} evidence flows)."})
            timeline.append({"ts": ts[-1], "source": "flows", "event": "Last flow in this incident."})
        for a in (tr, an, ap, ti, rk):
            if a:
                timeline.append({"ts_iso": a.finished_at, "source": a.agent_id, "event": a.summary})
        evidence = {"source_ips": src_ips[:20], "destination_ips": dst_ips[:20], "destination_ports": sorted(ports)[:20],
                    "flow_count": len(flows),
                    "traffic_indicators": [i["detail"] for i in (tr.data.get("indicators", []) if tr else [])][:8],
                    "ml": {"supervised": (an.data.get("supervised") if an else None), "unsupervised": (an.data.get("unsupervised") if an else None)},
                    "threat_intel": {"status": ti.data.get("external_status") if ti else "not_run", "message": ti.summary if ti else ""}}
        hypotheses = [{"category": h["category"], "confidence": h["confidence"], "status": "unconfirmed",
                       "basis": h["justification"], "mitre": h["mitre"]} for h in hyps[:4]]
        actions = recommended_actions(category, risk.get("severity", "Low"), src_ips, dst_ips, ports)
        src_txt = ", ".join(src_ips[:2]) if src_ips else "an unrecorded source"
        summary = (f"{risk.get('severity','Low')}-priority incident (risk {risk.get('risk_score',0)}/100): {category} "
                   f"involving {len(flows)} flow(s) from {src_txt} to port(s) {sorted(ports)[:4]}. This is a hypothesis for analyst review, not a confirmed attack.")
        inv = {"title": f"{category} - {src_txt}", "deterministic_summary": summary, "timeline": timeline, "evidence": evidence,
               "hypotheses": hypotheses, "risk": {"score": risk.get("risk_score"), "severity": risk.get("severity"),
                                                  "explanation": rk.explanation if rk else "", "contributions": risk.get("contributions", [])},
               "recommended_actions": actions, "status": "open", "analyst_notes": [],
               "llm": {"source": "deterministic", "status": "not_requested"}}
        # --- optional Gemini: grounded strictly in the structured findings above
        if ctx.llm is not None and getattr(ctx.llm, "configured", False):
            structured = {"incident": {"category": category, "risk": inv["risk"], "evidence": evidence, "hypotheses": hypotheses,
                                       "agent_summaries": {a.agent_id: a.summary for a in (tr, an, ap, ti, rk) if a},
                                       "ti_external_verified": bool(ti and ti.data.get("external_status") == "enriched")},
                          "proposed_actions": [a["action"] for a in actions]}
            out = ctx.llm.explain(structured, external_ti_verified=structured["incident"]["ti_external_verified"])
            inv["llm"] = out
            if out.get("source") == "gemini":
                inv["llm_sections"] = out["sections"]
        else:
            inv["llm"] = {"source": "deterministic", "status": "gemini_not_configured",
                          "note": "GEMINI_API_KEY is not set; the summary above is deterministic, not LLM-generated."}
        res.data = {"investigation": inv}
        res.severity = {"Low": "low", "Medium": "medium", "High": "high", "Critical": "critical"}.get(risk.get("severity"), "info")
        res.evidence_strength = float(risk.get("risk_score", 0)) / 100
        add_finding(res, "incident_summary", inv["title"], summary, res.severity, {"flows": len(flows)})
        res.status = "completed_with_findings"
        res.summary = summary
        res.explanation = ("Summary text is deterministic" + (" with Gemini-generated sections shown separately and labelled." if inv["llm"].get("source") == "gemini"
                           else "; no LLM output is included.") + " Recommended actions are proposals: none are executed automatically.")
        return res
