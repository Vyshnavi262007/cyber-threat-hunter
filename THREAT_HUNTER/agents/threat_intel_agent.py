"""Agent 4 - Threat Intelligence: enrich suspicious source IPs with configured external providers + labelled local analysis."""
from .base import (AUTH_PORTS, SENSITIVE_PORTS, AgentResult, AnalysisContext, BaseAgent, add_finding, clamp,
                   ip_scope, severity_from_strength)
from .threat_intel import NOT_CONFIGURED


class ThreatIntelligenceAgent(BaseAgent):
    agent_id = "threat_intel"
    name = "Threat Intelligence Agent"
    responsibility = ("Enriches suspicious IPs through configured providers (AbuseIPDB, AlienVault OTX) with caching, "
                      "timeouts and rate-limit handling; otherwise reports honestly that nothing was verified.")
    max_attempts = 2          # one retry for transient provider failures

    def analyze(self, ctx: AnalysisContext, upstream):
        res = AgentResult(self.agent_id, self.name)
        ips = ctx.source_ips()
        svc = ctx.ti
        local, external, queried = {}, [], 0
        for ip in ips[:50]:
            local[ip] = {"scope": ip_scope(ip), "source": "local_analysis (not external verification)"}
        ports = sorted({f.dst_port for f in ctx.flows})
        sens = [p for p in ports if p in SENSITIVE_PORTS]
        res.data["local_analysis"] = {
            "source_ip_scopes": local,
            "targets_sensitive_ports": [{"port": p, "service": AUTH_PORTS.get(p, "sensitive service")} for p in sens],
            "label": "LOCAL ANALYSIS - derived from the flow data itself, not verified by any external feed."}
        if not ips:
            res.data["external_status"] = "no_ip_data"
            res.status, res.summary = "completed", "No source IP addresses in this dataset: external enrichment is not applicable."
            res.explanation = NOT_CONFIGURED if not (svc and svc.configured_providers()) else "Enrichment requires IP fields."
            return res
        if svc is None or not svc.configured_providers():
            res.data["external_status"] = "not_configured"
            res.summary = NOT_CONFIGURED
            res.explanation = ("Local indicators above are labelled as local analysis and carry no reputation weight. "
                               "Set ABUSEIPDB_API_KEY and/or OTX_API_KEY in the backend environment to enable enrichment.")
            add_finding(res, "ti_not_configured", "External threat intelligence is not configured",
                        NOT_CONFIGURED, "info", {"providers": svc.status()["providers"] if svc else []})
            res.status = "completed"
            return res

        public = [ip for ip in ips if ip_scope(ip) == "public"]
        skipped = [ip for ip in ips if ip_scope(ip) != "public"]
        failures = 0
        for ip in public[:svc.max_ips]:
            for r in svc.lookup(ip):
                queried += 1
                external.append(r)
                if r["status"] != "ok":
                    failures += 1
        strengths = []
        for r in external:
            if r["status"] != "ok":
                continue
            if r["provider"] == "abuseipdb" and r.get("abuse_confidence_score") is not None:
                s = clamp(r["abuse_confidence_score"] / 100.0)
                strengths.append(s)
                if s >= 0.25:
                    add_finding(res, f"abuseipdb_{r['ip']}", f"AbuseIPDB: {r['ip']} confidence {r['abuse_confidence_score']}%",
                                f"{r.get('total_reports')} reports in the last 90 days (provider-reported, last reported {r.get('last_reported_at')}).",
                                severity_from_strength(s), {"provider": "abuseipdb", "ip": r["ip"], "fetched_at": r["fetched_at"]})
            if r["provider"] == "otx" and r.get("pulse_count"):
                s = clamp(0.3 + 0.1 * min(r["pulse_count"], 5))
                strengths.append(s)
                add_finding(res, f"otx_{r['ip']}", f"OTX: {r['ip']} appears in {r['pulse_count']} pulse(s)",
                            "Presence in OTX pulses is contextual, not proof of malicious activity (provider-reported).",
                            severity_from_strength(s), {"provider": "otx", "ip": r["ip"], "fetched_at": r["fetched_at"]})
        ok = [r for r in external if r["status"] == "ok"]
        res.data.update({"external_status": "enriched" if ok else ("provider_errors" if external else "no_public_ips"),
                         "external_results": external, "skipped_non_public": skipped, "queries": queried, "failures": failures,
                         "providers": [p.name for p in svc.configured_providers()]})
        res.evidence_strength = round(max(strengths), 3) if strengths else 0.0
        res.severity = severity_from_strength(res.evidence_strength) if strengths else "info"
        res.status = "completed_with_findings" if res.findings else "completed"
        if not public:
            res.summary = "All source IPs are private/reserved/documentation addresses; nothing was sent to external providers."
        elif failures and not ok:
            res.summary = "External enrichment failed (rate limit, key or network problem); no reputation was established."
        else:
            res.summary = f"{len(ok)} provider answer(s) for {len(public)} public IP(s); {failures} failed."
        res.explanation = "Reputation data is reported exactly as returned by the named provider with its fetch time."
        return res
