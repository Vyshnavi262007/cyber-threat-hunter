"""Agent 3 - Attack Pattern Analysis: explicit, documented rules that map behaviour to *possible* attack categories.

A rule match is a HYPOTHESIS. MITRE ATT&CK techniques are attached only when the rule's own conditions are met, and
the wording always says "possible" - weak network indicators never confirm a technique.
"""
import statistics
from collections import Counter, defaultdict

from .base import (AUTH_PORTS, WEB_PORTS, AgentResult, AnalysisContext, BaseAgent, add_finding, clamp,
                   severity_from_strength)

MITRE = {
    "T1046": ("Network Service Discovery", "Discovery", "TA0007"),
    "T1498": ("Network Denial of Service", "Impact", "TA0040"),
    "T1499": ("Endpoint Denial of Service", "Impact", "TA0040"),
    "T1110": ("Brute Force", "Credential Access", "TA0006"),
}
DEFAULTS = {"scan_min_ports": 15, "flood_min_flows": 100, "ddos_min_sources": 20, "flood_tiny_share": 0.6,
            "brute_min_flows": 20, "brute_max_cv": 0.5, "slow_min_flows": 10, "slow_min_duration_s": 10.0,
            "slow_max_bytes": 600, "repeat_min_flows": 20}
ML_ONLY_FAMILIES = {"DoS": "DoS-like behaviour (no flood rule matched)", "DDoS": "DDoS-like behaviour (no flood rule matched)",
                    "PortScan": "port-scan-like behaviour", "Brute Force": "brute-force-like behaviour", "Web Attack": "web application attack (flow metadata alone is insufficient to confirm)",
                    "Bot": "bot / command-and-control-like behaviour", "Infiltration": "infiltration-like behaviour",
                    "Heartbleed": "Heartbleed-like behaviour"}


def _cv(vals):
    m = statistics.fmean(vals) if vals else 0
    return (statistics.pstdev(vals) / m) if m else 0.0


class AttackPatternAgent(BaseAgent):
    agent_id = "attack_pattern"
    name = "Attack Pattern Analysis Agent"
    responsibility = ("Associates suspicious behaviour with possible known attack patterns (port scan, DoS/DDoS, "
                      "brute-force-like, repeated connection attempts) using explicit rules and MITRE ATT&CK mapping.")

    def analyze(self, ctx: AnalysisContext, upstream):
        cfg = {**DEFAULTS, **ctx.config.get("attack", {})}
        res = AgentResult(self.agent_id, self.name)
        flows = ctx.flows
        if not flows:
            res.status, res.summary = "skipped", "No flows supplied."
            return res
        n = len(flows)
        tiny = [f for f in flows if f.total_packets <= 3]
        tiny_share = len(tiny) / n
        ports = Counter(f.dst_port for f in flows)
        srcs = {f.src_ip for f in flows if f.src_ip}
        votes = Counter(f.ml.get("predicted_family") for f in flows if f.ml.get("predicted_family") not in (None, "Benign"))
        top_vote = votes.most_common(1)[0] if votes else (None, 0)
        hyps = []

        def add(cat, strength, rule_id, why, evidence, mitre=None, supervised_family=None):
            corroborated = bool(supervised_family and votes.get(supervised_family, 0) / n >= 0.3)
            conf = "high" if (strength >= 0.7 and corroborated) else "medium" if (strength >= 0.5 or corroborated) else "low"
            hyps.append({"category": cat, "rule": rule_id, "strength": round(float(strength), 3), "confidence": conf,
                         "justification": why, "supporting_evidence": evidence, "ml_corroboration": corroborated,
                         "mitre": ([{"id": m, "name": MITRE[m][0], "tactic": MITRE[m][1], "tactic_id": MITRE[m][2],
                                     "note": "Possible mapping; behaviour matches the rule, technique not confirmed."}
                                    for m in (mitre or [])]),
                         "confirmed": False})

        # ---- Port scan: many distinct ports (per source->host if IPs exist) with tiny flows
        if ctx.has_ip:
            hp = defaultdict(set)
            for f in (ctx.window_flows or flows):
                if f.src_ip in srcs:
                    hp[(f.src_ip, f.dst_ip)].add(f.dst_port)
            (key, pset) = max(hp.items(), key=lambda kv: len(kv[1])) if hp else (None, set())
            nports = len(pset)
        else:
            key, nports = None, len(ports)
        # Without IP columns "distinct ports in this cluster" cannot distinguish one scanner from many unrelated sources,
        # so the rule is only trusted there when the supervised model independently votes PortScan.
        scan_trusted = ctx.has_ip or votes.get("PortScan", 0) / n >= 0.3
        if nports >= cfg["scan_min_ports"] and tiny_share >= 0.6 and scan_trusted:
            add("Port Scan", clamp(0.45 + nports / (cfg["scan_min_ports"] * 8), 0, 1), "port_scan_many_ports",
                f"{nports} distinct destination ports probed" + (f" by {key[0]} on {key[1]}" if key else "")
                + f" with {tiny_share:.0%} tiny flows (<=3 packets).",
                {"distinct_ports": nports, "tiny_flow_share": round(tiny_share, 3)}, ["T1046"], "PortScan")

        # ---- Flood: many tiny/SYN-dominant flows to few ports (DoS if few sources, DDoS if many)
        syn_dom = sum(1 for f in flows if f.features.get("syn_per_packet", 0) >= 0.4) / n
        concentrated = len(ports) <= 3
        if n >= cfg["flood_min_flows"] and concentrated and (tiny_share >= cfg["flood_tiny_share"] or syn_dom >= 0.5):
            many = len(srcs) >= cfg["ddos_min_sources"]
            add("DDoS (possible)" if many else "DoS (possible)", clamp(0.5 + n / (cfg["flood_min_flows"] * 10), 0, 1),
                "flood_few_ports_many_flows",
                f"{n} short flows concentrated on {len(ports)} port(s)" + (f" from {len(srcs)} distinct sources" if srcs else "")
                + f"; SYN-dominant share {syn_dom:.0%}.",
                {"flows": n, "ports": list(ports)[:3], "sources": len(srcs), "syn_dominant_share": round(syn_dom, 3)},
                ["T1498"], "DDoS" if many else "DoS")
        else:
            heavy = [f for f in flows if f.features.get("packets_per_sec", 0) > 1e4]
            if n >= cfg["flood_min_flows"] and concentrated and len(heavy) / n > 0.5:
                add("DoS (possible)", 0.5, "flood_high_rate", f"{len(heavy)} of {n} flows exceed 10,000 packets/s on {len(ports)} port(s).",
                    {"high_rate_flows": len(heavy)}, ["T1499"], "DoS")

        # ---- Slow-rate DoS: long flows with almost no data, web ports
        slow = [f for f in flows if f.features.get("flow_duration_s", 0) >= cfg["slow_min_duration_s"]
                and f.features.get("total_bytes", 0) <= cfg["slow_max_bytes"]]
        if len(slow) >= cfg["slow_min_flows"] and sum(1 for f in slow if f.dst_port in WEB_PORTS) / len(slow) > 0.5:
            add("Slow-rate DoS (possible)", clamp(0.4 + len(slow) / 100, 0, 0.9), "slow_dos_long_idle_web",
                f"{len(slow)} long-lived web connections (>= {cfg['slow_min_duration_s']}s) carrying <= {cfg['slow_max_bytes']} bytes.",
                {"slow_flows": len(slow)}, ["T1499"], "DoS")

        # ---- Brute-force-like: many similar short connections to an authentication service
        for port, name in AUTH_PORTS.items():
            fl = [f for f in flows if f.dst_port == port]
            if len(fl) >= cfg["brute_min_flows"]:
                cv = _cv([f.total_packets for f in fl])
                if cv <= cfg["brute_max_cv"]:
                    add(f"Brute force on {name} (possible)", clamp(0.45 + len(fl) / 200, 0, 0.9), f"brute_force_like_{port}",
                        f"{len(fl)} similar short connections to {name} (port {port}); packet-count variation {cv:.2f}.",
                        {"port": port, "flows": len(fl), "packet_count_cv": round(cv, 3)}, ["T1110"],
                        "Brute Force")

        # ---- Generic repeated connection attempts
        used_ports = {h["supporting_evidence"].get("port") for h in hyps}
        for port, c in ports.items():
            if c >= cfg["repeat_min_flows"] and port not in used_ports and not hyps:
                add("Repeated connection attempts", clamp(0.3 + c / 300, 0, 0.6), "repeated_connections",
                    f"{c} flows to port {port}; pattern is too weak to name a specific attack.",
                    {"port": port, "flows": c})
                break

        # ---- ML-only families (no rule can justify them from flow metadata)
        fam, cnt = top_vote
        if fam in ML_ONLY_FAMILIES and cnt / n >= 0.3 and not any(h["ml_corroboration"] for h in hyps):
            hyps.append({"category": f"{fam} (ML-suggested)", "rule": "ml_family_vote", "strength": 0.0,
                         "confidence": "low", "justification": f"Supervised classifier votes for {ML_ONLY_FAMILIES[fam]} on {cnt}/{n} flows. "
                         "No rule-based evidence supports it, so no MITRE technique is asserted.",
                         "supporting_evidence": {"ml_votes": cnt}, "ml_corroboration": True, "mitre": [], "confirmed": False})

        hyps.sort(key=lambda h: -h["strength"])
        rule_strength = hyps[0]["strength"] if hyps else 0.0
        # Headline: if the supervised model strongly votes for a family that no rule corroborates, show that (labelled ML-suggested)
        # instead of a weak generic rule. Evidence strength still comes from RULES ONLY (no double counting of the ML score).
        ml_h = [h for h in hyps if h["rule"] == "ml_family_vote"]
        if ml_h and cnt / n >= 0.5 and (rule_strength < 0.6 or not hyps[0]["ml_corroboration"]):
            hyps.remove(ml_h[0]); hyps.insert(0, ml_h[0])
        for h in hyps:
            add_finding(res, h["rule"], h["category"], h["justification"], severity_from_strength(h["strength"]), h["supporting_evidence"])
        top = hyps[0] if hyps else None
        res.evidence_strength = rule_strength
        res.severity = severity_from_strength(rule_strength) if hyps else "info"
        res.status = "completed_with_findings" if hyps else "completed"
        res.data = {"hypotheses": hyps, "top_category": top["category"] if top else "Unclassified",
                    "ml_family_votes": dict(votes.most_common(5)),
                    "indicator_ids": [h["rule"] for h in hyps if h["strength"] > 0]}
        res.summary = (f"Possible pattern: {top['category']} (confidence {top['confidence']}, unconfirmed)." if top
                       else "No attack pattern rule matched; behaviour is unclassified.")
        res.explanation = ("Each hypothesis comes from an explicit rule (see 'justification'). MITRE ATT&CK mappings are "
                           "suggestions attached only when the rule conditions hold; nothing here is a confirmed technique.")
        return res
