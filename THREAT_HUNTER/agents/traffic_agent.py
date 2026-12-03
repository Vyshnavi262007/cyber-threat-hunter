"""Agent 1 - Network Traffic Analysis: behaviour of the observed flows (who talks to whom, how often, how much)."""
import statistics
from collections import Counter, defaultdict

from .base import (AUTH_PORTS, COMMON_PORTS, AgentResult, AnalysisContext, BaseAgent, add_finding, clamp,
                   ip_scope, severity_from_strength)

# Documented thresholds (override through ctx.config["traffic"]).
DEFAULTS = {"scan_min_ports": 15, "repeat_min_flows": 20, "burst_factor": 5.0, "burst_min_flows_per_s": 50.0,
            "tiny_flow_packets": 3, "tiny_flow_share": 0.7, "top_n": 5}
PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


class NetworkTrafficAgent(BaseAgent):
    agent_id = "network_traffic"
    name = "Network Traffic Analysis Agent"
    responsibility = ("Analyses flow behaviour: IPs, ports, protocols, connection frequency, packet/byte volumes, "
                      "durations, unusual ports, repeated connection attempts and bursts.")

    def analyze(self, ctx: AnalysisContext, upstream):
        cfg = {**DEFAULTS, **ctx.config.get("traffic", {})}
        res = AgentResult(self.agent_id, self.name)
        flows = ctx.flows
        if not flows:
            res.status, res.summary = "skipped", "No flows supplied."
            return res
        scope_flows = ctx.window_flows or flows
        n = len(flows)
        pk = [f.features.get("total_packets", 0) for f in flows]
        by = [f.features.get("total_bytes", 0) for f in flows]
        dur = [f.features.get("flow_duration_s", 0) for f in flows]
        proto = Counter(PROTO.get(f.protocol, "unknown") if f.protocol is not None else "not_recorded" for f in flows)
        ports = Counter(f.dst_port for f in flows)
        summary = {"flows": n, "total_packets": float(sum(pk)), "total_bytes": float(sum(by)),
                   "mean_duration_s": round(statistics.fmean(dur), 4), "median_packets": float(statistics.median(pk)),
                   "protocols": dict(proto), "top_destination_ports": ports.most_common(cfg["top_n"]),
                   "ip_fields_available": ctx.has_ip}
        indicators = []
        strength_parts = []

        tiny = sum(1 for f in flows if f.total_packets <= cfg["tiny_flow_packets"]) / n
        syn_only = sum(1 for f in flows if f.features.get("syn_per_packet", 0) >= 0.4 and f.total_packets <= 3) / n
        rst = sum(1 for f in flows if f.features.get("rst_per_packet", 0) > 0) / n
        summary.update({"tiny_flow_share": round(tiny, 3), "syn_dominant_flow_share": round(syn_only, 3),
                        "reset_flow_share": round(rst, 3)})

        # ---- port-based indicators (work without IP columns)
        uncommon = [p for p in ports if p not in COMMON_PORTS and p > 1023]
        if uncommon and sum(ports[p] for p in uncommon) / n > 0.5 and len(ports) <= 5:
            indicators.append(self._ind("unusual_port_concentration", 0.25,
                                        f"{sum(ports[p] for p in uncommon)} of {n} flows target uncommon port(s) "
                                        f"{sorted(uncommon)[:5]}", {"ports": sorted(uncommon)[:5]}))
        distinct_ports = len(ports)
        if distinct_ports >= cfg["scan_min_ports"] and tiny >= cfg["tiny_flow_share"]:
            indicators.append(self._ind("many_ports_tiny_flows", clamp(distinct_ports / (cfg["scan_min_ports"] * 4), 0.4, 1.0),
                                        f"{distinct_ports} distinct destination ports probed with mostly tiny flows "
                                        f"({tiny:.0%} have <= {cfg['tiny_flow_packets']} packets)", {"distinct_ports": distinct_ports}))
        if syn_only > 0.6 and n >= cfg["repeat_min_flows"]:
            indicators.append(self._ind("syn_dominant_flows", clamp(0.4 + syn_only / 2, 0, 1),
                                        f"{syn_only:.0%} of {n} flows are connection attempts (SYN-dominant, <=3 packets)", {}))
        if rst > 0.5 and n >= 10:
            indicators.append(self._ind("high_reset_share", 0.35, f"{rst:.0%} of flows contain TCP RST (refused/aborted connections)", {}))
        sens = [(p, c) for p, c in ports.items() if p in AUTH_PORTS and c >= cfg["repeat_min_flows"]]
        for p, c in sens:
            indicators.append(self._ind(f"repeated_attempts_port_{p}", clamp(c / (cfg["repeat_min_flows"] * 3), 0.35, 0.9),
                                        f"{c} flows to {AUTH_PORTS[p]} (port {p})", {"port": p, "flows": c}))

        # ---- IP-aware indicators (only when IP fields exist; never invented)
        talkers = {}
        if ctx.has_ip:
            per_src = defaultdict(list)
            for f in scope_flows:
                if f.src_ip:
                    per_src[f.src_ip].append(f)
            involved = set(ctx.source_ips())
            for s in sorted(involved):
                fl = per_src.get(s, [])
                if not fl:
                    continue
                dsts = Counter((f.dst_ip, f.dst_port) for f in fl)
                uports = {f.dst_port for f in fl}
                uhosts = {f.dst_ip for f in fl if f.dst_ip}
                ts = sorted(f.start_ts for f in fl if f.start_ts)
                talkers[s] = {"scope": ip_scope(s), "flows": len(fl), "unique_dst_ports": len(uports),
                              "unique_dst_hosts": len(uhosts), "packets": float(sum(f.total_packets for f in fl)),
                              "bytes": float(sum(f.features.get("total_bytes", 0) for f in fl)),
                              "top_target": [list(map(str, k)) + [v] for k, v in dsts.most_common(1)]}
                host_ports = defaultdict(set)
                for f in fl:
                    host_ports[f.dst_ip].add(f.dst_port)
                worst = max(host_ports.items(), key=lambda kv: len(kv[1]))
                if len(worst[1]) >= cfg["scan_min_ports"]:
                    indicators.append(self._ind(f"scan_like_{s}", clamp(len(worst[1]) / (cfg["scan_min_ports"] * 4), 0.4, 1.0),
                                                f"{s} contacted {len(worst[1])} distinct ports on {worst[0]}",
                                                {"source": s, "target": worst[0], "ports": len(worst[1])}))
                (tgt, cnt) = dsts.most_common(1)[0]
                if cnt >= cfg["repeat_min_flows"]:
                    indicators.append(self._ind(f"repeat_connections_{s}", clamp(cnt / (cfg["repeat_min_flows"] * 5), 0.3, 0.9),
                                                f"{s} opened {cnt} flows to {tgt[0]}:{tgt[1]}", {"source": s, "flows": cnt}))
                if len(ts) >= 10:                                   # burst detection on 1-second buckets
                    b = Counter(int(t) for t in ts)
                    peak = max(b.values())
                    med = statistics.median(b.values())
                    if peak >= cfg["burst_min_flows_per_s"] and peak >= cfg["burst_factor"] * max(med, 1):
                        indicators.append(self._ind(f"burst_{s}", clamp(peak / (cfg["burst_min_flows_per_s"] * 6), 0.4, 1.0),
                                                    f"{s} peaked at {peak} new flows/second (median {med:.0f})", {"source": s, "peak_per_s": peak}))
            distinct_sources_to_one = defaultdict(set)
            for f in flows:
                if f.src_ip and f.dst_ip:
                    distinct_sources_to_one[(f.dst_ip, f.dst_port)].add(f.src_ip)
            for tgt, srcs in distinct_sources_to_one.items():
                if len(srcs) >= 20:
                    indicators.append(self._ind(f"many_sources_{tgt[0]}_{tgt[1]}", clamp(len(srcs) / 100, 0.4, 1.0),
                                                f"{len(srcs)} distinct sources target {tgt[0]}:{tgt[1]}", {"target": f"{tgt[0]}:{tgt[1]}", "sources": len(srcs)}))
        else:
            summary["note"] = "Dataset has no IP columns: per-IP frequency, burst and fan-out analysis is not available."

        for ind in indicators:
            add_finding(res, ind["id"], ind["id"].replace("_", " "), ind["detail"],
                        severity_from_strength(ind["strength"]), ind["evidence"])
        strength = clamp(max([i["strength"] for i in indicators] + [0]) + 0.05 * max(len(indicators) - 1, 0))
        res.evidence_strength, res.severity = round(strength, 3), severity_from_strength(strength) if indicators else "info"
        res.status = "completed_with_findings" if indicators else "completed"
        res.data = {"traffic_summary": summary, "indicators": indicators, "top_talkers": talkers}
        res.summary = (f"{n} flows analysed; {len(indicators)} suspicious traffic indicator(s)." if indicators
                       else f"{n} flows analysed; no rule-based suspicious traffic indicator crossed its threshold.")
        res.explanation = ("Indicators are produced by explicit, documented thresholds on flow statistics. They describe "
                           "behaviour, not intent: evidence strength is a heuristic 0-1 value, not a probability.")
        return res

    @staticmethod
    def _ind(iid, strength, detail, evidence):
        return {"id": iid, "strength": round(float(strength), 3), "detail": detail, "evidence": evidence}
