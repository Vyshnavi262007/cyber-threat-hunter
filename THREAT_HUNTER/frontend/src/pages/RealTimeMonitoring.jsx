import { useEffect, useRef, useState } from "react";
import { h, streamEvents } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Badge, Err, Stat, Table, fmtTs, num, usePoll } from "../ui.jsx";

export default function RealTimeMonitoring({ role }) {
  const caps = useResource(() => h.get("/monitoring/capabilities/"), []);
  const status = useResource(() => h.get("/monitoring/status/"), []);
  const [cfg, setCfg] = useState({ kind: "synthetic_test", interface: "", pcap_name: "", scenario: "mixed", bpf_filter: "", authorised: false });
  const [events, setEvents] = useState({ alerts: [], flows: [], state: "closed" });
  const [live, setLive] = useState(null);
  const [msg, setMsg] = useState("");
  const abort = useRef(null);
  const admin = role === "admin";
  const st = (events.state === "open" && live) || status.data || live || {};   // polled status takes over when the stream is not open
  const active = !!st.active;
  usePoll(status.reload, 4000, true);

  useEffect(() => {
    abort.current = streamEvents("/monitoring/stream/", (ev) => {
      if (ev.type === "stats" || ev.type === "status") setLive(ev.data);
      if (ev.type === "alert") setEvents((e) => ({ ...e, alerts: [ev.data, ...e.alerts.filter((a) => a.id !== ev.data.id)].slice(0, 50) }));
      if (ev.type === "flows") setEvents((e) => ({ ...e, flows: [...ev.data.sample.map((x) => ({ ...x, source_type: ev.data.source_type })), ...e.flows].slice(0, 30) }));
    }, (state) => setEvents((e) => ({ ...e, state })));
    return () => abort.current && abort.current();
  }, []);

  const start = async () => {
    setMsg("");
    try { setLive(await h.request("POST", "/monitoring/start/", { body: { ...cfg, interface: cfg.interface || undefined, pcap_name: cfg.pcap_name || undefined, bpf_filter: cfg.bpf_filter || undefined }, timeoutMs: 20000 })); setEvents((e) => ({ ...e, alerts: [], flows: [] })); }
    catch (e) { setMsg(e.message); }
  };
  const stop = async () => { try { setLive(await h.request("POST", "/monitoring/stop/", { body: {}, timeoutMs: 30000 })); } catch (e) { setMsg(e.message); } };

  const sev = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  events.alerts.forEach((a) => { sev[a.severity] = (sev[a.severity] || 0) + 1; });
  const isLive = cfg.kind === "live";
  const c = caps.data?.capabilities;
  const bannerCls = st.source_type === "live" ? "notice" : "notice notice-warn";
  return (
    <>
      <section className="card"><h2>Real-time monitoring mode</h2>
        <div className={bannerCls} role="status"><b>{st.label || "No session running"}</b>{st.source_type && st.source_type !== "live" && " - this is NOT live network traffic."}</div>
        <p className="small muted">{caps.data?.privacy} {caps.data?.authorisation}</p>
        {c && <p className="small">OS: <b>{c.os}</b> · live capture possible: <b>{String(c.live_capture_possible)}</b> · elevated privileges: <b>{String(c.is_admin)}</b> · Scapy: {String(c.scapy_installed)}{c.npcap_installed !== null && ` · Npcap: ${c.npcap_installed}`}</p>}
        {(c?.notes || []).map((n) => <div key={n} className="notice notice-warn small">{n}</div>)}
        <Err error={caps.error} />
        <div className="toolbar">
          <select value={cfg.kind} onChange={(e) => setCfg({ ...cfg, kind: e.target.value })} disabled={active} aria-label="Source">
            <option value="synthetic_test">Local test mode (synthetic traffic)</option><option value="pcap_file">Replay recorded PCAP</option><option value="live">Live capture (authorised interface)</option>
          </select>
          {isLive && <select value={cfg.interface} onChange={(e) => setCfg({ ...cfg, interface: e.target.value })} disabled={active} aria-label="Network interface">
            <option value="">Select interface…</option>{(caps.data?.interfaces || []).map((i) => <option key={i.id} value={i.id}>{i.name}{i.description ? ` - ${i.description}` : ""}{i.ip ? ` (${i.ip})` : ""}</option>)}</select>}
          {isLive && <input placeholder="Optional BPF filter, e.g. tcp port 443" value={cfg.bpf_filter} onChange={(e) => setCfg({ ...cfg, bpf_filter: e.target.value })} disabled={active} />}
          {cfg.kind === "pcap_file" && <select value={cfg.pcap_name} onChange={(e) => setCfg({ ...cfg, pcap_name: e.target.value })} disabled={active} aria-label="PCAP file"><option value="">Select PCAP…</option>{(caps.data?.pcaps || []).map((p) => <option key={p.name}>{p.name}</option>)}</select>}
          {cfg.kind === "synthetic_test" && <select value={cfg.scenario} onChange={(e) => setCfg({ ...cfg, scenario: e.target.value })} disabled={active} aria-label="Scenario"><option value="mixed">mixed</option><option value="scan">port scan</option><option value="flood">SYN flood</option><option value="bruteforce">brute-force-like</option></select>}
          <button className="btn btn-primary" onClick={start} disabled={!admin || active || (isLive && (!cfg.authorised || !cfg.interface))}>Start monitoring</button>
          <button className="btn" onClick={stop} disabled={!admin || !active}>Stop monitoring</button>
        </div>
        {isLive && <label className="small"><input type="checkbox" checked={cfg.authorised} onChange={(e) => setCfg({ ...cfg, authorised: e.target.checked })} disabled={active} /> I confirm I am authorised to monitor this network/interface. Only packet headers and payload lengths are used; payloads are never stored.</label>}
        {!admin && <p className="small muted">Starting/stopping capture requires the admin role.</p>}
        {msg && <div className="notice notice-error" role="alert">{msg}</div>}
        {st.status === "failed" && <div className="notice notice-error" role="alert"><b>Capture failed:</b> {st.error} {st.error_hint && <div className="small">{st.error_hint}</div>}</div>}
      </section>
      <section className="card"><h2>Live statistics <span className="small muted">stream: {events.state}</span></h2>
        <div className="stats">
          <Stat label="Capture state" value={st.state || (st.status || "STOPPED").toUpperCase()} /><Stat label="Interface / source" value={st.interface || st.provider || "-"} />
          <Stat label="Packets captured" value={num(st.packets_captured)} hint={st.frames_malformed ? `${num(st.frames_malformed)} malformed` : undefined} /><Stat label="Flows generated" value={num(st.flows_generated)} />
          <Stat label="Packets processed" value={num(st.packets_processed)} /><Stat label="Flows analysed" value={num(st.flows_analysed)} /><Stat label="Benign" value={num(st.benign)} /><Stat label="Suspicious" value={num(st.suspicious)} />
          <Stat label="Alerts" value={num(st.alerts)} /><Stat label="High-risk" value={num(st.high_risk)} />
          <Stat label="Processing latency" value={`${st.processing_latency_ms_avg ?? 0} ms avg`} /><Stat label="Throughput" value={`${st.throughput_flows_per_second ?? st.throughput_packets_per_second ?? 0}/s`} /><Stat label="Last processed" value={st.last_processed ? fmtTs(st.last_processed) : "-"} /><Stat label="Duration" value={`${st.duration_seconds ?? 0}s`} /><Stat label="Analysis queue / dropped batches" value={`${st.queue_depth ?? 0} / ${st.dropped_batches ?? 0}`} /><Stat label="Capture queue drops" value={num(st.provider_queue_dropped)} />
        </div>
        <h3>Severity distribution (alerts in this view)</h3>
        <div className="stats">{Object.entries(sev).map(([k, v]) => <Stat key={k} label={k} value={v} />)}</div>
      </section>
      <div className="split">
        <section className="card"><h2>Live alert stream</h2>
          <Table rows={events.alerts} empty="No alerts yet in this session." cols={[
            { h: "Time", f: (a) => fmtTs(a.detected_at) }, { h: "Severity", f: (a) => <Badge sev={a.severity} /> }, { h: "Risk", cls: "num", f: (a) => a.risk_score.toFixed(1) },
            { h: "Category", f: (a) => a.category }, { h: "Source", f: (a) => a.source_ip || "multiple" }, { h: "Target", f: (a) => `${a.destination_ip || ""}:${a.destination_port ?? ""}` }, { h: "Flows", cls: "num", f: (a) => a.flow_count }]} />
        </section>
        <section className="card"><h2>Recent flows</h2>
          <Table rows={events.flows} empty="No flows yet." cols={[{ h: "Source", f: (f) => f.src || "-" }, { h: "Dest", f: (f) => `${f.dst || "-"}:${f.dport}` }, { h: "Family", f: (f) => (f.attack ? f.family : "benign/other") }, { h: "Origin", f: (f) => f.source_type }]} />
        </section>
      </div>
    </>
  );
}
