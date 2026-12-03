import { useState } from "react";
import { h, download } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Badge, Err, Pager, Table, fmtTs } from "../ui.jsx";

const NEXT = { new: ["acknowledged", "investigating", "false_positive"], acknowledged: ["investigating", "resolved", "false_positive"], investigating: ["resolved", "false_positive"], resolved: [], false_positive: [] };

export default function AlertsPage({ role, onOpenInvestigation, legacy, scope = {} }) {
  const [f, setF] = useState({ status: "", severity: "", category: "", ip: "", q: "", date_from: "", date_to: "", mode: "", page: 1 });
  const [view, setView] = useState("lifecycle");
  const [msg, setMsg] = useState("");
  const alerts = useResource(() => h.get("/threat-alerts/", { ...f, ...scope, page_size: 15, ordering: "risk" }), [JSON.stringify(f), scope.dataset, scope.job]);
  const set = (p) => setF((x) => ({ ...x, page: 1, ...p }));
  const canAct = role === "analyst" || role === "admin";
  const move = async (a, to) => {
    let note = "";
    if (to === "resolved" || to === "false_positive") { note = window.prompt(to === "resolved" ? "Resolution note (required):" : "Why is this a false positive? (required):") || ""; if (!note.trim()) return; }
    try { await h.request("POST", `/threat-alerts/${a.id}/transition/?dataset=${encodeURIComponent(scope.dataset || "")}&job=${encodeURIComponent(scope.job || "")}`, { body: { to, note } }); alerts.reload(); setMsg(""); } catch (e) { setMsg(e.message); }
  };
  const qs = Object.entries({ ...f, ...scope }).filter(([k, v]) => v && k !== "page").map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
  return (
    <>
      <div className="toolbar"><button className={view === "lifecycle" ? "nav-tab active" : "nav-tab"} onClick={() => setView("lifecycle")}>Alerts (lifecycle)</button>
        <button className={view === "legacy" ? "nav-tab active" : "nav-tab"} onClick={() => setView("legacy")}>Legacy scored alerts (CICIDS API)</button></div>
      {view === "legacy" ? legacy : (
        <section className="card"><h2>Alerts</h2>
          <p className="small muted">Lifecycle: New → Acknowledged → Investigating → Resolved. Alerts are triage priorities for human review; nothing is blocked or isolated automatically.</p>
          <div className="toolbar">
            <select value={f.status} onChange={(e) => set({ status: e.target.value })}><option value="">Any status</option>{Object.keys(NEXT).map((s) => <option key={s}>{s}</option>)}</select>
            <select value={f.severity} onChange={(e) => set({ severity: e.target.value })}><option value="">Any severity</option>{["Critical", "High", "Medium", "Low"].map((s) => <option key={s}>{s}</option>)}</select>
            <select value={f.mode} onChange={(e) => set({ mode: e.target.value })}><option value="">Any mode</option>{["dataset", "live", "pcap_replay", "synthetic_test", "cloud"].map((s) => <option key={s}>{s}</option>)}</select>
            <input placeholder="Search alerts" value={f.q} onChange={(e) => set({ q: e.target.value })} /><input placeholder="Attack category" value={f.category} onChange={(e) => set({ category: e.target.value })} /><input placeholder="IP address" value={f.ip} onChange={(e) => set({ ip: e.target.value })} />
            <input type="date" value={f.date_from} onChange={(e) => set({ date_from: e.target.value })} aria-label="from" /><input type="date" value={f.date_to} onChange={(e) => set({ date_to: e.target.value })} aria-label="to" />
            <button className="btn btn-small" onClick={() => download(`/exports/alerts/?${qs}`, "alerts.csv")}>Export CSV</button>
          </div>
          {msg && <div className="notice notice-error" role="alert">{msg}</div>}<Err error={alerts.error} />
          <Table rows={alerts.data?.results} empty="No alerts match. Process a dataset or start monitoring." onRow={(a) => a.investigation_id && onOpenInvestigation(a.investigation_id)} cols={[
            { h: "ID", f: (a) => a.id }, { h: "Detected", f: (a) => fmtTs(a.detected_at) }, { h: "Source IP", f: (a) => a.source_ip || "n/a" }, { h: "Destination", f: (a) => `${a.destination_ip || "n/a"}:${a.destination_port ?? "-"}` },
            { h: "Category", f: (a) => a.category }, { h: "Dataset / job", f: (a) => `${a.dataset_id ?? "-"} / ${a.job_id ?? "-"}` }, { h: "Risk", cls: "num", f: (a) => a.risk_score }, { h: "Severity", f: (a) => <Badge sev={a.severity} /> }, { h: "Detection source", f: (a) => `${a.detection_source} (${a.mode})` },
            { h: "Status", f: (a) => a.status }, { h: "Flows", cls: "num", f: (a) => a.flow_count },
            { h: "Actions", f: (a) => <div className="row-actions">{NEXT[a.status].map((to) => <button key={to} disabled={!canAct} className="btn btn-small" onClick={(e) => { e.stopPropagation(); move(a, to); }}>{to === "acknowledged" ? "Acknowledge" : to === "investigating" ? "Investigate" : to === "false_positive" ? "False positive" : "Resolve"}</button>)}</div> }]} />
          <Pager data={alerts.data} page={f.page} onPage={(p) => setF({ ...f, page: p })} />
        </section>)}
    </>
  );
}
