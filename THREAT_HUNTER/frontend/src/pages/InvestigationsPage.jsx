import { useEffect, useState } from "react";
import { h, download } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Badge, Err, Json, Pager, Table, fmtTs } from "../ui.jsx";

export default function InvestigationsPage({ role, selectedId, onSelect, scope = {} }) {
  const [filters, setFilters] = useState({ status: "", severity: "", q: "", page: 1 });
  const list = useResource(() => h.get("/investigations/", { ...scope, ...filters, page_size: 20 }), [scope.dataset, scope.job, JSON.stringify(filters)]);
  const setFilter = (patch) => setFilters((current) => ({ ...current, page: 1, ...patch }));
  const detail = useResource(() => h.get(`/investigations/${selectedId}/`, scope), [selectedId, scope.dataset, scope.job], selectedId != null);
  const [note, setNote] = useState(""); const [busy, setBusy] = useState(false); const [msg, setMsg] = useState(""); const [assignee,setAssignee]=useState("");
  const d = detail.data;
  useEffect(()=>{setAssignee(d?.assigned_to ? String(d.assigned_to) : "");},[d?.id,d?.assigned_to]);
  const canAct = role === "analyst" || role === "admin";
  useEffect(() => { setMsg(""); }, [selectedId]);
  const addNote = async () => { if (!note.trim()) return; try { await h.request("POST", `/investigations/${selectedId}/notes/?dataset=${encodeURIComponent(scope.dataset || "")}&job=${encodeURIComponent(scope.job || "")}`, { body: { text: note } }); setNote(""); detail.reload(); } catch (e) { setMsg(e.message); } };
  const rerun = async () => { setBusy(true); setMsg(""); try { await h.request("POST", `/investigations/${selectedId}/rerun/?dataset=${encodeURIComponent(scope.dataset || "")}&job=${encodeURIComponent(scope.job || "")}`, { body: {}, timeoutMs: 120000 }); detail.reload(); } catch (e) { setMsg(e.message); } finally { setBusy(false); } };
  const updateInvestigation = async (patch) => { try { await h.request("PATCH", `/investigations/${selectedId}/`, { body: patch }); detail.reload(); list.reload(); setMsg(""); } catch(e) { setMsg(e.message); } };
  const selectedWorkflow = (d?.observed_workflows || []).find((w) => scope.job && String(w.job_id) === String(scope.job))
    || (d?.observed_workflows || []).find((w) => !scope.job || String(w.dataset_id) === String(scope.dataset))
    || null;
  const workflowId = selectedWorkflow?.id || d?.workflow_id;
  const wf = useResource(() => h.get(`/agents/executions/${workflowId}/`, scope), [workflowId, scope.dataset, scope.job], !!workflowId);
  return (
    <div className="split">
      <section className="card"><h2>Investigations</h2>
        <div className="toolbar"><input placeholder="Search investigations" value={filters.q} onChange={(e) => setFilter({ q: e.target.value })} />
          <select value={filters.status} onChange={(e) => setFilter({ status: e.target.value })}><option value="">Any status</option><option value="open">Open</option><option value="in_progress">In progress</option><option value="closed">Closed</option></select>
          <select value={filters.severity} onChange={(e) => setFilter({ severity: e.target.value })}><option value="">Any severity</option>{["Critical", "High", "Medium", "Low"].map((x) => <option key={x}>{x}</option>)}</select></div>
        <Err error={list.error} />
        <Table rows={list.data?.results} empty="No investigations yet - they are created with alerts." onRow={(i) => onSelect(i.id)} cols={[
          { h: "ID", f: (i) => i.id }, { h: "Incident", f: (i) => i.title }, { h: "Dataset / job", f: (i) => `${i.dataset_id ?? "-"} / ${i.job_id ?? "-"}` }, { h: "Severity", f: (i) => <Badge sev={i.severity} /> }, { h: "Risk", cls: "num", f: (i) => i.risk?.score }, { h: "Status", f: (i) => i.status }]} />
      </section>
      <aside className="card detail-card">
        {!selectedId && <p className="empty">Select an investigation.</p>}
        <Err error={detail.error} />
        {d && <>
          <h2>{d.title}</h2>
          <p><Badge sev={d.alert.severity} /> risk <b>{d.alert.risk_score}/100</b> · alert #{d.alert_id} ({d.alert.status}) · investigation {d.status} · dataset #{d.dataset_id ?? "-"} · primary job #{d.job_id ?? "-"}</p>
          <p>{d.summary}</p>
          <h3>Timeline</h3><ul>{d.timeline.map((t, i) => <li key={i} className="small">{t.ts ? fmtTs(t.ts) : fmtTs(t.ts_iso)} · <b>{t.source}</b>: {t.event}</li>)}</ul>
          <h3>Attack hypotheses (all unconfirmed)</h3>
          {d.hypotheses.length ? d.hypotheses.map((x, i) => <div key={i} className="small"><b>{x.category}</b> - confidence {x.confidence}. {x.basis}{x.mitre.map((m) => <span key={m.id} className="badge badge-hyp"> {m.id} {m.name} ({m.tactic})</span>)}</div>) : <p className="small muted">No rule matched; behaviour is unclassified.</p>}
          <h3>Risk explanation</h3><p className="small">{d.risk.explanation}</p>
          {(d.risk.contributions || []).map((c) => <div key={c.component} className="evidence-row small">{c.component}: strength {c.strength} → {c.points} pts <span className="muted">({c.description})</span></div>)}
          <h3>Observed evidence &amp; ML results</h3>
          <p className="small">Sources: {(d.evidence.source_ips || []).join(", ") || "not recorded"} → {(d.evidence.destination_ips || []).join(", ") || "not recorded"} ports {(d.evidence.destination_ports || []).join(", ")} · {d.evidence.flow_count} evidence flows. Threat intel: {d.evidence.threat_intel?.message || d.evidence.threat_intel?.status}</p>
          {(d.evidence.traffic_indicators || []).map((t, i) => <div key={i} className="small">• {t}</div>)}
          <Json value={d.evidence.ml} />
          <h3>Agent findings</h3>{wf.data?.agents.map((a) => <div key={a.agent_id} className="small"><b>{a.agent_name}</b> [{a.status}, {a.duration_ms} ms]: {a.summary}</div>)}
          <h3>Narrative source: {d.llm?.source}{d.llm?.error_code ? ` (Gemini unavailable: ${d.llm.error_code})` : ""}</h3>
          {d.llm_sections && Object.keys(d.llm_sections).length ? <div className="ai-block small"><p><span className="badge badge-llm">Gemini-generated</span> {d.llm_sections.analyst_summary}</p>
            {["observed_evidence", "ml_predictions", "possible_explanations", "unconfirmed_hypotheses", "recommended_defensive_actions"].map((k) => <div key={k}><b>{k.replace(/_/g, " ")}</b><ul>{(d.llm_sections[k] || []).map((x, i) => <li key={i}>{x}</li>)}</ul></div>)}</div>
            : <p className="small muted">Deterministic summary only - no LLM text. {d.llm?.note}</p>}
          <div className="toolbar"><button className="btn btn-small" onClick={rerun} disabled={!canAct || busy}>{busy ? "Re-running…" : "Re-run agent workflow"}</button>
            {canAct && <><label className="small">Assigned user ID <input type="number" min="1" value={assignee} onChange={e=>setAssignee(e.target.value)} placeholder="Unassigned" style={{width:120}} /></label><button className="btn btn-small" onClick={()=>updateInvestigation({assigned_to:assignee || null})}>Save assignment</button>
            <label className="small">Status <select value={d.status} onChange={e=>updateInvestigation({status:e.target.value})}><option value="open">Open</option><option value="in_progress">In progress</option><option value="closed">Closed</option></select></label></>}</div>
          <h3>Recommended response (proposals - none executed automatically)</h3>
          <ul>{d.recommended_actions.map((a) => <li key={a.id} className="small">{a.action} {a.requires_approval && <span className="badge badge-hyp">requires analyst approval</span>}</li>)}</ul>
          <h3>Analyst notes</h3>{d.notes.map((n) => <div key={n.id} className="small"><b>{n.author}</b> {fmtTs(n.created_at)}: {n.text}</div>)}
          {canAct && <div className="toolbar"><input value={note} placeholder="Add a note" onChange={(e) => setNote(e.target.value)} style={{ flex: 1 }} /><button className="btn btn-small btn-primary" onClick={addNote}>Add</button></div>}
          {msg && <div className="notice notice-error">{msg}</div>}
          <h3>Report</h3><div className="toolbar">{["md", "html", "json"].map((f) => <button key={f} className="btn btn-small" onClick={() => download(`/investigations/${d.id}/report/?format=${f}&dataset=${encodeURIComponent(scope.dataset || "")}&job=${encodeURIComponent(scope.job || "")}`, `incident_${d.alert_id}.${f}`)}>Export .{f}</button>)}</div>
        </>}
      </aside>
    </div>
  );
}
