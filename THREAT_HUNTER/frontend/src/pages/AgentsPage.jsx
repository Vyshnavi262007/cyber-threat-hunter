import { useState } from "react";
import { h } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Badge, Err, Json, Table, fmtTs, num } from "../ui.jsx";

export default function AgentsPage({ role, scope = {} }) {
  const agents = useResource(() => h.get("/agents/", scope), [scope.dataset, scope.job]);
  const hist = useResource(() => h.get("/agents/executions/", { ...scope, page_size: 8 }), [scope.dataset, scope.job]);
  const [run, setRun] = useState({ busy: false, error: "", result: null });
  const exec = async () => {
    setRun({ busy: true, error: "", result: null });
    try { const r = await h.request("POST", "/agents/run/", { body: scope.job ? { job_id: scope.job } : {}, timeoutMs: 120000 }); setRun({ busy: false, error: "", result: r }); agents.reload(); hist.reload(); }
    catch (e) { setRun({ busy: false, error: e.message, result: null }); }
  };
  const canRun = role === "analyst" || role === "admin";
  const d = agents.data;
  return (
    <>
      <section className="card"><h2>Six-agent workflow</h2>
        <p className="muted small">{d?.note}</p>
        <p className="small">Gemini: <b>{d?.gemini?.configured ? `configured (${d.gemini.model})` : "not configured - deterministic investigation text"}</b> · Threat intelligence: <b>{d?.threat_intel?.configured ? "configured" : "External threat intelligence is not configured."}</b></p>
        <button className="btn btn-primary" onClick={exec} disabled={!canRun || run.busy}>{run.busy ? "Running workflow…" : "Run Agent Workflow"}</button>
        <span className="small muted"> Runs the real orchestrator over stored flagged flows (parallel analysis agents → risk → investigation).</span>
        {run.error && <div className="notice notice-error" role="alert">{run.error}</div>}
        {run.result && <div className="notice">Executed {run.result.workflows.length} workflow(s) over {num(run.result.flows_considered)} flows · alerts created {run.result.alerts_created}, updated {run.result.alerts_updated}. {run.result.note}</div>}
        {run.result?.workflows?.map((w) => { const risk = w.agents.find((a) => a.agent_id === "risk_assessment"); return (
          <details key={w.id} className="small" open={run.result.workflows.length === 1}>
            <summary><b>Workflow #{w.id}</b> · status <b>{w.status}</b> · severity <b>{risk?.output?.severity ?? risk?.severity ?? "n/a"}</b>{risk?.output?.risk_score != null && <> · risk score {risk.output.risk_score}</>} · {w.duration_ms} ms · {w.agents.length} agents</summary>
            <Table rows={w.agents} empty="No agent records." cols={[{ h: "Agent", f: (a) => a.agent_name }, { h: "Status", f: (a) => a.status }, { h: "Severity", f: (a) => a.severity }, { h: "Summary", f: (a) => a.summary }]} />
            <Json value={w.agents.map((a) => ({ agent: a.agent_id, status: a.status, error: a.error || undefined, output: a.output }))} />
          </details>); })}
        <Err error={agents.error} />
      </section>
      <div className="platform-panel" style={{ display: "grid", gap: 12, gridTemplateColumns: "repeat(auto-fit,minmax(360px,1fr))" }}>
        {(d?.agents || []).map((a) => { const r = a.last_run; return (
          <section className="card" key={a.id}><h2>{a.name}</h2><p className="small muted">{a.responsibility}</p>
            <p className="small">Status: <b>{r ? r.status : "never run"}</b>{r && <> · severity <b>{r.severity}</b> · {r.duration_ms} ms · attempts {r.attempts} · dataset #{r.dataset_id ?? "-"} · job #{r.job_id ?? "-"}</>}<br />Last execution: {r ? fmtTs(r.finished_at) : "-"} · runs {a.runs_total} (failed {a.runs_failed})</p>
            {r?.error && <div className="notice notice-error small">Error: {r.error}</div>}
            {r && <><p>{r.summary}</p><p className="small muted">{r.explanation}</p>
              {r.findings.slice(0, 5).map((f) => <div key={f.id} className="small"><Badge sev={f.severity === "info" ? "Low" : f.severity[0].toUpperCase() + f.severity.slice(1)} /> <b>{f.title}</b> - {f.detail}</div>)}
              <Json value={{ input: r.input_summary, evidence: r.output }} /></>}
          </section>); })}
      </div>
      <section className="card"><h2>Execution history</h2><Err error={hist.error} />
        <Table rows={hist.data?.results} empty="No workflow executed yet." cols={[{ h: "Execution", f: (w) => <code>{w.execution_id.slice(0, 10)}</code> }, { h: "Trigger", f: (w) => w.trigger }, { h: "Dataset / job", f: (w) => `${w.dataset_id ?? "-"} / ${w.job_id ?? "-"}` }, { h: "Status", f: (w) => w.status },
          { h: "Started", f: (w) => fmtTs(w.started_at) }, { h: "Duration", cls: "num", f: (w) => `${w.duration_ms} ms` }, { h: "Agents", f: (w) => w.agents.map((a) => `${a.agent_id.split("_")[0]}:${a.status.replace("completed_with_findings", "findings")}`).join(" · ") }]} />
      </section>
    </>
  );
}
