import { useEffect, useState } from "react";
import { api } from "../api.js";

function PanelError({error}) { return error ? <p className="error">{error.message || "Unable to load data."}</p> : null; }

export function AgentCenter() {
  const [data,setData]=useState(null), [error,setError]=useState(null), [busy,setBusy]=useState(false), [run,setRun]=useState(null);
  const load=()=>api.getAgents().then(setData).catch(setError);
  useEffect(()=>{load()},[]);
  async function execute(){setBusy(true);setError(null);try{const result=await api.runAgents();setRun(result);await load()}catch(e){setError(e)}finally{setBusy(false)}}
  return <section className="card platform-panel"><div className="panel-heading"><div><h2>AI Agent Center</h2><p>Coordinated deterministic security agents with persisted execution results.</p></div><button className="btn btn-primary" onClick={execute} disabled={busy}>{busy?"Running agents…":"Run agent workflow"}</button></div>
    <PanelError error={error}/><div className="agent-grid">{(data?.agents||[]).map((a,i)=><article className="agent-card" key={a.id}><div className="agent-number">0{i+1}</div><h3>{a.name}</h3><p>{a.responsibility}</p><span className="tag">{a.execution_mode}</span></article>)}</div>
    {run && <div className="execution-result"><h3>Execution #{run.execution_id} · completed</h3><div className="metric-row"><b>{run.summary.agents_completed} agents completed</b><span>{run.summary.alerts_reviewed} recent alerts reviewed</span><span>{run.summary.cloud_records_available} cloud records available</span></div>{run.agents.map(a=><div className="stage-row" key={a.agent_id}><b>{a.agent_id}</b><span className="success-text">{a.status}</span><pre>{JSON.stringify(a.output,null,2)}</pre></div>)}<ul>{run.limitations.map(x=><li key={x}>{x}</li>)}</ul></div>}
    {data?.latest_execution && <p className="muted">Latest saved execution: #{data.latest_execution.id} · {new Date(data.latest_execution.created_at).toLocaleString()}</p>}<p className="notice-inline">{data?.note}</p>
  </section>
}

export function HybridCloud() {
  const [data,setData]=useState(null),[error,setError]=useState(null),[text,setText]=useState(""),[busy,setBusy]=useState(false),[result,setResult]=useState(null);
  const load=()=>api.getHybridCloud().then(setData).catch(setError);
  useEffect(()=>{load()},[]);
  async function ingest(e){e.preventDefault();setBusy(true);setError(null);try{const r=await api.ingestAwsFlowLogs(text);setResult(r);setText("");await load()}catch(err){setError(err)}finally{setBusy(false)}}
  async function collectLive(){setBusy(true);setError(null);try{const r=await api.collectAwsFlowLogs();setResult(r);await load()}catch(err){setError(err)}finally{setBusy(false)}}
  return <section className="card platform-panel"><div className="panel-heading"><div><h2>Hybrid Cloud Security</h2><p>Unified view of local network flows and normalized cloud flow-log exports.</p></div><div className="panel-actions"><button className="btn" onClick={load}>Refresh sources</button><button className="btn btn-primary" onClick={collectLive} disabled={busy}>Collect from configured AWS stream</button></div></div><PanelError error={error}/>
    <div className="source-grid">{(data?.sources||[]).map(s=><article className="source-card" key={s.id}><span className="tag">{s.status.replaceAll("_"," ")}</span><h3>{s.name}</h3><p>Collection: {s.mode}</p><strong>{data?.counts?.[s.id]||0} normalized records</strong></article>)}</div>
    <div className="notice-inline">{data?.schema_note} Live collection enabled: <b>No</b>. AWS records below are imported exports/fixtures, not a live AWS connection.</div>
    <form className="ingest-form" onSubmit={ingest}><h3>Import AWS VPC Flow Logs export</h3><p>Paste standard version-2 whitespace-separated records. Header/comment lines beginning with # are ignored. For a one-shot CloudWatch pull, configure AWS credentials and the environment variables documented in README, then use the collection button.</p><textarea value={text} onChange={e=>setText(e.target.value)} rows="5" placeholder="2 123456789012 eni-... 10.0.0.1 10.0.0.2 49153 443 6 10 5000 1700000000 1700000060 ACCEPT OK"/><button className="btn btn-primary" disabled={busy||!text.trim()}>{busy?"Importing…":"Validate and import logs"}</button></form>
    {result&&<p className="success-text">Imported {result.stored} records; skipped {result.skipped}. Status: {result.scoring_status}.</p>}
    <h3>Latest normalized cloud records</h3><div className="table-wrap"><table><thead><tr><th>Source</th><th>Source IP</th><th>Destination IP</th><th>Port</th><th>Action</th><th>Bytes</th></tr></thead><tbody>{(data?.records||[]).map(r=><tr key={r.id}><td>{r.source}</td><td>{r.source_ip}</td><td>{r.destination_ip}</td><td>{r.destination_port}</td><td>{r.action}</td><td>{r.bytes}</td></tr>)}</tbody></table>{!data?.records?.length&&<p className="muted">No cloud records imported yet.</p>}</div>
  </section>
}
