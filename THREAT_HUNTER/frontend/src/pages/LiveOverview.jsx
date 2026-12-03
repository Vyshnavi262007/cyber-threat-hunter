import { h } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Badge, Bar, Err, Stat, Table, num, pct, usePoll } from "../ui.jsx";

export default function LiveOverview({ onOpenInvestigation }) {
  const o = useResource(() => h.get("/overview/"), []);
  usePoll(o.reload, 5000, true);
  const d = o.data; const m = d?.model_metrics; const mon = d?.monitoring;
  return (
    <section className="card"><h2>Platform overview</h2><Err error={o.error} />
      {d && <>
        <div className="stats">
          <Stat label="Total flows analysed" value={num(d.total_flows)} hint="stored flows" /><Stat label="Benign flows" value={num(d.benign_flows)} /><Stat label="Suspicious flows" value={num(d.suspicious_flows)} />
          <Stat label="Total alerts (all sources)" value={num(d.total_alerts)} hint={`${d.open_alerts} open`} /><Stat label="High-risk incidents" value={num(d.high_risk_incidents)} />
          <Stat label="Critical alerts" value={num(d.alerts_by_severity?.Critical)} /><Stat label="High alerts" value={num(d.alerts_by_severity?.High)} />
          <Stat label="Medium alerts" value={num(d.alerts_by_severity?.Medium)} /><Stat label="Low alerts" value={num(d.alerts_by_severity?.Low)} />
          <Stat label="Active investigations" value={num(d.active_investigations)} />
          <Stat label="Agent runs" value={num(d.agent_execution_stats?.total)} hint={`${num(d.agent_execution_stats?.succeeded)} succeeded · ${num(d.agent_execution_stats?.failed)} failed`} />
          <Stat label="Monitoring" value={mon?.active ? mon.label : "inactive"} /><Stat label="Jobs running" value={num(d.jobs_running)} />
        </div>
        <p className="small muted">{d.note}</p>
        {m && <p className="small">Model ({m.model}): recall {pct(m.recall)}, precision {pct(m.precision)}, FPR {pct(m.false_positive_rate, 2)} on its held-out test split - offline CICIDS2017 results do not prove real-world or zero-day performance.</p>}
        {d.latest_dataset_job?.summary && <>
          <h3>Latest dataset job · #{d.latest_dataset_job.id}</h3>
          <div className="stats">
            <Stat label="Source rows" value={num(d.latest_dataset_job.summary.total_source_rows ?? d.latest_dataset_job.rows_total)} />
            <Stat label="Valid processed" value={num(d.latest_dataset_job.summary.valid_rows ?? d.latest_dataset_job.rows_processed)} />
            <Stat label="Invalid" value={num(d.latest_dataset_job.summary.invalid_rows ?? d.latest_dataset_job.summary.dropped_invalid)} />
            <Stat label="Stored" value={num(d.latest_dataset_job.summary.stored_rows ?? d.latest_dataset_job.summary.stored_flows)} />
            <Stat label="Suspicious findings" value={num(d.latest_dataset_job.summary.suspicious_flows)} />
            <Stat label="Agent workflows" value={num(d.latest_dataset_job.summary.workflows)} />
            <Stat label="Job alerts" value={num(d.latest_dataset_job.summary.alerts_total)} />
            <Stat label="Risk assessments" value={num(Object.values(d.latest_dataset_job.summary.findings_by_severity || {}).reduce((a,b)=>a+b,0))} />
            <Stat label="Active investigations" value={num(d.latest_dataset_job.summary.active_investigations)} />
          </div>
          <div className="stats">
            {['Low','Medium','High','Critical'].map((level) => <Stat key={level} label={`Job ${level} alerts`} value={num(d.latest_dataset_job.summary.alerts_by_severity?.[level])} />)}
          </div>
          <p className="small muted">Job status: {d.latest_dataset_job.status}. These job-scoped figures should match the selected job in Dataset Analysis. Global cards above count all database records across datasets and monitoring sources.</p>
          <h3>Latest job ground-truth attack categories</h3>
          {Object.entries(d.latest_dataset_job.summary.ground_truth_categories || {}).length ? Object.entries(d.latest_dataset_job.summary.ground_truth_categories).sort((a,b)=>b[1]-a[1]).map(([name,count]) => <div className="mode-breakdown-row" key={name}><span>{name}</span><strong>{num(count)}</strong></div>) : <p className="small muted">No labelled attack categories available for this job.</p>}
        </>}
        <h3>Benign versus suspicious stored flows</h3>
        {[["Benign",d.benign_flows], ["Suspicious",d.suspicious_flows]].map(([label,count]) => <div className="mode-breakdown-row" key={label}><span>{label}</span><div style={{flex:1,margin:'0 12px'}}><Bar value={count} max={Math.max(1,d.total_flows)} /></div><strong>{num(count)} ({d.total_flows ? (100*count/d.total_flows).toFixed(1) : "0.0"}%)</strong></div>)}
        <h3>Risk-assessed finding severity distribution (agent workflows)</h3>
        {Object.entries(d.findings_by_severity || {}).map(([level,count]) => <div className="mode-breakdown-row" key={level}><span>{level}</span><div style={{flex:1,margin:'0 12px'}}><Bar value={count} max={Math.max(1,...Object.values(d.findings_by_severity || {}))} /></div><strong>{num(count)}</strong></div>)}
        <h3>All-source alert severity distribution</h3>
        {Object.entries(d.alerts_by_severity || {}).map(([level,count]) => <div className="mode-breakdown-row" key={level}><span>{level}</span><div style={{flex:1,margin:'0 12px'}}><Bar value={count} max={Math.max(1,...Object.values(d.alerts_by_severity || {}))} /></div><strong>{num(count)} ({d.total_alerts ? (100*count/d.total_alerts).toFixed(1) : "0.0"}%)</strong></div>)}
        <h3>Attack category distribution (stored alerts)</h3>
        {Object.entries(d.attack_category_distribution || {}).length ? Object.entries(d.attack_category_distribution).sort((a,b)=>b[1]-a[1]).map(([category,count]) => <div className="mode-breakdown-row" key={category}><span>{category}</span><div style={{flex:1,margin:'0 12px'}}><Bar value={count} max={Math.max(1,...Object.values(d.attack_category_distribution || {}))} /></div><strong>{num(count)} ({d.total_alerts ? (100*count/d.total_alerts).toFixed(1) : "0.0"}%)</strong></div>) : <p className="small muted">No alert categories recorded.</p>}
        <h3>Supervised predicted-family distribution (flows)</h3>
        {Object.entries(d.predicted_family_distribution || {}).length ? Object.entries(d.predicted_family_distribution).sort((a,b)=>b[1]-a[1]).map(([category,count]) => <div className="mode-breakdown-row" key={category}><span>{category}</span><div style={{flex:1,margin:'0 12px'}}><Bar value={count} max={Math.max(1,...Object.values(d.predicted_family_distribution || {}))} /></div><strong>{num(count)}</strong></div>) : <p className="small muted">No non-benign supervised predictions recorded.</p>}
        <h3>Six-agent execution totals</h3>
        {Object.entries(d.agent_execution_stats?.by_agent || {}).length ? Object.entries(d.agent_execution_stats.by_agent).map(([agent,stats]) => <div className="mode-breakdown-row" key={agent}><span>{agent.replaceAll('_',' ')}</span><strong>{num(stats.runs)} runs · {num(stats.failed)} failed</strong></div>) : <p className="small muted">No agent workflows have been recorded.</p>}
        <h3>Network activity by source</h3>
        {Object.keys(d.flows_by_mode || {}).length ? <div className="mode-breakdown">{Object.entries(d.flows_by_mode).map(([mode, count]) => <div className="mode-breakdown-row" key={mode}><span>{mode.replaceAll("_", " ")}</span><strong>{num(count)}</strong></div>)}</div> : <p className="muted small">No stored flow activity yet.</p>}
        <h3>Latest investigations</h3>
        <Table rows={d.latest_investigations} empty="None yet." onRow={(i) => onOpenInvestigation(i.id)} cols={[{ h: "ID", f: (i) => i.id }, { h: "Incident", f: (i) => i.title }, { h: "Severity", f: (i) => <Badge sev={i.severity} /> }, { h: "Status", f: (i) => i.status }]} /></>}
    </section>
  );
}
