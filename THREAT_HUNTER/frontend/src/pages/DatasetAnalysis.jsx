import { useEffect, useState } from "react";
import { h, uploadDataset, download } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Badge, Bar, Err, Pager, Stat, Table, fmtTs, num, pct, usePoll } from "../ui.jsx";

export default function DatasetAnalysis({ role, onOpenAlerts, onScopeChange }) {
  const datasets = useResource(() => h.get("/datasets/", { page_size: 20 }), []);
  const server = useResource(() => h.get("/datasets/server-files/"), []);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [sel, setSel] = useState(null);
  const [opts, setOpts] = useState({ chunk_size: 50000, run_agents: true, max_rows: "" });
  const canAct = role === "analyst" || role === "admin";
  const running = (datasets.data?.results || []).some((d) => ["queued", "running"].includes(d.latest_job?.status));
  usePoll(datasets.reload, 5000, running);

  const safe = async (fn) => { setBusy(true); setMsg(null); try { await fn(); } catch (e) { setMsg({ error: e.message }); } finally { setBusy(false); datasets.reload(); } };
  const upload = (e) => { const f = e.target.files[0]; e.target.value = ""; if (f) safe(async () => { const r = await uploadDataset(f); setMsg(r.status === "invalid" ? { error: `Validation failed: ${(r.validation.errors || []).join("; ")}` } : { ok: `Uploaded ${r.name} (${num(r.size_bytes)} bytes)` }); }); };
  const pick = (name) => safe(async () => { const r = await h.request("POST", "/datasets/server-files/", { body: { name } }); setMsg({ ok: `Registered ${r.name}` }); });
  const process = (id) => safe(async () => { await h.request("POST", `/datasets/${id}/process/`, { body: { chunk_size: +opts.chunk_size, run_agents: opts.run_agents, max_rows: opts.max_rows ? +opts.max_rows : undefined }, timeoutMs: 30000 }); setSel(id); });

  const cols = [
    { h: "Dataset", f: (d) => <b>{d.name}</b> }, { h: "Size", cls: "num", f: (d) => `${(d.size_bytes / 1e6).toFixed(2)} MB` },
    { h: "Labelled / IPs", f: (d) => `${d.has_label ? "labels" : "no labels"} / ${d.has_ip ? "IPs" : "no IPs"}` },
    { h: "Status", f: (d) => <>{d.status}{d.validation?.errors?.length ? <div className="small muted">{d.validation.errors[0]}</div> : null}</> },
    { h: "Processing", f: (d) => d.latest_job ? <div style={{ minWidth: 140 }}>{d.latest_job.status} · {d.latest_job.stage}<Bar value={d.latest_job.progress} label="progress" /><span className="small muted">{num(d.latest_job.rows_processed)} / {num(d.latest_job.rows_total)} rows</span></div> : "-" },
    { h: "", f: (d) => <div className="row-actions">
        <button className="btn btn-small btn-primary" disabled={!canAct || busy || d.status === "invalid" || ["queued", "running"].includes(d.latest_job?.status)} onClick={(e) => { e.stopPropagation(); process(d.id); }}>Run detection</button>
        {d.latest_job && <button className="btn btn-small" onClick={(e) => { e.stopPropagation(); setSel(d.id); }}>Results</button>}</div> },
  ];
  const chosen = (datasets.data?.results || []).find((d) => d.id === sel);
  return (
    <>
      <section className="card"><h2>Dataset mode</h2>
        <p className="muted small">Offline analysis - no network connection needed. Upload a CICIDS2017-style CSV (all 22 raw flow columns; IP, Timestamp and Label columns are optional). Large files are processed in chunks in the background.</p>
        <div className="toolbar">
          <label className="btn btn-primary">Upload CSV<input type="file" accept=".csv" hidden disabled={!canAct || busy} onChange={upload} /></label>
          <select defaultValue="" onChange={(e) => e.target.value && pick(e.target.value)} disabled={!canAct || busy} aria-label="Select a server-side dataset">
            <option value="">Select a file already on the server…</option>
            {(server.data?.files || []).map((f) => <option key={f.dir + f.name} value={f.name}>{f.name} ({(f.size_bytes / 1e6).toFixed(1)} MB)</option>)}
          </select>
          <label className="small">Chunk size <input type="number" value={opts.chunk_size} min="1000" max="200000" style={{ width: 90 }} onChange={(e) => setOpts({ ...opts, chunk_size: e.target.value })} /></label>
          <label className="small">Max rows (blank = full dataset) <input type="number" placeholder="all rows" value={opts.max_rows} style={{ width: 110 }} onChange={(e) => setOpts({ ...opts, max_rows: e.target.value })} /></label>
          <label className="small"><input type="checkbox" checked={opts.run_agents} onChange={(e) => setOpts({ ...opts, run_agents: e.target.checked })} /> run six agents</label>
        </div>
        {!canAct && <p className="small muted">Your role is read-only.</p>}
        {msg?.error && <div className="notice notice-error" role="alert">{msg.error}</div>}{msg?.ok && <div className="notice">{msg.ok}</div>}
        <Err error={datasets.error} />
        <Table cols={cols} rows={datasets.data?.results} onRow={(d) => setSel(d.id)} empty="No datasets yet. Upload a CSV or pick a server file." />
      </section>
      {chosen?.latest_job && <JobResults key={chosen.id} job={chosen.latest_job} dataset={chosen} canAct={canAct} onOpenAlerts={onOpenAlerts} onScopeChange={onScopeChange} />}
    </>
  );
}

function JobResults({ job, dataset, canAct, onOpenAlerts, onScopeChange }) {
  const jobs = useResource(() => h.get("/jobs/", { dataset: dataset.id, page_size: 100 }), [dataset.id]);
  const [selectedJobId, setSelectedJobId] = useState(String(job.id));
  const [cancelBusy, setCancelBusy] = useState(false);
  const [cancelMessage, setCancelMessage] = useState("");
  useEffect(() => { setSelectedJobId(String(job.id)); }, [dataset.id, job.id]);
  const selectedJob = (jobs.data?.results || []).find((j) => String(j.id) === selectedJobId) || job;
  job = selectedJob;
  usePoll(jobs.reload, 2500, ["queued", "running"].includes(job.status));
  const cancelJob = async () => {
    setCancelBusy(true); setCancelMessage("");
    try {
      const result = await h.request("POST", `/jobs/${job.id}/cancel/`, { body: {} });
      setCancelMessage(result.message || "Cancellation requested.");
      await jobs.reload();
    } catch (error) { setCancelMessage(error.message || "Could not cancel this job."); }
    finally { setCancelBusy(false); }
  };
  useEffect(() => { onScopeChange?.({ dataset: dataset.id, job: job.id }); }, [dataset.id, job.id, onScopeChange]);
  const s = job.summary || {};
  const gt = s.ground_truth_metrics;
  const fam = Object.entries(s.families || {}).sort((a, b) => b[1] - a[1]);
  const [flt, setFlt] = useState({ family: "", ip: "", date_from: "", date_to: "", page: 1 });
  const flows = useResource(() => h.get("/flows/", { job: job.id, family: flt.family, ip: flt.ip, date_from: flt.date_from, date_to: flt.date_to, page: flt.page, page_size: 10 }), [job.id, job.status, flt.family, flt.ip, flt.date_from, flt.date_to, flt.page]);
  const set = (p) => setFlt((f) => ({ ...f, page: 1, ...p }));
  return (
    <section className="card"><h2>Results - {dataset.name} <span className="muted small">job #{job.id} · {job.status}</span></h2>
      <div className="toolbar"><label className="small">Processing history <select value={selectedJobId} onChange={(e) => setSelectedJobId(e.target.value)} aria-label="Select processing job">
        {(jobs.data?.results || [job]).map((j) => <option key={j.id} value={String(j.id)}>Job #{j.id} · {j.status} · {fmtTs(j.created_at)}</option>)}
      </select></label></div>
      {job.error && <div className="notice notice-error">{job.error}</div>}
      <div className="stats">
        <Stat label="Source rows" value={num(s.total_source_rows ?? job.rows_total)} />
        <Stat label="Valid / processed" value={num(s.valid_rows ?? s.rows ?? job.rows_processed)} />
        <Stat label="Invalid rows" value={num(s.invalid_rows ?? s.dropped_invalid)} />
        <Stat label="Duplicate rows" value={num(s.duplicate_rows)} />
        <Stat label="Source rows sampled" value={num(s.source_rows_sampled ?? s.total_source_rows ?? job.rows_total)} />
        <Stat label="Stored results" value={num(s.stored_rows ?? s.stored_flows)} />
        <Stat label="Benign predictions" value={num(s.benign_predictions)} />
        <Stat label="Suspicious findings" value={num(s.suspicious_flows)} />
        <Stat label="Supervised flags" value={num(s.attack_flagged)} />
        <Stat label="Anomaly flags" value={num(s.anomaly_flagged)} />
        <Stat label="Rule findings" value={num(s.rule_flagged)} />
        <Stat label="Alerts" value={num(s.alerts_total ?? s.alerts_created)} hint={`${num(s.alerts_created)} created · ${num(s.alerts_updated)} updated`} />
        <Stat label="Agent workflows" value={num(s.workflows)} />
        <Stat label="Active investigations" value={num(s.active_investigations)} />
      </div>
      <div className="stats">
        {['Low','Medium','High','Critical'].map((level) => <Stat key={level} label={`${level} risk assessments`} value={num(s.findings_by_severity?.[level])} />)}
      </div>
      <div className="stats">
        {['Low','Medium','High','Critical'].map((level) => <Stat key={level} label={`${level} alerts`} value={num(s.alerts_by_severity?.[level])} />)}
      </div>
      <h3>Risk-assessed finding severity distribution</h3>
      {['Low','Medium','High','Critical'].map((level) => {
        const value = Number(s.findings_by_severity?.[level] || 0);
        const total = Object.values(s.findings_by_severity || {}).reduce((a,b)=>a+Number(b||0),0);
        return <div className="evidence-row" key={`finding-${level}`}><span style={{width:100,display:"inline-block"}}>{level}</span><span style={{display:"inline-block",width:"55%"}}><Bar value={value} max={Math.max(1,...Object.values(s.findings_by_severity || {}).map(Number))} /></span> {num(value)} ({total ? (100*value/total).toFixed(1) : "0.0"}%)</div>;
      })}
      <h3>Alert severity distribution</h3>
      {['Low','Medium','High','Critical'].map((level) => {
        const value = Number(s.alerts_by_severity?.[level] || 0);
        const total = Number(s.alerts_total || 0);
        return <div className="evidence-row" key={level}><span style={{width:100,display:"inline-block"}}>{level}</span><span style={{display:"inline-block",width:"55%"}}><Bar value={value} max={Math.max(1,...Object.values(s.alerts_by_severity || {}).map(Number))} /></span> {num(value)} ({total ? (100*value/total).toFixed(1) : "0.0"}%)</div>;
      })}
      <div className="toolbar">
        {canAct && ["queued", "running"].includes(job.status) && <button className="btn btn-small" disabled={cancelBusy || job.cancel_requested} onClick={cancelJob}>{cancelBusy ? "Requesting…" : job.cancel_requested ? "Cancellation requested" : "Cancel job"}</button>}
        {cancelMessage && <span className="small muted" role="status">{cancelMessage}</span>}
        <button className="btn btn-small" onClick={() => download(`/jobs/${job.id}/export/?format=csv`, `job_${job.id}_flows.csv`)}>Export complete CSV</button>
        <button className="btn btn-small" onClick={() => download(`/jobs/${job.id}/export/?format=json`, `job_${job.id}.json`)}>Export results (JSON)</button>
        <button className="btn btn-small" onClick={() => onOpenAlerts?.({ dataset: dataset.id, job: job.id })}>Open alerts</button>
      </div>
      {Object.keys(s.ground_truth_categories || {}).length > 0 && <><h3>Ground-truth attack categories (dataset labels)</h3>
        {Object.entries(s.ground_truth_categories).sort((a,b)=>b[1]-a[1]).map(([k,v]) => { const total = Object.values(s.ground_truth_categories).reduce((a,b)=>a+b,0); return <div key={k} className="evidence-row"><span style={{width:150,display:"inline-block"}}>{k}</span><span style={{display:"inline-block",width:"50%"}}><Bar value={v} max={Math.max(...Object.values(s.ground_truth_categories))} /></span> {num(v)} ({total ? (100*v/total).toFixed(1) : "0.0"}%)</div>; })}
      </>}
      {fam.length > 0 && <><h3>Predicted attack families (supervised model)</h3>
        {fam.map(([k, v]) => { const total = fam.reduce((a, item) => a + item[1], 0); return <div key={k} className="evidence-row"><span style={{ width: 130, display: "inline-block" }}>{k}</span><span style={{ display: "inline-block", width: "50%" }}><Bar value={v} max={fam[0][1]} /></span> {num(v)} ({total ? (100*v/total).toFixed(1) : "0.0"}%)</div>; })}</>}
      {gt && <><h3>Comparison with labelled ground truth</h3>
        <div className="stats"><Stat label="Recall" value={pct(gt.recall)} /><Stat label="Precision" value={pct(gt.precision)} /><Stat label="F1" value={pct(gt.f1_score)} />
          <Stat label="False-positive rate" value={pct(gt.false_positive_rate, 2)} /><Stat label="ROC-AUC" value={gt.roc_auc?.toFixed(4) ?? "n/a"} /><Stat label="PR-AUC" value={gt.pr_auc?.toFixed(4) ?? "n/a"} /></div>
        <p className="small muted">Confusion matrix: TP {num(gt.confusion_matrix.tp)} · FP {num(gt.confusion_matrix.fp)} · FN {num(gt.confusion_matrix.fn)} · TN {num(gt.confusion_matrix.tn)}</p>
        <Table cols={[{ h: "Attack label", f: (r) => r.id }, { h: "Samples", cls: "num", f: (r) => num(r.n) }, { h: "Detected", cls: "num", f: (r) => num(r.detected) }, { h: "Recall", cls: "num", f: (r) => pct(r.recall) + (r.reliable ? "" : " (n<30, unreliable)") }]}
          rows={Object.entries(s.per_attack_recall || {}).map(([id, v]) => ({ id, ...v }))} /></>}
      {s.metrics_note && <p className="small muted">{s.metrics_note}</p>}
      {s.storage_note && <p className="small muted">{s.storage_note}</p>}
      <h3>Individual flow results</h3><p className="small muted">Paginated database preview across all stored flows, including benign records. The complete CSV/JSON export contains every successfully scored row for this job.</p>
      <div className="toolbar">
        <input placeholder="Attack category (e.g. PortScan)" value={flt.family} onChange={(e) => set({ family: e.target.value })} />
        <input placeholder="IP address" value={flt.ip} onChange={(e) => set({ ip: e.target.value })} />
        <input type="date" value={flt.date_from} onChange={(e) => set({ date_from: e.target.value })} aria-label="from date" />
        <input type="date" value={flt.date_to} onChange={(e) => set({ date_to: e.target.value })} aria-label="to date" />
      </div>
      <Err error={flows.error} />
      <Table rows={flows.data?.results} empty="No flow records match these filters." cols={[
        { h: "ID", f: (r) => r.id }, { h: "Source", f: (r) => r.source_ip || "n/a" }, { h: "Destination", f: (r) => `${r.destination_ip || "n/a"}:${r.destination_port}` },
        { h: "Prediction", f: (r) => r.attack_flag ? (r.predicted_family || "ML-suggested") : r.rule_flag ? "Rule finding" : r.anomaly_flag ? "Unconfirmed anomaly" : "Benign" },
        { h: "Attack score", cls: "num", f: (r) => r.attack_score?.toFixed(3) ?? "-" },
        { h: "Anomaly", cls: "num", f: (r) => r.anomaly_score?.toFixed(3) ?? "-" },
        { h: "Ground truth", f: (r) => r.ground_truth_label || "-" }]} />
      <Pager data={flows.data} page={flt.page} onPage={(p) => setFlt({ ...flt, page: p })} />
    </section>
  );
}
