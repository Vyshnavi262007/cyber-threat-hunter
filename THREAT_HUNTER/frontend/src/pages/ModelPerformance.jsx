import { useEffect, useState } from "react";
import { h, download, uploadEvaluationDataset } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Err, Table, pct, num, fmtTs } from "../ui.jsx";

export default function ModelPerformance({ legacy }) {
  const rep = useResource(() => h.get("/model-evaluation/"), []);
  const versions = useResource(() => h.get("/models/"), []);
  const [compareIds,setCompareIds]=useState([]); const [comparison,setComparison]=useState(null);
  const [file, setFile] = useState(null); const [threshold, setThreshold] = useState("max_f1");
  const [busy, setBusy] = useState(false); const [msg, setMsg] = useState(""); const [selected, setSelected] = useState(null);
  const history = rep.data?.evaluations || [];
  const detail = useResource(() => h.get(`/model-evaluations/${selected}/`), [selected], !!selected);
  useEffect(() => {
    if (!history.some((x) => ["queued", "running"].includes(x.status))) return;
    const t = setInterval(() => rep.reload(), 3000); return () => clearInterval(t);
  }, [history.map((x) => `${x.id}:${x.status}`).join("|")]);
  const start = async () => {
    if (!file) return;
    setBusy(true); setMsg("");
    try { const r = await uploadEvaluationDataset(file, threshold); setMsg(`Evaluation #${r.id} queued. It runs in the background; this does not replace production models.`); setFile(null); rep.reload(); }
    catch (e) { setMsg(e.message); } finally { setBusy(false); }
  };
  const r = detail.data;
  const report = rep.data && rep.data.models ? rep.data : null;
  const rows = report ? Object.entries(report.models || {}).map(([k, v]) => ({ id: k, ...v })) : [];
  return <>
    <section className="card"><h2>Model performance</h2>{legacy}</section>
    <section className="card"><h2>Run a dataset evaluation</h2>
      <p className="small muted">Upload a labelled CSV containing a <code>Label</code> column. The evaluation uses the existing leakage-aware ML evaluation suite, keeps threshold selection on validation data, and stores the held-out test results. It never replaces production models.</p>
      <div className="toolbar"><input type="file" accept=".csv,text/csv" onChange={(e) => setFile(e.target.files?.[0] || null)} />
        <select value={threshold} onChange={(e) => setThreshold(e.target.value)}><option value="max_f1">Maximum F1</option><option value="min_fpr_for_recall">Minimum FPR for recall</option><option value="recall_for_precision">Recall at target precision</option><option value="target_fpr">Target FPR</option></select>
        <button className="btn btn-primary" disabled={!file || busy} onClick={start}>{busy ? "Submitting…" : "Start evaluation"}</button></div>
      {msg && <p className="notice" role="status">{msg}</p>}
    </section>
    <section className="card"><h2>Registered model versions</h2><p className="small muted">Evaluation-created versions are registered inactive; the production model is not changed.</p><Err error={versions.error}/>
      {(versions.data?.models||[]).map(v=><label key={v.id} className="small" style={{display:"block",padding:"4px 0"}}><input type="checkbox" checked={compareIds.includes(v.id)} onChange={e=>setCompareIds(old=>e.target.checked?[...old,v.id]:old.filter(x=>x!==v.id))}/> {v.name} · {v.version} · {v.active?"active":"inactive"}</label>)}
      <button className="btn btn-small" disabled={compareIds.length<2||compareIds.length>10} onClick={async()=>{try{setComparison(await h.get("/models/compare/",{ids:compareIds.join(",")}));}catch(e){setMsg(e.message);}}}>Compare selected versions</button>
      {comparison&&<Table rows={comparison.versions||[]} cols={[{h:"Model",f:x=>x.name},{h:"Version",f:x=>x.version},{h:"Kind",f:x=>x.kind},{h:"Active",f:x=>String(x.active)},{h:"Metrics",f:x=>JSON.stringify(x.metrics)}]}/>}
    </section>
    <section className="card"><h2>Evaluation history</h2><Err error={rep.error} />
      <Table rows={history} empty="No user evaluations yet." cols={[{h:"ID",f:x=>x.id},{h:"Dataset",f:x=>x.dataset?.name},{h:"Status",f:x=>x.status},{h:"Model",f:x=>x.model_name || "-"},{h:"F1",f:x=>pct(x.metrics?.f1_score)},{h:"Created",f:x=>fmtTs(x.created_at)},{h:"Details",f:x=><button className="btn btn-small" onClick={()=>setSelected(x.id)}>View</button>}]} />
      {selected && <div className="detail-card"><button className="btn btn-small" onClick={()=>setSelected(null)}>Close details</button><Err error={detail.error}/>
        {r && <><h3>Evaluation #{r.id} — {r.status}</h3>{r.status === "failed" && <p className="notice notice-error">{r.error}</p>}
          {r.status === "completed" && <><p className="small muted">Dataset: {r.dataset.name} · {num(r.dataset.rows)} rows · {r.dataset.features} features · version {r.model_version}</p>
            <Table rows={Object.entries(r.metrics || {}).map(([metric,value])=>({metric,value}))} cols={[{h:"Metric",f:x=>x.metric},{h:"Held-out test value",f:x=>x.value === null ? "Unavailable" : typeof x.value === "object" ? JSON.stringify(x.value) : String(x.value)}]}/>
            <h4>Confusion matrix (held-out test)</h4>
            <Table rows={[{actual:"Attack",...(r.confusion_matrix?.tp !== undefined ? {tp:r.confusion_matrix.tp,fn:r.confusion_matrix.fn} : {})},{actual:"Benign",...(r.confusion_matrix?.tn !== undefined ? {tp:r.confusion_matrix.fp,fn:r.confusion_matrix.tn} : {})}]} cols={[{h:"Actual class",f:x=>x.actual},{h:"Predicted positive",f:x=>x.tp ?? "Unavailable"},{h:"Predicted negative",f:x=>x.fn ?? "Unavailable"}]}/>
            <h4>ROC and precision-recall curves</h4>
            <div className="split">{[ ["ROC",r.curves?.roc,"fpr","tpr"], ["Precision-recall",r.curves?.pr,"recall","precision"] ].map(([label,curve,xk,yk])=><div key={label}><b>{label}</b>{curve?.[xk]?.length ? <svg viewBox="0 0 300 180" role="img" aria-label={`${label} curve`} style={{width:"100%",maxWidth:420,background:"var(--surface, #101a2a)",borderRadius:8}}><line x1="28" y1="12" x2="28" y2="152" stroke="currentColor"/><line x1="28" y1="152" x2="288" y2="152" stroke="currentColor"/><polyline fill="none" stroke="#65a9ff" strokeWidth="2" points={curve[xk].map((v,i)=>`${28+260*Number(v)},${152-140*Number(curve[yk][i])}`).join(" ")}/></svg> : <p className="small muted">Curve unavailable (test partition needs both classes).</p>}</div>)}</div>
            <h4>SHAP global feature importance</h4>
            {(() => { const models=r.result?.models||{}; const picked=models[r.model_name]; const shap=picked?.shap_global; return shap?.status === "available" ? <Table rows={shap.features||[]} cols={[{h:"Feature",f:x=>x.feature},{h:"Mean |SHAP|",f:x=>Number(x.importance).toPrecision(5)}]}/> : <p className="small muted">SHAP unavailable for this model/run: {shap?.reason || shap?.status || "not recorded"}. Permutation/native importance remains available where supported.</p>; })()}
            <h4>Reliability warnings</h4><ul>{(r.reliability_warnings||[]).map((w,i)=><li key={i}>{w}</li>)}</ul>
            <button className="btn btn-small" onClick={()=>download(`/model-evaluations/${r.id}/export/?format=json`,`evaluation_${r.id}.json`)}>Export JSON</button> <button className="btn btn-small" onClick={()=>download(`/model-evaluations/${r.id}/export/?format=csv`,`evaluation_${r.id}.csv`)}>Export CSV</button> <button className="btn btn-small" onClick={()=>download(`/model-evaluations/${r.id}/export/?format=pdf`,`evaluation_${r.id}.pdf`)}>Export PDF</button>
          </>}
        </>}
      </div>}
    </section>
    {report && <section className="card"><h2>Existing saved model evaluation</h2><p className="small muted">Legacy report artifact; values below are from its saved evaluation file, not a new run.</p>
      <Table rows={rows} cols={[{h:"Model",f:m=>m.id},{h:"Type",f:m=>m.type || m.kind},{h:"Recall",f:m=>pct(m.test?.recall)},{h:"Precision",f:m=>pct(m.test?.precision)},{h:"F1",f:m=>pct(m.test?.f1_score)},{h:"FPR",f:m=>pct(m.test?.false_positive_rate,2)},{h:"ROC-AUC",f:m=>m.test?.roc_auc?.toFixed(4) ?? "Unavailable"},{h:"PR-AUC",f:m=>m.test?.pr_auc?.toFixed(4) ?? "Unavailable"}]}/>
    </section>}
  </>;
}
