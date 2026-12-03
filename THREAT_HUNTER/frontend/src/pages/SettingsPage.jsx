import { useState } from "react";
import { h } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Err, Table, fmtTs } from "../ui.jsx";

export default function SettingsPage({ role }) {
  const s = useResource(() => h.get("/settings/"), []);
  const audit = useResource(() => h.get("/audit/", { page_size: 10 }), [role], role === "admin");
  const d = s.data;
  const [indicator,setIndicator]=useState(""); const [provider,setProvider]=useState("virustotal"); const [lookup,setLookup]=useState(null); const [busy,setBusy]=useState(false); const [lookupError,setLookupError]=useState("");
  const runLookup=async()=>{setBusy(true);setLookupError("");try{setLookup(await h.request("POST","/threat-intel/lookup/",{body:{indicator,provider},timeoutMs:20000}));}catch(e){setLookupError(e.message);}finally{setBusy(false);}};
  return (
    <>
      <section className="card"><h2>Settings &amp; configuration status</h2><Err error={s.error} />
        <p className="small muted">Secrets are configured only in the backend environment (.env). Nothing secret is ever sent to this page.</p>
        {d && <table className="alerts"><tbody>
          <tr><td>Signed in as role</td><td><b>{d.role}</b></td></tr>
          <tr><td>Gemini</td><td>{d.gemini.configured ? `configured - model ${d.gemini.model}, timeout ${d.gemini.timeout_seconds}s, IP redaction ${d.gemini.redact_ips}` : "Not configured (set GEMINI_API_KEY). Investigations use the deterministic fallback."}</td></tr>
          <tr><td>Threat intelligence</td><td>{d.threat_intel.providers.map((p) => `${p.name}: ${p.configured ? "configured" : "not configured"} (${p.env_var})`).join(" · ")}</td></tr>
          <tr><td>Cloud</td><td>{d.cloud.map((c) => `${c.provider}: ${c.label_ui}`).join(" · ")}</td></tr>
          <tr><td>Packet capture</td><td>{d.capture.os}; live possible: {String(d.capture.live_capture_possible)}; elevated: {String(d.capture.is_admin)}{d.capture.notes.length ? ` - ${d.capture.notes.join(" ")}` : ""}</td></tr>
          <tr><td>Models</td><td>Isolation Forest: {String(d.model_service.isolation_forest)} · supervised: {d.model_service.supervised ? `${d.model_service.supervised_algorithm} v${d.model_service.supervised_version}` : "not installed"}</td></tr>
          <tr><td>Risk scoring</td><td><pre>{JSON.stringify(d.risk_scoring, null, 2)}</pre><span className="small muted">Override with a JSON file via RISK_CONFIG_PATH.</span></td></tr>
          <tr><td>Limits / database</td><td>upload ≤ {d.limits.max_upload_mb} MB · ≤ {d.limits.max_job_incidents} investigated incidents per job · DB {d.database} · debug {String(d.debug)}</td></tr>
          <tr><td>Enforcement</td><td>{d.enforcement}</td></tr></tbody></table>}
      </section>
      <section className="card"><h2>Threat intelligence lookup</h2><p className="small muted">Queries the selected provider from the backend. API keys remain server-side. Unconfigured or unavailable providers are shown honestly.</p>
        <div className="toolbar"><input value={indicator} onChange={e=>setIndicator(e.target.value)} placeholder="IP, domain, URL or file hash" />
          <select value={provider} onChange={e=>setProvider(e.target.value)}><option value="virustotal">VirusTotal</option><option value="abuseipdb">AbuseIPDB (IP only)</option><option value="otx">AlienVault OTX</option></select>
          <button className="btn btn-primary" disabled={!indicator.trim()||busy} onClick={runLookup}>{busy?"Checking…":"Lookup indicator"}</button></div>
        {lookupError&&<p className="notice notice-error">{lookupError}</p>}{lookup&&<div className="notice"><b>{lookup.provider}</b> · {lookup.indicator} · status: <b>{lookup.status}</b><pre>{JSON.stringify(lookup.data,null,2)}</pre></div>}
      </section>
      {role === "admin" && <section className="card"><h2>Audit log</h2><Table rows={audit.data?.results} cols={[{ h: "Time", f: (a) => fmtTs(a.created_at) }, { h: "Actor", f: (a) => a.actor }, { h: "Action", f: (a) => a.action }, { h: "Target", f: (a) => `${a.target_type} ${a.target_id}` }]} /></section>}
    </>
  );
}
