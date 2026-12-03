import { useState } from "react";
import { h } from "../hunter.js";
import { useResource } from "../useResource.js";
import { Err, Table, fmtTs, num } from "../ui.jsx";

export default function CloudPage({ role, legacy }) {
  const prov = useResource(() => h.get("/cloud/providers/"), []);
  const events = useResource(() => h.get("/cloud/events/", { page_size: 8 }), []);
  const logs = useResource(() => h.get("/cloud/logs/", { page_size: 8 }), []);
  const [msg, setMsg] = useState("");
  const admin = role === "admin";
  const act = async (id, what) => { setMsg(""); try { const r = await h.request("POST", `/cloud/${id}/${what}/`, { body: {}, timeoutMs: 60000 }); setMsg(`${id} ${what}: ${r.ok === false ? r.message : "ok"}${r.imported !== undefined ? ` (${r.imported} events imported)` : ""}`); } catch (e) { setMsg(`${id} ${what}: ${e.message}`); } prov.reload(); events.reload(); logs.reload(); };
  const L = prov.data?.local;
  return (
    <>
      <section className="card"><h2>Hybrid cloud</h2><p className="muted small">{prov.data?.note}</p><Err error={prov.error} />{msg && <div className="notice">{msg}</div>}
        <div style={{ display: "grid", gap: 12, gridTemplateColumns: "repeat(auto-fit,minmax(300px,1fr))" }}>
          {L && <div className="card"><h3>Local / on-premises</h3><p><b>{L.state}</b></p><p className="small">{L.sessions} monitoring session(s) · {num(L.flows)} non-dataset flows analysed. Works without any cloud credentials.</p></div>}
          {(prov.data?.providers || []).map((p) => (
            <div className="card" key={p.provider}><h3>{p.label}</h3>
              <p><span className={`badge ${p.state === "connected" ? "level-low" : p.state === "error" ? "level-high" : "level-medium"}`}>{p.label_ui}</span></p>
              {p.state === "not_configured" && <p className="small">Missing: <code>{p.missing.join(", ")}</code></p>}
              <p className="small">Imported events: {num(p.events_imported)} · last check {fmtTs(p.last_checked_at)} · last sync {fmtTs(p.last_sync_at)}</p>
              {p.last_error && <div className="notice notice-error small">{p.last_error}</div>}
              <details><summary className="small">Setup instructions</summary><p className="small">{p.setup_hint}</p></details>
              <div className="row-actions"><button className="btn btn-small" disabled={!admin || !p.configured} onClick={() => act(p.provider, "test")}>Test connection</button>
                <button className="btn btn-small" disabled={!admin || !p.configured} onClick={() => act(p.provider, "sync")}>Sync events</button></div>
            </div>))}
        </div>
        {!admin && <p className="small muted">Testing and syncing require the admin role.</p>}
      </section>
      <div className="split">
        <section className="card"><h2>Imported events</h2><Table rows={events.data?.results} empty="No cloud events imported." cols={[{ h: "Provider", f: (e) => e.provider }, { h: "Time", f: (e) => fmtTs(e.event_time) }, { h: "Source", f: (e) => e.source_ip }, { h: "Dest", f: (e) => `${e.destination_ip}:${e.destination_port}` }, { h: "Action", f: (e) => e.action }, { h: "Analysed", f: (e) => String(e.analysed) }]} /></section>
        <section className="card"><h2>Connection &amp; error log</h2><Table rows={logs.data?.results} empty="No log entries." cols={[{ h: "Time", f: (l) => fmtTs(l.created_at) }, { h: "Provider", f: (l) => l.provider }, { h: "Level", f: (l) => l.level }, { h: "Message", f: (l) => l.message }]} /></section>
      </div>
      <section className="card"><h2>AWS flow-log parser (original panel)</h2>{legacy}</section>
    </>
  );
}
