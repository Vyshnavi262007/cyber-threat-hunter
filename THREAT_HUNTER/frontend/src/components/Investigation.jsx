import { useEffect, useState } from "react";
import { api } from "../api.js";
import { formatDateTime } from "../format.js";
import { useResource } from "../useResource.js";
import { ErrorNotice, Loading } from "./Notices.jsx";

const STATUSES = [
  ["new", "New (not reviewed)"], ["in_review", "In review"], ["confirmed_threat", "Confirmed threat (analyst decision)"],
  ["false_positive", "False positive"], ["closed", "Closed"],
];
const NOTE_MAX = 2000;

export default function Investigation({ alertId }) {
  const saved = useResource(() => api.getInvestigation(alertId), [alertId]);
  const [status, setStatus] = useState("new");
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [runResult, setRunResult] = useState(null);
  const [runningPlaybook, setRunningPlaybook] = useState(false);
  const [playbookError, setPlaybookError] = useState(null);

  useEffect(() => {
    if (saved.data) { setStatus(saved.data.status); setNote(saved.data.analyst_note || ""); }
  }, [saved.data]);

  const dirty = saved.data ? status !== saved.data.status || note.trim() !== (saved.data.analyst_note || "") : false;

  useEffect(() => {
    let active = true;
    api.getOrchestratedInvestigation(alertId).then((data) => { if (active) setRunResult(data); })
      .catch(() => { if (active) setRunResult(null); });
    return () => { active = false; };
  }, [alertId]);

  const runPlaybook = async () => {
    setRunningPlaybook(true); setPlaybookError(null);
    try { setRunResult(await api.runOrchestratedInvestigation(alertId)); }
    catch (e) { setPlaybookError(e); }
    finally { setRunningPlaybook(false); }
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      await api.saveInvestigation(alertId, { status, analyst_note: note });
      saved.reload();
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="ai-block" aria-labelledby={`inv-${alertId}`}>
      <div className="layer layer-human" id={`inv-${alertId}`}>
        <span className="layer-tag">Analyst verdict</span>
        Recorded by a person. Only a human decision here counts as a confirmed finding; the model and the LLM never set it.
      </div>
      <div className="evidence">
        <h3>Autonomous investigation workflow</h3>
        <p className="caption">Runs deterministic evidence collection, validation, threat-context hypotheses, and response planning. This does not block traffic or make the human verdict.</p>
        <div className="row-actions">
          <button type="button" className="btn btn-primary btn-small" onClick={runPlaybook} disabled={runningPlaybook}>{runningPlaybook ? "Running investigation…" : runResult ? "Run investigation again" : "Run investigation"}</button>
          {runResult?.persisted_at && <span className="small muted">Saved {formatDateTime(runResult.persisted_at)} · run #{runResult.run_id}</span>}
        </div>
        {playbookError && <ErrorNotice title="Investigation workflow failed" error={playbookError} onRetry={runPlaybook} />}
        {runResult && <div className="playbook-result">
          <p><strong>Priority:</strong> {String(runResult.priority || "unknown").replaceAll("_", " ")}</p>
          <h4>Workflow stages</h4><ol>{(runResult.workflow || []).map((stage) => <li key={stage.stage}><strong>{stage.stage.replaceAll("_", " ")}</strong> — {stage.status}</li>)}</ol>
          <h4>Threat hypotheses (not confirmed findings)</h4><ul>{(runResult.hypotheses || []).map((h, i) => <li key={`${h.label}-${i}`}><strong>{h.label}</strong>{h.mitre_attack?.length ? ` · ATT&CK ${h.mitre_attack.join(", ")}` : ""}<p className="caption">{h.reason}</p></li>)}</ul>
          <h4>Recommended analyst steps</h4><ol>{(runResult.recommended_steps || []).map((step, i) => <li key={i}>{step}</li>)}</ol>
          <h4>Limitations</h4><ul>{(runResult.limitations || []).map((item, i) => <li key={i}>{item}</li>)}</ul>
        </div>}
      </div>
      {saved.loading && !saved.data && <Loading label="Loading analyst notes…" />}
      {saved.error && !saved.data && <ErrorNotice title="Could not load analyst notes" error={saved.error} onRetry={saved.reload} />}
      {saved.data && (
        <div className="form-grid">
          <label>
            Investigation status
            <select value={status} onChange={(e) => setStatus(e.target.value)} disabled={saving}>
              {STATUSES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
            </select>
          </label>
          <label>
            Analyst note
            <textarea value={note} maxLength={NOTE_MAX} onChange={(e) => setNote(e.target.value)} disabled={saving} placeholder="What did you check, and what did you conclude?" />
            <span className="small muted">{note.length} / {NOTE_MAX}</span>
          </label>
          {error && <ErrorNotice title="Could not save" error={error} />}
          <div className="row-actions">
            <button type="button" className="btn btn-primary btn-small" onClick={save} disabled={saving || !dirty}>{saving ? "Saving…" : "Save verdict"}</button>
            {saved.data.updated_at && <span className="small muted">Last saved {formatDateTime(saved.data.updated_at)} by a human analyst</span>}
            {saved.data.audit_trail?.length > 0 && <div className="audit-trail"><h4>Audit trail</h4><ol>{saved.data.audit_trail.map((event, i) => <li key={`${event.event_type}-${event.created_at}-${i}`}><strong>{event.event_type.replaceAll("_", " ")}</strong> · {event.actor_type} · {formatDateTime(event.created_at)}{event.details?.status ? ` · status: ${event.details.status}` : ""}{event.details?.priority ? ` · priority: ${event.details.priority}` : ""}</li>)}</ol></div>}
          </div>
        </div>
      )}
    </section>
  );
}
