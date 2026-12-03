import { useEffect, useState } from "react";
import { api, ApiError } from "../api.js";
import { formatDateTime } from "../format.js";
import { useResource } from "../useResource.js";
import { ErrorNotice, Loading } from "./Notices.jsx";

const SOURCE_LABELS = { observed_feature: "Observed", existing_alert: "Existing alert", model_inference: "Model inference" };

function List({ items, ordered }) {
  if (!items || items.length === 0) return <p className="muted small">None provided.</p>;
  const Tag = ordered ? "ol" : "ul";
  return <Tag>{items.map((t, i) => <li key={i}>{t}</li>)}</Tag>;
}

function AnalysisBody({ analysis }) {
  const cat = analysis.potential_threat_category || {};
  const conf = analysis.confidence_and_limitations || {};
  return (
    <>
      <h4>Threat summary</h4>
      <p className="explanation">{analysis.threat_summary}</p>

      <h4>Evidence</h4>
      <ul>
        {(analysis.evidence || []).map((e, i) => (
          <li key={i}><span className={`src-tag src-${e.source}`}>{SOURCE_LABELS[e.source] || e.source}</span>{e.observation}</li>
        ))}
      </ul>

      <h4>Potential threat category</h4>
      <p>
        <span className={`badge ${cat.supported ? "badge-hyp" : "badge-und"}`}>{cat.supported ? "Hypothesis" : "Undetermined"}</span>{" "}
        <strong>{cat.label}</strong>
      </p>
      <p className="small">{cat.reasoning}</p>

      <h4>Severity explanation</h4>
      <p className="small">{analysis.severity_explanation}</p>

      <h4>Recommended investigation steps</h4>
      <List items={analysis.investigation_steps} ordered />

      <h4>Confidence and limitations</h4>
      <p className="caption">No numeric confidence is given; uncertainty is described in words.</p>
      <p className="small"><strong>Observed:</strong></p><List items={conf.observed} />
      <p className="small"><strong>Inferred:</strong></p><List items={conf.inferred} />
      <p className="small"><strong>Limitations:</strong></p><List items={conf.limitations} />

      <h4>False-positive considerations</h4>
      <List items={analysis.false_positive_considerations} />

      <h4>Next steps and extra telemetry</h4>
      <List items={analysis.next_steps} />
    </>
  );
}

export default function AlertAnalysis({ alertId }) {
  const status = useResource(() => api.getLlmStatus(), []);
  const stored = useResource(
    () => api.getAlertAnalysis(alertId).catch((e) => { if (e instanceof ApiError && e.status === 404) return null; throw e; }),
    [alertId],
  );
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => { setResult(null); setError(null); }, [alertId]);

  const run = async (refresh = false) => {
    setRunning(true);
    setError(null);
    try {
      const data = await api.analyzeAlert(alertId, { refresh });
      setResult(data);
      if (data.source === "llm") stored.reload();
    } catch (e) {
      setError(e);
    } finally {
      setRunning(false);
    }
  };

  const shown = result || stored.data;
  const configured = status.data ? status.data.configured : null;
  const isLlm = shown && shown.source === "llm";

  return (
    <section className="ai-block" aria-labelledby={`ai-${alertId}`}>
      <div className="layer layer-llm" id={`ai-${alertId}`}>
        <span className="layer-tag">LLM explanation</span>
        A generated interpretation of the stored evidence. It is not a detection, does not change the ML prediction, risk level or severity, and is not confirmation of an attack.
      </div>

      {configured === false && (
        <p className="caption">
          No LLM provider is configured, so a clearly labelled rule-based summary is used.
          {status.data?.missing_settings ? ` Missing settings: ${status.data.missing_settings.join(", ")}.` : ""}
        </p>
      )}
      {configured === true && <p className="caption">Provider: {status.data.provider} · model: {status.data.model}. Hosted providers may bill per request; analysis runs only when you click.</p>}

      <div className="row-actions">
        <button type="button" className="btn btn-primary btn-small" onClick={() => run(false)} disabled={running}>
          {running ? "Analyzing…" : shown ? "Analyze again" : "Analyze threat"}
        </button>
        {shown && isLlm && !running && (
          <button type="button" className="btn btn-small" onClick={() => run(true)}>Regenerate (new LLM request)</button>
        )}
      </div>

      {running && <Loading label="Analyzing this alert… this can take up to a minute." />}
      {error && <ErrorNotice title="Analysis could not be completed" error={error} onRetry={() => run(false)} />}
      {stored.error && !shown && !(stored.error instanceof ApiError) && <p className="muted small">Saved analysis unavailable right now.</p>}

      {shown && !running && (
        <>
          <p>
            <span className={`badge ${isLlm ? "badge-llm" : "badge-fallback"}`}>
              {isLlm ? `Generated by LLM · ${shown.provider?.name || ""} ${shown.provider?.model || ""}`.trim() : "Rule-based fallback · not generated by an LLM"}
            </span>
            {shown.generated_at && <span className="muted small"> {shown.cached ? "Saved analysis from" : "Generated"} {formatDateTime(shown.generated_at)}</span>}
          </p>
          {shown.llm_status === "error" && shown.llm_error && (
            <div className="notice notice-warn" role="alert">
              <strong>The LLM request failed: {shown.llm_error.message}</strong>
              <p>The rule-based summary below was used instead.</p>
              <button type="button" className="btn btn-small" onClick={() => run(false)} disabled={running}>Retry LLM analysis</button>
            </div>
          )}
          {shown.analysis && <AnalysisBody analysis={shown.analysis} />}
          {!shown.analysis && <p className="muted small">The saved analysis could not be displayed.</p>}
        </>
      )}
      {!shown && !running && !error && stored.loading && <Loading label="Checking for a saved analysis…" />}
    </section>
  );
}
