import { MODEL_METRICS, formatDateTime, formatMetric, formatNumber } from "../format.js";
import { Loading, isUnavailable } from "./Notices.jsx";

export default function ModelMetrics({ metrics, loading, error }) {
  if (!metrics && loading) return <Loading label="Loading model metrics…" />;
  if (!metrics) {
    return (
      <p className="muted">
        {isUnavailable(error)
          ? "Model metrics unavailable while the backend is down."
          : error?.message || "No model metrics."}
      </p>
    );
  }
  return (
    <>
      <div className="stats">
        {MODEL_METRICS.map(({ key, label }) => (
          <div className="stat" key={key}>
            <div className="stat-label">{label}</div>
            <div className="stat-value">{formatMetric(metrics[key])}</div>
          </div>
        ))}
      </div>
      <dl className="kv metrics-meta">
        {metrics.dataset_name != null && (<><dt>Dataset</dt><dd>{metrics.dataset_name} (held-out evaluation split)</dd></>)}
        {metrics.evaluation_samples != null && (
          <><dt>Evaluation flows</dt><dd>{formatNumber(metrics.evaluation_samples)}
            {metrics.benign_evaluation_samples != null && metrics.attack_evaluation_samples != null
              ? ` (${formatNumber(metrics.benign_evaluation_samples)} benign, ${formatNumber(metrics.attack_evaluation_samples)} attack)` : ""}</dd></>
        )}
        {metrics.training_samples != null && (<><dt>Training flows</dt><dd>{formatNumber(metrics.training_samples)} (benign only)</dd></>)}
        {metrics.threshold != null && (<><dt>Decision threshold</dt><dd>{formatMetric(metrics.threshold)}. A flow is predicted Anomaly (attack = positive class) when its anomaly score is above this value.</dd></>)}
        {metrics.timestamp_utc && (<><dt>Evaluated</dt><dd>{formatDateTime(metrics.timestamp_utc)}</dd></>)}
      </dl>
      <p className="caption">Offline results on held-out CICIDS2017 flows. They do not establish performance against unseen real-world or zero-day attacks.</p>
      {metrics.limitations ? <p className="caption">{metrics.limitations}</p> : null}
    </>
  );
}
