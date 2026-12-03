import { useEffect } from "react";

export const sevClass = (s) => ({ Critical: "level-critical", High: "level-high", Medium: "level-medium", Low: "level-low" }[s] || "");
export const fmtTs = (v) => (v ? new Date(typeof v === "number" ? v * 1000 : v).toLocaleString() : "-");
export const pct = (v, d = 1) => (v === null || v === undefined ? "n/a" : `${(v * 100).toFixed(d)}%`);
export const num = (v) => (v === null || v === undefined ? "-" : Number(v).toLocaleString());

export function Badge({ sev }) { return <span className={`badge ${sevClass(sev)}`}>{sev}</span>; }
export function Stat({ label, value, hint }) {
  return <div className="stat"><div className="stat-label">{label}</div><div className="stat-value">{value}</div>{hint && <div className="stat-hint">{hint}</div>}</div>;
}
export function Err({ error }) { return error ? <div className="notice notice-error" role="alert">{error.message || String(error)}</div> : null; }
export function Loading({ on }) { return on ? <p className="loading">Loading…</p> : null; }
export function Bar({ value, max = 1, label }) {
  const w = Math.max(0, Math.min(100, (value / (max || 1)) * 100));
  return <div className="meter" title={label}><div className="meter-fill" style={{ width: `${w}%` }} /></div>;
}
export function Table({ cols, rows, onRow, empty = "Nothing to show yet." }) {
  if (!rows || !rows.length) return <p className="empty">{empty}</p>;
  return (
    <div className="table-wrap"><table className="alerts">
      <thead><tr>{cols.map((c) => <th key={c.h}>{c.h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => (
        <tr key={r.id ?? i} onClick={onRow ? () => onRow(r) : undefined} style={onRow ? { cursor: "pointer" } : undefined}>
          {cols.map((c) => <td key={c.h} className={c.cls}>{c.f(r)}</td>)}
        </tr>))}</tbody>
    </table></div>
  );
}
export function Pager({ data, page, onPage }) {
  if (!data) return null;
  const pages = Math.max(1, Math.ceil(data.count / data.page_size));
  return <div className="pager"><button className="btn btn-small" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
    <span>Page {page} of {pages} ({num(data.count)} items)</span>
    <button className="btn btn-small" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button></div>;
}
export function usePoll(reload, ms, active = true) {
  useEffect(() => {
    if (!active) return undefined;
    const t = setInterval(reload, ms);
    return () => clearInterval(t);
  }, [reload, ms, active]);
}
export function Json({ value }) {
  return <details><summary className="small muted">Show structured output</summary><pre>{JSON.stringify(value, null, 2)}</pre></details>;
}
