import { useEffect, useState } from "react";
import Markdown, { CopyButton } from "./Markdown.jsx";
import { MODULE_LABELS, MODULE_PROMPTS, MAX_MESSAGE_CHARS, gemini, validateMessage } from "../gemini.js";

// Expandable Gemini panel bound to ONE dashboard module. The backend builds the context from live database records for that module.
export default function ContextAssistant({ module, params = {}, onOpenFull }) {
  const [open, setOpen] = useState(false);
  const [question, setQuestion] = useState("");
  const [state, setState] = useState({ busy: false, error: "", result: null, asked: "" });
  const [status, setStatus] = useState(null);
  const paramsKey = JSON.stringify(params);

  useEffect(() => { setState({ busy: false, error: "", result: null, asked: "" }); setQuestion(""); }, [module, paramsKey]);
  useEffect(() => { if (open && !status) gemini.status().then(setStatus).catch((e) => setStatus({ ready: false, message: e.message })); }, [open, status]);

  const ask = async (q) => {
    const problem = validateMessage(q);
    if (problem) { setState((s) => ({ ...s, error: problem })); return; }
    setState({ busy: true, error: "", result: null, asked: q.trim() });
    try {
      const r = await gemini.assist(module, q.trim(), params);
      setState({ busy: false, error: r.ok ? "" : r.error, result: r.ok ? r : null, asked: q.trim(), code: r.error_code });
    } catch (e) { setState({ busy: false, error: e.message, result: null, asked: q.trim() }); }
  };
  const label = MODULE_LABELS[module] || module;
  return (
    <div className={`ca-root ${open ? "open" : ""}`}>
      {!open && <button type="button" className="ca-fab" onClick={() => setOpen(true)} aria-label={`Ask Gemini about ${label}`}><span aria-hidden="true">✦</span> Ask Gemini</button>}
      {open && (
        <section className="ca-panel card" role="complementary" aria-label={`Gemini assistant for ${label}`}>
          <header className="ca-head"><div><strong>✦ Gemini · {label}</strong><div className="small muted">Uses live data from this module only</div></div>
            <button type="button" className="btn btn-small" onClick={() => setOpen(false)} aria-label="Close Gemini panel">✕</button></header>
          {status && !status.ready && <div className="notice small" role="status">{status.message || "Gemini is not available."}</div>}
          <div className="ca-chips">{(MODULE_PROMPTS[module] || []).map((p) => <button key={p} type="button" className="btn btn-small gm-chip" disabled={state.busy || (status && !status.ready)} onClick={() => { setQuestion(p); ask(p); }}>{p}</button>)}</div>
          <form className="ca-form" onSubmit={(e) => { e.preventDefault(); ask(question); }}>
            <textarea aria-label={`Ask Gemini about ${label}`} rows={2} value={question} maxLength={MAX_MESSAGE_CHARS + 200} placeholder={`Ask about ${label.toLowerCase()}…`}
              onChange={(e) => setQuestion(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); if (!state.busy) ask(question); } }} disabled={state.busy} />
            <button type="submit" className="btn btn-primary btn-small" disabled={state.busy || !question.trim() || (status && !status.ready)}>{state.busy ? "Asking…" : "Ask"}</button>
          </form>
          <div className="ca-body" aria-live="polite">
            {state.busy && <p className="small" role="status"><span className="gm-dots" aria-hidden="true"><i /><i /><i /></span> Gemini is analysing {label.toLowerCase()} data…</p>}
            {state.error && <div className="notice notice-error small" role="alert">{state.error}<div><button type="button" className="btn btn-small" onClick={() => ask(state.asked || question)} disabled={state.busy || !(state.asked || question).trim()}>Retry</button></div></div>}
            {state.result && (
              <>
                <Markdown text={state.result.answer} />
                {state.result.notes?.length > 0 && <div className="gm-notes" role="note"><b>Automated checks:</b><ul>{state.result.notes.map((n, i) => <li key={i}>{n}</li>)}</ul></div>}
                <div className="small muted">Data provided: {state.result.context_used?.join(", ") || "none"}. Missing items were not available to Gemini.</div>
                <div className="gm-actions"><CopyButton text={state.result.answer} label="Copy response" />{onOpenFull && <button type="button" className="btn btn-small" onClick={onOpenFull}>Open full assistant</button>}</div>
              </>)}
          </div>
          <p className="small muted ca-foot">Supplementary explanation only. It does not change detections and cannot take action.</p>
        </section>)}
    </div>
  );
}
