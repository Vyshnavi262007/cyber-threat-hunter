import { useCallback, useEffect, useRef, useState } from "react";
import Markdown, { CopyButton } from "../components/Markdown.jsx";
import { MAX_MESSAGE_CHARS, MODULE_LABELS, SUGGESTED_QUESTIONS, gemini, validateMessage } from "../gemini.js";
import { fmtTs } from "../ui.jsx";

const CONTEXT_OPTIONS = ["general", "overview", "dataset", "realtime", "agents", "alerts", "investigations", "cloud", "model"];

function Message({ m, onRetry, busy }) {
  const isUser = m.role === "user";
  const failed = m.status === "error";
  return (
    <div className={`gm-msg ${isUser ? "gm-user" : "gm-bot"} ${failed ? "gm-failed" : ""}`}>
      <div className="gm-meta"><b>{isUser ? "You" : "Gemini"}</b>{m.model && <span> · {m.model}</span>}{m.created_at && <span> · {fmtTs(m.created_at)}</span>}</div>
      {isUser || failed ? <div className="gm-text">{m.content}</div> : <Markdown text={m.content} />}
      {failed && <div className="gm-actions"><button type="button" className="btn btn-small btn-primary" onClick={onRetry} disabled={busy}>Retry</button><span className="small muted"> Error code: {m.error_code}</span></div>}
      {!isUser && !failed && (
        <>
          {m.notes?.length > 0 && <div className="gm-notes" role="note"><b>Automated checks:</b><ul>{m.notes.map((n, i) => <li key={i}>{n}</li>)}</ul></div>}
          {m.context_used?.length > 0 && <div className="small muted">Application data provided: {m.context_used.join(", ")}. Anything not listed was not available to Gemini.</div>}
          <div className="gm-actions"><CopyButton text={m.content} label="Copy response" /></div>
        </>
      )}
    </div>
  );
}

export default function GeminiAssistantPage() {
  const [status, setStatus] = useState(null);
  const [convs, setConvs] = useState([]);
  const [listError, setListError] = useState("");
  const [active, setActive] = useState(null);          // {id, title, messages}
  const [input, setInput] = useState("");
  const [context, setContext] = useState("general");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [renaming, setRenaming] = useState(null);       // {id, title}
  const [confirmDelete, setConfirmDelete] = useState(null);
  const [navOpen, setNavOpen] = useState(false);
  const endRef = useRef(null);

  const loadList = useCallback(async () => {
    try { setConvs((await gemini.list()).conversations); setListError(""); } catch (e) { setListError(e.message); }
  }, []);
  useEffect(() => { gemini.status().then(setStatus).catch((e) => setStatus({ ready: false, message: e.message, error: true })); loadList(); }, [loadList]);
  useEffect(() => { endRef.current?.scrollIntoView?.({ behavior: "smooth", block: "end" }); }, [active?.messages?.length, busy]);

  const open = async (id) => {
    setError(""); setNavOpen(false);
    try { setActive(await gemini.get(id)); } catch (e) { setError(e.message); }
  };
  const newConversation = () => { setActive(null); setError(""); setInput(""); setNavOpen(false); };

  const send = async (text, module = context) => {
    const problem = validateMessage(text);
    if (problem) { setError(problem); return; }
    setError(""); setBusy(true);
    const clean = text.trim();
    let conv = active;
    try {
      if (!conv) { conv = await gemini.create({ module }); setActive({ ...conv, messages: [] }); }
      const optimistic = { id: `tmp-${Date.now()}`, role: "user", content: clean, status: "ok" };
      setActive((a) => ({ ...(a || conv), messages: [...(a?.messages || conv.messages || []), optimistic] }));
      setInput("");
      const r = await gemini.send(conv.id, clean, module);
      setActive((a) => ({ ...(a || conv), title: r.conversation.title, messages: [...(a.messages || []).filter((m) => m.id !== optimistic.id), r.user_message, r.assistant_message] }));
      loadList();
    } catch (e) {
      setError(e.message);
      if (conv) { try { setActive(await gemini.get(conv.id)); } catch { /* keep optimistic view */ } }
    } finally { setBusy(false); }
  };

  const retry = async () => {
    if (!active) return;
    setBusy(true); setError("");
    try {
      const r = await gemini.retry(active.id, context);
      setActive((a) => ({ ...a, messages: [...a.messages.slice(0, -1), r.assistant_message] }));
      loadList();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const rename = async () => {
    if (!renaming) return;
    try { await gemini.rename(renaming.id, renaming.title); if (active?.id === renaming.id) setActive((a) => ({ ...a, title: renaming.title.trim() })); setRenaming(null); loadList(); }
    catch (e) { setError(e.message); }
  };
  const remove = async () => {
    const id = confirmDelete.id;
    try { await gemini.remove(id); setConfirmDelete(null); if (active?.id === id) setActive(null); loadList(); } catch (e) { setError(e.message); setConfirmDelete(null); }
  };

  const ready = status?.ready;
  const empty = !active || active.messages.length === 0;
  return (
    <div className="gm-shell">
      <aside className={`gm-side card ${navOpen ? "open" : ""}`} aria-label="Conversations">
        <button type="button" className="btn btn-primary gm-new" onClick={newConversation}>＋ New conversation</button>
        {listError && <div className="notice notice-error small" role="alert">{listError}</div>}
        {convs.length === 0 && !listError && <p className="small muted">No previous conversations yet.</p>}
        <ul className="gm-list">
          {convs.map((c) => (
            <li key={c.id} className={active?.id === c.id ? "active" : ""}>
              {renaming?.id === c.id ? (
                <form onSubmit={(e) => { e.preventDefault(); rename(); }} className="gm-rename">
                  <input autoFocus aria-label="Conversation title" value={renaming.title} maxLength={120} onChange={(e) => setRenaming({ id: c.id, title: e.target.value })} />
                  <button className="btn btn-small btn-primary" type="submit">Save</button>
                  <button className="btn btn-small" type="button" onClick={() => setRenaming(null)}>Cancel</button>
                </form>
              ) : (
                <>
                  <button type="button" className="gm-title" onClick={() => open(c.id)} title={c.title}>{c.title}<small>{fmtTs(c.updated_at)} · {c.message_count} msg</small></button>
                  <span className="gm-row-actions">
                    <button type="button" className="btn btn-small" onClick={() => setRenaming({ id: c.id, title: c.title })} aria-label={`Rename ${c.title}`}>✎</button>
                    <button type="button" className="btn btn-small" onClick={() => setConfirmDelete(c)} aria-label={`Delete ${c.title}`}>🗑</button>
                  </span>
                </>
              )}
            </li>))}
        </ul>
      </aside>

      <section className="gm-main card" aria-label="Gemini AI Assistant">
        <header className="gm-head">
          <button type="button" className="btn btn-small gm-toggle" onClick={() => setNavOpen((v) => !v)} aria-label="Toggle conversations">☰ Chats</button>
          <div><h2>{active?.title || "Gemini AI Assistant"}</h2>
            <p className="small muted">Supplementary cybersecurity explainer. It reads your application data but cannot block, isolate or change anything, and it never overrides ML or agent results.</p></div>
          <label className="gm-context small">Data context
            <select value={context} onChange={(e) => setContext(e.target.value)} disabled={busy}>{CONTEXT_OPTIONS.map((m) => <option key={m} value={m}>{MODULE_LABELS[m]}</option>)}</select>
          </label>
        </header>

        {status && !ready && <div className={`notice ${status.error ? "notice-error" : ""}`} role="status"><b>Gemini is not available.</b> {status.message || "Configuration is incomplete."}<br /><span className="small">The rest of the dashboard works normally without Gemini.</span></div>}

        <div className="gm-thread" aria-live="polite">
          {empty ? (
            <div className="gm-empty">
              <div className="gm-empty-icon" aria-hidden="true">✦</div>
              <h3>Ask about your security data</h3>
              <p className="muted small">Answers come from the Gemini API and are grounded in the records of this application. If something is not in your data, Gemini will say so.</p>
              <div className="gm-suggest">{SUGGESTED_QUESTIONS.map((q) => <button key={q.text} type="button" className="btn gm-chip" disabled={busy || !ready} onClick={() => { setContext(q.module); send(q.text, q.module); }}>{q.text}</button>)}</div>
            </div>
          ) : active.messages.map((m) => <Message key={m.id} m={m} onRetry={retry} busy={busy} />)}
          {busy && <div className="gm-msg gm-bot gm-loading" role="status"><span className="gm-dots" aria-hidden="true"><i /><i /><i /></span> Gemini is analysing your data…</div>}
          <div ref={endRef} />
        </div>

        {error && <div className="notice notice-error" role="alert">{error}</div>}
        <form className="gm-input" onSubmit={(e) => { e.preventDefault(); send(input); }}>
          <textarea aria-label="Message to Gemini" rows={2} value={input} placeholder={ready ? "Ask about alerts, datasets, agents, models…" : "Gemini is not configured"} maxLength={MAX_MESSAGE_CHARS + 200}
            onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); if (!busy && ready) send(input); } }} disabled={busy || !ready} />
          <div className="gm-send"><span className="small muted">{input.trim().length}/{MAX_MESSAGE_CHARS}</span><button type="submit" className="btn btn-primary" disabled={busy || !ready || !input.trim()}>{busy ? "Sending…" : "Send"}</button></div>
        </form>
        <p className="small muted gm-foot">Never paste passwords or API keys. Credentials are stripped automatically, but do not rely on that.</p>
      </section>

      {confirmDelete && (
        <div className="gm-modal" role="dialog" aria-modal="true" aria-labelledby="gm-del-t">
          <div className="gm-dialog card"><h3 id="gm-del-t">Delete conversation?</h3>
            <p>“{confirmDelete.title}” and all of its messages will be permanently deleted.</p>
            <div className="gm-actions"><button className="btn" type="button" onClick={() => setConfirmDelete(null)}>Cancel</button><button className="btn btn-primary gm-danger" type="button" onClick={remove}>Delete</button></div></div>
        </div>)}
    </div>
  );
}
