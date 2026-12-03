import { useState } from "react";
import { parseMarkdown } from "../markdown.js";

export async function copyText(text) {
  try {
    if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(text); return true; }
  } catch { /* fall through to the textarea fallback */ }
  try {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch { return false; }
}

export function CopyButton({ text, label = "Copy", className = "btn btn-small" }) {
  const [state, setState] = useState("idle");
  const click = async () => {
    const ok = await copyText(text);
    setState(ok ? "done" : "failed");
    setTimeout(() => setState("idle"), 1600);
  };
  return <button type="button" className={className} onClick={click} aria-live="polite">{state === "done" ? "Copied ✓" : state === "failed" ? "Copy failed" : label}</button>;
}

function Inline({ nodes }) {
  return nodes.map((n, i) => {
    if (n.t === "text") return n.v;
    if (n.t === "code") return <code key={i} className="md-inline-code">{n.v}</code>;
    if (n.t === "strong") return <strong key={i}><Inline nodes={n.c} /></strong>;
    if (n.t === "em") return <em key={i}><Inline nodes={n.c} /></em>;
    if (n.t === "link") return <a key={i} href={n.href} target="_blank" rel="noopener noreferrer nofollow"><Inline nodes={n.c} /></a>;
    return null;
  });
}

export default function Markdown({ text }) {
  const blocks = parseMarkdown(text);
  return (
    <div className="md">
      {blocks.map((b, i) => {
        switch (b.t) {
          case "heading": { const H = `h${Math.min(6, b.level + 2)}`; return <H key={i} className="md-h"><Inline nodes={b.c} /></H>; }
          case "p": return <p key={i}><Inline nodes={b.c} /></p>;
          case "ul": return <ul key={i}>{b.items.map((it, j) => <li key={j}><Inline nodes={it} /></li>)}</ul>;
          case "ol": return <ol key={i}>{b.items.map((it, j) => <li key={j}><Inline nodes={it} /></li>)}</ol>;
          case "quote": return <blockquote key={i}><Inline nodes={b.c} /></blockquote>;
          case "hr": return <hr key={i} />;
          case "code": return (
            <div className="md-codeblock" key={i}>
              <div className="md-codebar"><span>{b.lang || "text"}</span><CopyButton text={b.text} label="Copy code" /></div>
              <pre><code>{b.text}</code></pre>
            </div>);
          case "table": return (
            <div className="table-wrap" key={i}><table className="md-table"><thead><tr>{b.head.map((c, j) => <th key={j}><Inline nodes={c} /></th>)}</tr></thead>
              <tbody>{b.rows.map((r, j) => <tr key={j}>{r.map((c, k) => <td key={k}><Inline nodes={c} /></td>)}</tr>)}</tbody></table></div>);
          default: return null;
        }
      })}
    </div>
  );
}
