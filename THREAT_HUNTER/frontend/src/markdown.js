// Minimal, dependency-free Markdown parser for assistant answers. It produces a plain data tree that React renders as elements,
// so model output is NEVER injected as HTML (no dangerouslySetInnerHTML) and links are restricted to http(s)/mailto.

export function safeHref(url) {
  const u = String(url || "").trim();
  return /^(https?:\/\/|mailto:)/i.test(u) ? u : null;
}

export function parseInline(text) {
  const out = [];
  let i = 0;
  let buf = "";
  const flush = () => { if (buf) { out.push({ t: "text", v: buf }); buf = ""; } };
  const s = String(text ?? "");
  while (i < s.length) {
    const ch = s[i];
    if (ch === "`") {
      const end = s.indexOf("`", i + 1);
      if (end > i) { flush(); out.push({ t: "code", v: s.slice(i + 1, end) }); i = end + 1; continue; }
    }
    if (s.startsWith("**", i) || s.startsWith("__", i)) {
      const mark = s.slice(i, i + 2);
      const end = s.indexOf(mark, i + 2);
      if (end > i + 2) { flush(); out.push({ t: "strong", c: parseInline(s.slice(i + 2, end)) }); i = end + 2; continue; }
    }
    if ((ch === "*" || ch === "_") && s[i + 1] && s[i + 1] !== " " && s[i + 1] !== ch) {
      const end = s.indexOf(ch, i + 1);
      const prev = s[i - 1];
      if (end > i + 1 && s[end - 1] !== " " && !(ch === "_" && prev && /\w/.test(prev))) {
        flush(); out.push({ t: "em", c: parseInline(s.slice(i + 1, end)) }); i = end + 1; continue;
      }
    }
    if (ch === "[") {
      const m = /^\[([^\]]+)\]\(([^)\s]+)\)/.exec(s.slice(i));
      if (m) {
        flush();
        const href = safeHref(m[2]);
        out.push(href ? { t: "link", href, c: parseInline(m[1]) } : { t: "text", v: m[1] });
        i += m[0].length; continue;
      }
    }
    buf += ch; i += 1;
  }
  flush();
  return out;
}

const isTableSep = (l) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l || "");
const cells = (l) => l.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());

export function parseMarkdown(src) {
  const lines = String(src ?? "").replace(/\r\n?/g, "\n").split("\n");
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i += 1; continue; }
    const fence = /^\s*(```|~~~)\s*([\w+-]*)\s*$/.exec(line);
    if (fence) {
      const body = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith(fence[1])) { body.push(lines[i]); i += 1; }
      i += 1;                                           // closing fence (an unterminated fence runs to the end of the text)
      blocks.push({ t: "code", lang: fence[2] || "", text: body.join("\n") });
      continue;
    }
    const hd = /^(#{1,6})\s+(.*)$/.exec(line);
    if (hd) { blocks.push({ t: "heading", level: hd[1].length, c: parseInline(hd[2].replace(/\s+#+\s*$/, "")) }); i += 1; continue; }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) { blocks.push({ t: "hr" }); i += 1; continue; }
    if (line.includes("|") && isTableSep(lines[i + 1])) {
      const head = cells(line);
      const rows = [];
      i += 2;
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) { rows.push(cells(lines[i])); i += 1; }
      blocks.push({ t: "table", head: head.map(parseInline), rows: rows.map((r) => r.map(parseInline)) });
      continue;
    }
    if (/^\s*>\s?/.test(line)) {
      const q = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) { q.push(lines[i].replace(/^\s*>\s?/, "")); i += 1; }
      blocks.push({ t: "quote", c: parseInline(q.join(" ")) });
      continue;
    }
    const ul = /^\s*[-*+]\s+(.*)$/, ol = /^\s*\d+[.)]\s+(.*)$/;
    if (ul.test(line) || ol.test(line)) {
      const ordered = ol.test(line);
      const rx = ordered ? ol : ul;
      const items = [];
      while (i < lines.length && rx.test(lines[i])) { items.push(parseInline(rx.exec(lines[i])[1])); i += 1; }
      blocks.push({ t: ordered ? "ol" : "ul", items });
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^\s*(```|~~~|#{1,6}\s|>\s?|[-*+]\s+|\d+[.)]\s+)/.test(lines[i])) { para.push(lines[i]); i += 1; }
    if (!para.length) { para.push(lines[i]); i += 1; }
    blocks.push({ t: "p", c: parseInline(para.join(" ")) });
  }
  return blocks;
}
