import { test } from "node:test";
import assert from "node:assert/strict";
import { parseMarkdown, parseInline, safeHref } from "../src/markdown.js";

test("safeHref allows only http(s) and mailto", () => {
  assert.equal(safeHref("https://a.example/x"), "https://a.example/x");
  assert.equal(safeHref("javascript:alert(1)"), null);
  assert.equal(safeHref("  JavaScript:alert(1)"), null);
  assert.equal(safeHref("data:text/html;base64,AAA"), null);
  assert.equal(safeHref("//evil.example"), null);
});

test("unsafe link becomes plain text, never an href", () => {
  const n = parseInline("[click](javascript:alert(1))");
  assert.ok(!n.some((x) => x.t === "link"), "no link node may be produced for a javascript: URL");
  assert.equal(n[0].v, "click");
});

test("raw HTML stays literal text (rendered by React as text, never as markup)", () => {
  const b = parseMarkdown("<script>alert(1)</script> and <img src=x onerror=alert(1)>");
  assert.equal(b[0].t, "p");
  assert.equal(b[0].c[0].t, "text");
  assert.ok(b[0].c[0].v.includes("<script>"));
});

test("headings, lists, bold, italics, inline code", () => {
  const b = parseMarkdown("# Title\n\nSome **bold** and *it* and `code`.\n\n- one\n- two\n\n1. a\n2. b");
  assert.equal(b[0].t, "heading"); assert.equal(b[0].level, 1);
  assert.deepEqual(b[1].c.map((x) => x.t), ["text", "strong", "text", "em", "text", "code", "text"]);
  assert.equal(b[2].t, "ul"); assert.equal(b[2].items.length, 2);
  assert.equal(b[3].t, "ol"); assert.equal(b[3].items.length, 2);
});

test("fenced code keeps content verbatim incl. markdown and html", () => {
  const b = parseMarkdown("```bash\nls -la **x** <b>\n# not a heading\n```\nafter");
  assert.equal(b[0].t, "code"); assert.equal(b[0].lang, "bash"); assert.equal(b[0].text, "ls -la **x** <b>\n# not a heading");
  assert.equal(b[1].t, "p");
});

test("unterminated fence does not hang or lose text", () => {
  const b = parseMarkdown("```py\nprint(1)");
  assert.equal(b[0].t, "code"); assert.equal(b[0].text, "print(1)");
});

test("tables parse into head and rows", () => {
  const b = parseMarkdown("| Metric | Value |\n|---|---|\n| Precision | 0.91 |\n| Recall | 0.88 |");
  assert.equal(b[0].t, "table"); assert.equal(b[0].head.length, 2); assert.equal(b[0].rows.length, 2);
});

test("snake_case words are not italicised and lone markers survive", () => {
  assert.deepEqual(parseInline("src_ip and dst_port"), [{ t: "text", v: "src_ip and dst_port" }]);
  assert.deepEqual(parseInline("2 * 3 = 6"), [{ t: "text", v: "2 * 3 = 6" }]);
});

test("empty / null input is safe; pathological input terminates", () => {
  assert.deepEqual(parseMarkdown(""), []); assert.deepEqual(parseMarkdown(null), []);
  const t0 = Date.now(); parseMarkdown("*".repeat(20000) + "[".repeat(5000) + "`".repeat(5000)); assert.ok(Date.now() - t0 < 3000);
});
