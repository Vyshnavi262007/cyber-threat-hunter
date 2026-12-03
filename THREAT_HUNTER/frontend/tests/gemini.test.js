import { test } from "node:test";
import assert from "node:assert/strict";
import { createApi } from "../src/api.js";
import { MODULE_PROMPTS, MODULE_LABELS, SUGGESTED_QUESTIONS, MAX_MESSAGE_CHARS, validateMessage, contextParams } from "../src/gemini.js";

test("the eight required suggested questions are present and map to a valid context module", () => {
  const want = ["Explain the latest security alerts.", "Summarize my dataset analysis.", "Explain the detected anomalies.", "Explain the six-agent workflow.",
    "What does this risk score mean?", "Explain precision, recall and F1 score.", "Help investigate suspicious traffic.", "Suggest defensive security measures."];
  assert.deepEqual(SUGGESTED_QUESTIONS.map((q) => q.text), want);
  for (const q of SUGGESTED_QUESTIONS) assert.ok(MODULE_LABELS[q.module], q.module);
});

test("every one of the eight dashboard modules has contextual prompts", () => {
  for (const m of ["overview", "dataset", "realtime", "agents", "alerts", "investigations", "cloud", "model"]) assert.ok(MODULE_PROMPTS[m]?.length >= 3, m);
});

test("validateMessage", () => {
  assert.ok(validateMessage("")); assert.ok(validateMessage("   ")); assert.ok(validateMessage(null));
  assert.ok(validateMessage("x".repeat(MAX_MESSAGE_CHARS + 1)));
  assert.equal(validateMessage("ok"), null); assert.equal(validateMessage("x".repeat(MAX_MESSAGE_CHARS)), null);
});

test("contextParams only passes positive integer ids for the right modules", () => {
  assert.deepEqual(contextParams("dataset", { datasetScope: { job: "12" } }), { job_id: 12 });
  assert.deepEqual(contextParams("agents", { datasetScope: { job: 3 } }), { job_id: 3 });
  assert.deepEqual(contextParams("overview", { datasetScope: { job: 3 } }), {});
  assert.deepEqual(contextParams("dataset", { datasetScope: { job: "" } }), {});
  assert.deepEqual(contextParams("dataset", { datasetScope: { job: "abc" } }), {});
  assert.deepEqual(contextParams("investigations", { invId: 7 }), { investigation_id: 7 });
  assert.deepEqual(contextParams("investigations", { invId: null }), {});
});

// The gemini helper uses the shared client; verify the wire contract through a client built on a fake fetch.
const json = (b, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { "Content-Type": "application/json" } });
test("client sends token, JSON body and never any API key", async () => {
  const seen = [];
  const api = createApi({ baseUrl: "/api", getToken: () => "tok123", fetchImpl: async (u, o) => (seen.push({ u, o }), json({ ok: true })) });
  await api.request("POST", "/gemini/assist/", { body: { module: "alerts", question: "q", params: { job_id: 2 } } });
  assert.equal(seen[0].u, "/api/gemini/assist/");
  assert.equal(seen[0].o.headers.Authorization, "Token tok123");
  assert.deepEqual(JSON.parse(seen[0].o.body), { module: "alerts", question: "q", params: { job_id: 2 } });
  assert.ok(!/AIza|api[_-]?key|x-goog/i.test(JSON.stringify(seen[0])));      // the browser never carries a Gemini key
});

test("PATCH and DELETE are real methods on the shared client", async () => {
  const seen = [];
  const api = createApi({ baseUrl: "/api", fetchImpl: async (u, o) => (seen.push(o.method), json({ deleted: true })) });
  await api.request("PATCH", "/gemini/conversations/1/", { body: { title: "x" } });
  await api.request("DELETE", "/gemini/conversations/1/");
  assert.deepEqual(seen, ["PATCH", "DELETE"]);
});

test("not-configured and API errors surface the server message", async () => {
  const api = createApi({ baseUrl: "/api", fetchImpl: async () => json({ error: "Message is too long (max 4000 characters)." }, 400) });
  await assert.rejects(() => api.request("POST", "/gemini/conversations/1/messages/", { body: { content: "x" } }), /too long/);
});
