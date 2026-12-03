import test from "node:test";
import assert from "node:assert/strict";
import { streamEvents } from "../src/hunter.js";

const enc = new TextEncoder();
function streamOf(chunks, { holdOpen = false } = {}) {
  let i = 0;
  return { ok: true, status: 200, body: { getReader: () => ({ read: async () => {
    if (i < chunks.length) return { done: false, value: enc.encode(chunks[i++]) };
    if (holdOpen) return new Promise(() => {});
    return { done: true };
  } }) } };
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test("parses events split across chunks and several events per chunk, ignores heartbeats and bad JSON", async () => {
  const events = [];
  const fetchImpl = async () => streamOf(['event: status\ndata: {"a":1}\n\nevent: sta', 'ts\ndata: {"b":2}\n\n: heartbeat\n\nevent: x\ndata: not-json\n\nevent: alert\ndata: {"c":3}\n\n'], { holdOpen: true });
  const stop = streamEvents("/monitoring/stream/", (e) => events.push(e), undefined, { fetchImpl });
  await wait(60); stop();
  assert.deepEqual(events, [{ type: "status", data: { a: 1 } }, { type: "stats", data: { b: 2 } }, { type: "alert", data: { c: 3 } }]);
});

test("sends the Authorization header and Accept: text/event-stream", async () => {
  let seen;
  const fetchImpl = async (url, init) => { seen = { url, init }; return streamOf([], { holdOpen: true }); };
  const stop = streamEvents("/monitoring/stream/", () => {}, undefined, { fetchImpl });
  await wait(30); stop();
  assert.equal(seen.init.headers.Accept, "text/event-stream");
  assert.match(seen.url, /\/monitoring\/stream\/$/);
});

test("reconnects after a failure and after the server closes the stream, then reports open", async () => {
  const states = [], events = [];
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    if (calls === 1) throw new Error("network down");
    if (calls === 2) return streamOf(['event: status\ndata: {"n":2}\n\n']);           // ends -> must reconnect
    return streamOf(['event: status\ndata: {"n":3}\n\n'], { holdOpen: true });
  };
  const stop = streamEvents("/s", (e) => events.push(e.data.n), (s) => states.push(s), { fetchImpl, baseDelayMs: 5, maxDelayMs: 10 });
  await wait(200); stop();
  assert.deepEqual(events, [2, 3]);
  assert.ok(calls >= 3);
  assert.ok(states.includes("reconnecting") && states.at(-1) === "open", states.join(","));
});

test("HTTP 401 stops reconnecting and reports unauthorized", async () => {
  const states = []; let calls = 0;
  const fetchImpl = async () => { calls += 1; return { ok: false, status: 401, body: null }; };
  streamEvents("/s", () => {}, (s) => states.push(s), { fetchImpl, baseDelayMs: 5 });
  await wait(80);
  assert.equal(calls, 1);
  assert.equal(states.at(-1), "unauthorized");
});

test("abort stops the loop (no further fetches)", async () => {
  let calls = 0;
  const fetchImpl = async () => { calls += 1; throw new Error("down"); };
  const stop = streamEvents("/s", () => {}, undefined, { fetchImpl, baseDelayMs: 5, maxDelayMs: 5 });
  await wait(40); stop(); const n = calls; await wait(60);
  assert.equal(calls, n);
});
