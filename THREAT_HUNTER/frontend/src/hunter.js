// Helpers for the new platform endpoints: uploads, file downloads and the Server-Sent-Events stream.
// SSE is read with fetch() (not EventSource) so the Authorization header can be sent.
import { API_BASE, api, notifyUnauthorized } from "./api.js";
import { getToken } from "./auth.js";

export const h = api;                       // h.get / h.request (JSON, token attached)

export async function login(username, password) {
  const r = await fetch(`${API_BASE}/auth/login/`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `Login failed (HTTP ${r.status})`);
  return body;
}

export async function uploadDataset(file) {
  const fd = new FormData();
  fd.append("file", file);
  const r = await fetch(`${API_BASE}/datasets/`, { method: "POST", headers: { Authorization: `Token ${getToken()}` }, body: fd });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401) notifyUnauthorized();
  if (!r.ok && r.status !== 422) throw new Error(body.error || `Upload failed (HTTP ${r.status})`);
  return { ...body, _http: r.status };
}

export async function uploadEvaluationDataset(file, threshold_method = "max_f1") {
  const fd = new FormData(); fd.append("file", file); fd.append("threshold_method", threshold_method);
  const r = await fetch(`${API_BASE}/model-evaluation/`, { method: "POST", headers: { Authorization: `Token ${getToken()}` }, body: fd });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401) notifyUnauthorized();
  if (!r.ok) throw new Error(body.error || `Evaluation request failed (HTTP ${r.status})`);
  return body;
}


export async function download(path, filename) {
  const r = await fetch(`${API_BASE}${path}`, { headers: { Authorization: `Token ${getToken()}` } });
  if (r.status === 401) notifyUnauthorized();
  if (!r.ok) throw new Error(`Download failed (HTTP ${r.status})`);
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// Calls onEvent({type,data}) for every SSE message; returns an abort function.
// Reconnects with exponential back-off (1s,2s,4s... max 15s) if the stream drops (e.g. backend restart); HTTP 401 stops (sign in again).
export function streamEvents(path, onEvent, onState, { fetchImpl, baseDelayMs = 1000, maxDelayMs = 15000 } = {}) {
  const ctrl = new AbortController();
  const doFetch = fetchImpl || ((...a) => fetch(...a));
  (async () => {
    let delay = baseDelayMs;
    while (!ctrl.signal.aborted) {
      try {
        onState?.("connecting");
        const r = await doFetch(`${API_BASE}${path}`, { headers: { Authorization: `Token ${getToken()}`, Accept: "text/event-stream" }, signal: ctrl.signal });
        if (r.status === 401) { notifyUnauthorized(); onState?.("unauthorized"); return; }
        if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
        onState?.("open");
        delay = baseDelayMs;
        const reader = r.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const raw = buf.slice(0, i); buf = buf.slice(i + 2);
            const type = (/^event: (.*)$/m.exec(raw) || [])[1];
            const data = (/^data: (.*)$/m.exec(raw) || [])[1];
            if (type && data) { try { onEvent({ type, data: JSON.parse(data) }); } catch { /* ignore malformed event */ } }
          }
        }
      } catch (e) {
        if (ctrl.signal.aborted || e.name === "AbortError") return;
      }
      if (ctrl.signal.aborted) return;
      onState?.("reconnecting");
      await new Promise((res) => setTimeout(res, delay));
      delay = Math.min(delay * 2, maxDelayMs);
    }
  })();
  return () => ctrl.abort();
}
