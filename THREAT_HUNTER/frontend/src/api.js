// Thin client for the Django REST API. Reads use GET; the only writes are the on-demand LLM analysis request
// (POST) and the human analyst's status/note (PUT). Nothing here can block, isolate or delete anything.

export class ApiError extends Error {
  constructor(message, { status, details } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

export class BackendUnavailableError extends Error {
  constructor(message, { cause, status } = {}) {
    super(message);
    this.name = "BackendUnavailableError";
    this.cause = cause;
    this.status = status;
  }
}

export function buildQuery(params = {}) {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
  return parts.length ? `?${parts.join("&")}` : "";
}

let unauthorizedHandler = null;
export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = typeof handler === "function" ? handler : null;
}
export function notifyUnauthorized() {
  try { unauthorizedHandler?.(); } catch { /* do not mask the originating request error */ }
}

export function createApi({ baseUrl = "/api", fetchImpl, timeoutMs = 15000, getToken, onUnauthorized } = {}) {
  const base = baseUrl.replace(/\/+$/, "");
  const doFetch = fetchImpl ?? ((...args) => globalThis.fetch(...args));

  async function request(method, path, { params, body: payload, timeoutMs: limitMs } = {}) {
    const url = `${base}${path}${buildQuery(params)}`;
    const limit = limitMs ?? timeoutMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), limit);
    const init = { headers: { Accept: "application/json" }, signal: controller.signal };
    const token = getToken ? getToken() : null;
    if (token) init.headers.Authorization = `Token ${token}`;
    if (method !== "GET") {
      init.method = method;
      if (payload !== undefined) {
        init.headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(payload);
      }
    }
    let response;
    let text;
    try {
      response = await doFetch(url, init);
      text = await response.text();
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new BackendUnavailableError(`The API did not respond within ${Math.round(limit / 1000)} seconds.`, { cause: err });
      }
      throw new BackendUnavailableError("Cannot reach the backend API.", { cause: err });
    } finally {
      clearTimeout(timer);
    }

    let body = null;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }

    const { status } = response;
    // A 401 on a token-authenticated request means the saved session is no longer valid.
    // The public login request is deliberately outside this client, so bad passwords
    // cannot clear a previously valid session.
    if (status === 401 && token) {
      try { (onUnauthorized || unauthorizedHandler)?.(); } catch { /* keep API error intact */ }
    }
    // 502/503/504, or a bodiless 500 from the dev proxy, mean "the backend is not answering".
    if ([502, 503, 504].includes(status) || (status === 500 && body === null && !/html/i.test(text || ""))) {
      throw new BackendUnavailableError("The backend API is not responding.", { status });
    }
    if (!response.ok) {
      const message = (body && (body.error || body.detail)) || `The API returned an error (HTTP ${status}).`;
      throw new ApiError(typeof message === "string" ? message : JSON.stringify(message), {
        status,
        details: body && body.details,
      });
    }
    if (body === null) {
      throw new ApiError("The API returned an unexpected (non-JSON) response.", { status });
    }
    return body;
  }

  const get = (path, params) => request("GET", path, { params });

  return {
    baseUrl: base,
    request,
    get,
    getSummary: () => get("/summary/"),
    getHybridCloud: () => get("/hybrid-cloud/"),
    ingestAwsFlowLogs: (text) => request("POST", "/hybrid-cloud/aws-ingest/", { body: { text }, timeoutMs: 30000 }),
    collectAwsFlowLogs: () => request("POST", "/hybrid-cloud/aws-collect/", { body: {}, timeoutMs: 30000 }),
    getAgents: () => get("/agents/"),
    runAgents: () => request("POST", "/agents/run/", { body: {}, timeoutMs: 30000 }),
    getAlerts: ({ page, pageSize, level, ordering } = {}) =>
      get("/alerts/", { page, page_size: pageSize, level, ordering }),
    getAlert: (id) => get(`/alerts/${encodeURIComponent(id)}/`),
    getModelMetrics: () => get("/model-metrics/"),
    getLlmStatus: () => get("/llm/status/"),
    getAlertAnalysis: (id) => get(`/alerts/${encodeURIComponent(id)}/analysis/`),
    // Server reads the stored alert; only "refresh" may be sent. The LLM call can take a while.
    analyzeAlert: (id, { refresh = false } = {}) =>
      request("POST", `/alerts/${encodeURIComponent(id)}/analyze/`, { body: refresh ? { refresh: true } : undefined, timeoutMs: 120000 }),
    getInvestigation: (id) => get(`/alerts/${encodeURIComponent(id)}/investigation/`),
    saveInvestigation: (id, { status, analyst_note }) =>
      request("PUT", `/alerts/${encodeURIComponent(id)}/investigation/`, { body: { status, analyst_note } }),
    getOrchestratedInvestigation: (id) => get(`/alerts/${encodeURIComponent(id)}/orchestrated-investigation/`),
    runOrchestratedInvestigation: (id) => request("POST", `/alerts/${encodeURIComponent(id)}/orchestrated-investigation/`, { body: {}, timeoutMs: 30000 }),
  };
}

const configuredBase =
  (typeof import.meta !== "undefined" && import.meta.env && import.meta.env.VITE_API_BASE_URL) || "/api";

import { getToken } from "./auth.js";

export const api = createApi({ baseUrl: configuredBase, getToken });
export const API_BASE = configuredBase;
