// Gemini assistant client + static UI configuration. All answers come from the Django backend (/api/gemini/*); the browser never holds an API key.
import { h } from "./hunter.js";

export const MODULE_LABELS = {
  overview: "Overview", dataset: "Dataset Analysis", realtime: "Real-Time Monitoring", agents: "AI Agents", alerts: "Alerts",
  investigations: "Investigations", cloud: "Hybrid Cloud", model: "Model Performance", settings: "Settings", general: "Whole workspace",
};

// Each suggested question also selects the application-data context that is sent along with it.
export const SUGGESTED_QUESTIONS = [
  { text: "Explain the latest security alerts.", module: "alerts" },
  { text: "Summarize my dataset analysis.", module: "dataset" },
  { text: "Explain the detected anomalies.", module: "dataset" },
  { text: "Explain the six-agent workflow.", module: "agents" },
  { text: "What does this risk score mean?", module: "alerts" },
  { text: "Explain precision, recall and F1 score.", module: "model" },
  { text: "Help investigate suspicious traffic.", module: "investigations" },
  { text: "Suggest defensive security measures.", module: "general" },
];

export const MODULE_PROMPTS = {
  overview: ["Explain the metrics on this overview.", "What is the current status of the system?", "What needs attention first?"],
  dataset: ["Explain this dataset's processing results.", "Explain preprocessing and invalid rows.", "Explain false positives and false negatives here."],
  realtime: ["Explain the observed network traffic.", "Which patterns look suspicious, and why?", "Is this live, replayed or synthetic traffic?"],
  agents: ["Explain all six agent outputs.", "Summarize the latest workflow findings.", "Why is the severity what it is?"],
  alerts: ["Explain this alert's severity and evidence.", "Which alerts should I look at first?", "What does the risk score mean?"],
  investigations: ["Summarize the investigation evidence.", "Suggest next investigative steps.", "What is still unknown?"],
  cloud: ["Explain the cloud connection status.", "Is any provider actually connected?", "What telemetry has been imported?"],
  model: ["Explain precision, recall and F1 here.", "Explain ROC-AUC and the false-positive rate.", "What are this model's limitations?"],
  settings: ["Is Gemini configured correctly?"],
  general: ["Give me a summary of the current workspace."],
};

export const gemini = {
  status: () => h.get("/gemini/status/"),
  list: () => h.get("/gemini/conversations/"),
  create: (body = {}) => h.request("POST", "/gemini/conversations/", { body }),
  get: (id) => h.get(`/gemini/conversations/${encodeURIComponent(id)}/`),
  rename: (id, title) => h.request("PATCH", `/gemini/conversations/${encodeURIComponent(id)}/`, { body: { title } }),
  remove: (id) => h.request("DELETE", `/gemini/conversations/${encodeURIComponent(id)}/`),
  send: (id, content, module = "general", params = {}) => h.request("POST", `/gemini/conversations/${encodeURIComponent(id)}/messages/`, { body: { content, module, params }, timeoutMs: 90000 }),
  retry: (id, module, params) => h.request("POST", `/gemini/conversations/${encodeURIComponent(id)}/retry/`, { body: { module, params }, timeoutMs: 90000 }),
  assist: (module, question, params = {}) => h.request("POST", "/gemini/assist/", { body: { module, question, params }, timeoutMs: 90000 }),
};

export const MAX_MESSAGE_CHARS = 4000;

export function validateMessage(text) {
  const t = String(text ?? "").trim();
  if (!t) return "Type a question first.";
  if (t.length > MAX_MESSAGE_CHARS) return `Message is too long (${t.length}/${MAX_MESSAGE_CHARS} characters).`;
  return null;
}

// Which backend record ids the contextual assistant should focus on for the current dashboard view.
export function contextParams(tab, { datasetScope = {}, invId = null } = {}) {
  const p = {};
  const job = Number(datasetScope.job);
  if (["dataset", "agents", "alerts"].includes(tab) && Number.isInteger(job) && job > 0) p.job_id = job;
  if (tab === "investigations" && Number.isInteger(Number(invId)) && Number(invId) > 0) p.investigation_id = Number(invId);
  return p;
}
