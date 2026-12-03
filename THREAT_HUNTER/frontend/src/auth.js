// Token kept in sessionStorage (cleared when the tab closes). The token is the ONLY credential the browser holds;
// no API keys (Gemini, threat intel, cloud) ever exist in frontend code.
const KEY = "th_auth";
export function loadAuth() {
  try { return JSON.parse(sessionStorage.getItem(KEY) || "null"); } catch { return null; }
}
export function saveAuth(a) {
  try { a ? sessionStorage.setItem(KEY, JSON.stringify(a)) : sessionStorage.removeItem(KEY); } catch { /* storage unavailable */ }
}
export function getToken() {
  const a = loadAuth();
  return a ? a.token : null;
}
