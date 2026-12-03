import { useState } from "react";
import { login } from "../hunter.js";

export default function Login({ onLogin }) {
  const [u, setU] = useState(""); const [p, setP] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { onLogin(await login(u, p)); } catch (x) { setErr(x.message); } finally { setBusy(false); }
  };
  return (
    <main className="login-shell">
      <section className="login-visual" aria-hidden="true">
        <div className="login-grid" />
        <div className="login-brand"><div className="brand-mark">TH</div><div><strong>THREAT HUNTER</strong><span>SECURITY OPERATIONS PLATFORM</span></div></div>
        <div className="login-message"><span className="eyebrow">AI-DRIVEN CYBER DEFENCE</span><h1>See threats.<br/>Understand risk.<br/><em>Act with confidence.</em></h1><p>Unified threat hunting for network activity, intelligent detection and hybrid-cloud telemetry.</p></div>
        <div className="login-foot">LOCAL-FIRST SECURITY ANALYTICS <span>•</span> HUMAN-LED RESPONSE</div>
      </section>
      <section className="login-panel">
        <div className="login-form-wrap">
          <div className="login-mobile-brand"><div className="brand-mark">TH</div><strong>THREAT HUNTER</strong></div>
          <span className="eyebrow">SECURE ACCESS</span>
          <h2>Welcome back</h2><p className="muted">Sign in to access your security workspace.</p>
          <form onSubmit={submit} className="form-grid login-form">
            <label>Username<input value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" placeholder="Enter your username" required /></label>
            <label>Password<div className="password-wrap"><input type={showPassword ? "text" : "password"} value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" placeholder="Enter your password" required /><button type="button" className="password-toggle" onClick={() => setShowPassword(v => !v)} aria-label={showPassword ? "Hide password" : "Show password"}>{showPassword ? "Hide" : "Show"}</button></div></label>
            <button className="btn btn-primary login-submit" disabled={busy}>{busy ? "Signing in…" : "Sign in securely"} <span aria-hidden="true">→</span></button>
          </form>
          {err && <div className="notice notice-error" role="alert">{err}</div>}
          <div className="login-help">Accounts are created by your administrator. Local bootstrap: <code>python manage.py bootstrap</code>.</div>
          <div className="login-security"><span>▣</span> Authenticated access · Role-based permissions</div>
        </div>
      </section>
    </main>
  );
}
