import { useEffect, useLayoutEffect, useState } from "react";
import { api, setUnauthorizedHandler } from "./api.js";
import { formatDateTime } from "./format.js";
import { useResource } from "./useResource.js";
import AlertDetail from "./components/AlertDetail.jsx";
import ModelMetrics from "./components/ModelMetrics.jsx";
import RecentAlerts, { PAGE_SIZE } from "./components/RecentAlerts.jsx";
import { BackendDown, SafetyBanner, isUnavailable } from "./components/Notices.jsx";
import { HybridCloud } from "./components/PlatformPanels.jsx";
import { loadAuth, saveAuth } from "./auth.js";
import Login from "./pages/Login.jsx";
import LiveOverview from "./pages/LiveOverview.jsx";
import DatasetAnalysis from "./pages/DatasetAnalysis.jsx";
import RealTimeMonitoring from "./pages/RealTimeMonitoring.jsx";
import AgentsPage from "./pages/AgentsPage.jsx";
import AlertsPage from "./pages/AlertsPage.jsx";
import InvestigationsPage from "./pages/InvestigationsPage.jsx";
import CloudPage from "./pages/CloudPage.jsx";
import ModelPerformance from "./pages/ModelPerformance.jsx";
import SettingsPage from "./pages/SettingsPage.jsx";
import GeminiAssistantPage from "./pages/GeminiAssistantPage.jsx";
import ContextAssistant from "./components/ContextAssistant.jsx";
import { contextParams } from "./gemini.js";

const TABS = [
  ["overview", "Overview", "⌂"], ["dataset", "Dataset Analysis", "▤"],
  ["realtime", "Real-Time Monitoring", "◉"], ["agents", "AI Agents", "✣"],
  ["alerts", "Alerts", "⚑"], ["investigations", "Investigations", "⌕"],
  ["cloud", "Hybrid Cloud", "☁"], ["model", "Model Performance", "▥"],
  ["gemini", "Gemini AI Assistant", "✦"], ["settings", "Settings", "⚙"],
];

// Dashboard tab id -> backend context module for the expandable Gemini panel (all eight analysis modules).
const CONTEXTUAL_MODULES = { overview: "overview", dataset: "dataset", realtime: "realtime", agents: "agents", alerts: "alerts", investigations: "investigations", cloud: "cloud", model: "model" };

export default function App() {
  const [auth, setAuth] = useState(loadAuth());
  useLayoutEffect(() => {
    setUnauthorizedHandler(() => {
      saveAuth(null);
      setAuth(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);
  const login = (a) => { saveAuth(a); setAuth(a); };
  const logout = async () => {
    try {
      if (auth?.token) await api.request("POST", "/auth/logout/");
    } catch {
      // Browser credential is cleared even if the backend is unavailable.
    } finally {
      saveAuth(null);
      setAuth(null);
    }
  };
  return auth ? <Dashboard auth={auth} onLogout={logout} /> : <Login onLogin={login} />;
}

function Dashboard({ auth, onLogout }) {
  const [invId, setInvId] = useState(null);
  const [datasetScope, setDatasetScope] = useState({ dataset: "", job: "" });
  const [mode, setMode] = useState("dataset");
  const [filters, setFilters] = useState({ level: "", ordering: "newest", page: 1 });
  const [selectedId, setSelectedId] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [activeTab, setActiveTab] = useState("overview");
  const [collapsed, setCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const summary = useResource(() => api.getSummary(), []);
  const modelMetrics = useResource(() => api.getModelMetrics(), []);
  const alerts = useResource(
    () => api.getAlerts({ page: filters.page, pageSize: PAGE_SIZE, level: filters.level, ordering: filters.ordering }),
    [filters.page, filters.level, filters.ordering],
  );
  const detail = useResource(() => api.getAlert(selectedId), [selectedId], selectedId !== null);

  const refreshing = summary.loading || alerts.loading || modelMetrics.loading;
  const offline = isUnavailable(summary.error) || isUnavailable(alerts.error) || isUnavailable(detail.error);

  useEffect(() => {
    if (!summary.loading && !alerts.loading && !summary.error && !alerts.error) setLastUpdated(new Date().toISOString());
  }, [summary.loading, alerts.loading, summary.error, alerts.error]);

  const refresh = () => {
    summary.reload();
    alerts.reload();
    modelMetrics.reload();
  };
  const status = offline ? "offline" : summary.data ? "online" : "connecting";

  const activeTitle = TABS.find(([id]) => id === activeTab)?.[1] || "Overview";

  return (
    <div className={`app shell ${collapsed ? "sidebar-collapsed" : ""} ${mobileNavOpen ? "mobile-nav-open" : ""}`}>
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="sidebar-brand">
          <div className="brand-mark" aria-hidden="true">TH</div>
          {!collapsed && <div className="brand-copy"><strong>THREAT HUNTER</strong><span>SECURITY OPERATIONS</span></div>}
          <button className="sidebar-toggle" type="button" onClick={() => setCollapsed(v => !v)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"} title={collapsed ? "Expand sidebar" : "Collapse sidebar"}>{collapsed ? "»" : "«"}</button>
        </div>
        <div className="sidebar-section-label">{!collapsed && "WORKSPACE"}</div>
        <nav className="sidebar-nav" aria-label="Dashboard sections">
          {TABS.map(([id, label, glyph]) => (
            <button key={id} type="button" title={collapsed ? label : undefined}
              aria-label={label} aria-current={activeTab === id ? "page" : undefined}
              className={`sidebar-link ${activeTab === id ? "active" : ""}`}
              onClick={() => { setActiveTab(id); if (id === "dataset" || id === "realtime") setMode(id); setMobileNavOpen(false); }}>
              <span className="sidebar-icon" aria-hidden="true">{glyph}</span>
              {!collapsed && <span>{label}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-user">
          <div className="user-avatar" aria-hidden="true">{(auth.username || "U").slice(0,1).toUpperCase()}</div>
          {!collapsed && <div className="user-copy"><strong>{auth.username}</strong><span>{auth.role}</span></div>}
          <button type="button" className="sidebar-logout" onClick={onLogout} title="Sign out" aria-label="Sign out">↪</button>
        </div>
      </aside>
      <div className="mobile-scrim" onClick={() => setMobileNavOpen(false)} aria-hidden="true" />
      <div className="workspace">
        <header className="topbar">
          <div className="topbar-inner">
            <div className="page-heading">
              <button className="mobile-menu" type="button" onClick={() => setMobileNavOpen(true)} aria-label="Open navigation">☰</button>
              <div><div className="breadcrumbs">THREAT HUNTER <span>/</span> WORKSPACE</div>
                <h1>{activeTitle}</h1>
                <p>AI-driven threat hunting · Hybrid-cloud telemetry and agent orchestration</p></div>
            </div>
            <div className="topbar-actions">
              <span className={`status status-${status}`} role="status"><span className="dot" aria-hidden="true" />{status === "online" ? "Backend connected" : status === "offline" ? "Backend unreachable" : "Connecting…"}</span>
              {lastUpdated && <span className="updated">Updated {formatDateTime(lastUpdated)}</span>}
              <span className="mode-switch">Mode: {["dataset", "realtime"].map((m) => <button key={m} type="button" className={mode === m ? "btn btn-small btn-primary" : "btn btn-small"} aria-pressed={mode === m} onClick={() => { setMode(m); setActiveTab(m); }}>{m === "dataset" ? "Dataset" : "Real-Time"}</button>)}</span>
              <button type="button" className="btn btn-primary" onClick={refresh} disabled={refreshing}>{refreshing ? "Refreshing…" : "Refresh"}</button>
            </div>
          </div>
        </header>
      <main className="content">
        <SafetyBanner />

        {offline && <BackendDown baseUrl={api.baseUrl} onRetry={refresh} retrying={refreshing} />}

        {activeTab === "overview" && <>
        <LiveOverview onOpenInvestigation={(id) => { setInvId(id); setActiveTab("investigations"); }} />
        </>}

        {activeTab === "alerts" && <AlertsPage key={`${datasetScope.dataset}:${datasetScope.job}`} role={auth.role} scope={datasetScope} onOpenInvestigation={(id) => { setInvId(id); setActiveTab("investigations"); }} legacy={<div className="split">
          <section className="card" aria-labelledby="h-alerts">
            <h2 id="h-alerts">Recent alerts</h2>
            <RecentAlerts
              data={alerts.data}
              loading={alerts.loading}
              error={alerts.error}
              filters={filters}
              onFilters={(patch) => setFilters((f) => ({ ...f, ...patch }))}
              selectedId={selectedId}
              onSelect={setSelectedId}
              onRetry={alerts.reload}
              hasAnyAlerts={(summary.data?.total_alerts || 0) > 0}
            />
          </section>
          <aside className="card detail-card" aria-label="Alert details">
            <AlertDetail
              alertId={selectedId}
              data={detail.data}
              loading={detail.loading}
              error={detail.error}
              onClose={() => setSelectedId(null)}
              onRetry={detail.reload}
            />
          </aside>
        </div>} />}
        {activeTab === "dataset" && <DatasetAnalysis role={auth.role} onScopeChange={(scope) => { setDatasetScope(scope); setInvId(null); }} onOpenAlerts={(scope) => { setDatasetScope(scope || datasetScope); setInvId(null); setActiveTab("alerts"); }} />}
        {activeTab === "realtime" && <RealTimeMonitoring role={auth.role} />}
        {activeTab === "agents" && <AgentsPage key={`${datasetScope.dataset}:${datasetScope.job}`} role={auth.role} scope={datasetScope} />}
        {activeTab === "investigations" && <InvestigationsPage key={`${datasetScope.dataset}:${datasetScope.job}`} role={auth.role} scope={datasetScope} selectedId={invId} onSelect={setInvId} />}
        {activeTab === "cloud" && <CloudPage role={auth.role} legacy={<HybridCloud />} />}
        {activeTab === "model" && <ModelPerformance legacy={<ModelMetrics metrics={modelMetrics.data} loading={modelMetrics.loading} error={modelMetrics.error} />} />}
        {activeTab === "gemini" && <GeminiAssistantPage />}
        {activeTab === "settings" && <SettingsPage role={auth.role} />}
      </main>
      {CONTEXTUAL_MODULES[activeTab] && (
        <ContextAssistant key={activeTab} module={CONTEXTUAL_MODULES[activeTab]} params={contextParams(activeTab, { datasetScope, invId })} onOpenFull={() => setActiveTab("gemini")} />
      )}

      <footer className="footer">
        Scores and alerts are triage aids for human review: they do not confirm attacks and never trigger blocking or isolation automatically.
      </footer>
      </div>
    </div>
  );
}
