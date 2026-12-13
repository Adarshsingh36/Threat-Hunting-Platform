import WazuhIntegration from "./components/WazuhIntegration";
import IOCRepository from "./components/IOCRepository";
import { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, Bell, Bug, CheckCircle,
  ChevronRight, Clock, Crosshair, Database, Fingerprint, LayoutDashboard,
  FileText, LoaderCircle, Network, RefreshCw, Search, Shield,
  ShieldAlert, Terminal, XCircle
} from "lucide-react";
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer,
  Tooltip, XAxis, YAxis
} from "recharts";
import ThreatIntelligence from "./components/ThreatIntelligence";
import AutomatedHunting from "./components/AutomatedHunting";
import {
  getEvents,
  getAlerts,
  runHunt,
  updateAlertStatus,
  updateAlertNotes
} from "./services/api";
import "./App.css";
import Reports from "./components/Reports";
import CustomHunting from "./components/CustomHunting";
const navItems = [
  { label: "Overview", icon: LayoutDashboard },
  { label: "Security Events", icon: Database },
  { label: "Threat Alerts", icon: ShieldAlert },
  { label: "Threat Hunting", icon: Crosshair },
  { label: "Threat Intelligence", icon: Network },
  { label: "IOC Repository", icon: Fingerprint },
  { label: "Wazuh Integration", icon: Activity },
  { label: "Reports", icon: FileText },
];

function asArray(data) {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.results)) return data.results;
  if (Array.isArray(data?.alerts)) return data.alerts;
  if (Array.isArray(data?.events)) return data.events;
  return [];
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function severityClass(value) {
  return String(value || "low").toLowerCase();
}

function StatCard({ title, value, subtitle, icon: Icon, color }) {
  return (
    <div className="stat-card">
      <div className="stat-top">
        <span>{title}</span>
        <span className={`stat-icon ${color}`}><Icon size={19} /></span>
      </div>
      <div className="stat-value">{value}</div>
      <div className="stat-subtitle">{subtitle}</div>
    </div>
  );
}

function App() {
  const [activePage, setActivePage] = useState("Overview");
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [hunting, setHunting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [search, setSearch] = useState("");
  const [selectedAlertId, setSelectedAlertId] = useState(null);
  const [analystNotes, setAnalystNotes] = useState("");
  const [savingNotes, setSavingNotes] = useState(false);

  async function loadDashboard() {
    setError("");
    try {
      const [eventResponse, alertResponse] = await Promise.all([
        getEvents(),
        getAlerts(),
      ]);
      setEvents(asArray(eventResponse));
      setAlerts(asArray(alertResponse));
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        err.message ||
        "Unable to connect to the backend."
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDashboard();
  }, []);

  async function handleRunHunt() {
    setHunting(true);
    setNotice("");
    setError("");
    try {
      const result = await runHunt();
      setNotice(
        `Hunt completed: ${result.events_analyzed ?? 0} events analyzed, ` +
        `${result.alerts_generated ?? 0} new alerts generated.`
      );
      await loadDashboard();
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        err.message ||
        "Threat hunt failed."
      );
    } finally {
      setHunting(false);
    }
  }

  async function handleStatusChange(alertId, status) {
    try {
      await updateAlertStatus(alertId, status);
      setNotice(`Alert status updated to ${status}.`);
      await loadDashboard();
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        err.message ||
        "Unable to update alert status."
      );
    }
  }

  async function handleSaveNotes() {
    if (!selectedAlertId || savingNotes) return;

    setSavingNotes(true);
    setError("");
    setNotice("");

    try {
      const updatedAlert = await updateAlertNotes(
        selectedAlertId,
        analystNotes
      );

      setAlerts((previousAlerts) =>
        previousAlerts.map((alert) =>
          alert.alert_id === updatedAlert.alert_id
            ? updatedAlert
            : alert
        )
      );

      setAnalystNotes(updatedAlert.analyst_notes || "");
      setNotice("Analyst notes saved successfully.");
    } catch (err) {
      setError(
        typeof err.response?.data?.detail === "string"
          ? err.response.data.detail
          : err.message || "Unable to save analyst notes."
      );
    } finally {
      setSavingNotes(false);
    }
  }

  const filteredEvents = useMemo(() => {
    const term = search.toLowerCase();
    return events.filter((event) =>
      [
        event.event_id, event.event_type, event.source,
        event.host_name, event.username, event.source_ip,
        event.severity
      ].some((value) => String(value || "").toLowerCase().includes(term))
    );
  }, [events, search]);

  const filteredAlerts = useMemo(() => {
    const term = search.toLowerCase();
    return alerts.filter((alert) =>
      [
        alert.rule_name, alert.rule_id, alert.severity,
        alert.status, alert.source_ip, alert.host_name
      ].some((value) => String(value || "").toLowerCase().includes(term))
    );
  }, [alerts, search]);

  const selectedAlert = alerts.find(
    (alert) => alert.alert_id === selectedAlertId
  );

  const severityCounts = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    alerts.forEach((alert) => {
      const level = String(alert.severity || "").toLowerCase();
      if (level === "critical") counts.Critical++;
      else if (level === "high") counts.High++;
      else if (level === "medium") counts.Medium++;
      else if (level === "low") counts.Low++;
    });
    return counts;
  }, [alerts]);

  const chartData = [
    { name: "Critical", alerts: severityCounts.Critical },
    { name: "High", alerts: severityCounts.High },
    { name: "Medium", alerts: severityCounts.Medium },
    { name: "Low", alerts: severityCounts.Low },
  ];

  const openAlerts = alerts.filter(
    (alert) => !["closed"].includes(String(alert.status || "").toLowerCase())
  ).length;

  function renderEventsTable() {
    return (
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Event ID</th><th>Event Type</th><th>Source</th>
              <th>Host</th><th>Severity</th><th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {filteredEvents.map((event, index) => (
              <tr key={event.event_id || index}>
                <td className="mono">{event.event_id || "—"}</td>
                <td>{event.event_type || "—"}</td>
                <td>{event.source || "—"}</td>
                <td>{event.host_name || "—"}</td>
                <td><span className={`severity ${severityClass(event.severity)}`}>
                  {event.severity || "—"}
                </span></td>
                <td>{formatDate(event.timestamp)}</td>
              </tr>
            ))}
            {filteredEvents.length === 0 && (
              <tr><td colSpan="6" className="empty">No events found.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    );
  }

  function renderAlertsTable() {
    return (
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Detection Rule</th><th>Severity</th><th>Source IP</th>
              <th>Host</th><th>Status</th><th>Action</th>
            </tr>
          </thead>
          <tbody>
            {filteredAlerts.map((alert, index) => (
              <tr
                key={alert.alert_id || index}
                className="clickable-row"
                onClick={() => {
                  if (savingNotes) return;
                  setSelectedAlertId(alert.alert_id);
                  setAnalystNotes(alert.analyst_notes || "");
                }}
              >
                <td>
                  <strong>{alert.rule_name || "Unknown rule"}</strong>
                  <div className="muted small">{alert.rule_id}</div>
                </td>
                <td><span className={`severity ${severityClass(alert.severity)}`}>
                  {alert.severity || "—"}
                </span></td>
                <td className="mono">{alert.source_ip || "—"}</td>
                <td>{alert.host_name || "—"}</td>
                <td><span className={`status ${String(alert.status || "new").toLowerCase()}`}>
                  {alert.status || "new"}
                </span></td>
                <td>
                  <select
                    className="status-select"
                    value={alert.status || "new"}
                    onChange={(e) => handleStatusChange(alert.alert_id, e.target.value)}
                    aria-label="Update alert status"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <option value="new">New</option>
                    <option value="acknowledged">Acknowledged</option>
                    <option value="investigating">Investigating</option>
                    <option value="closed">Closed</option>
                  </select>
                </td>
              </tr>
            ))}
            {filteredAlerts.length === 0 && (
              <tr><td colSpan="6" className="empty">No alerts found.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    );
  }

  function renderOverview() {
    return (
      <>
        <div className="stats-grid">
          <StatCard title="Total Events" value={events.length}
            subtitle="Events stored in platform" icon={Activity} color="blue" />
          <StatCard title="Total Alerts" value={alerts.length}
            subtitle="Detections generated" icon={ShieldAlert} color="red" />
          <StatCard title="Open Alerts" value={openAlerts}
            subtitle="Awaiting resolution" icon={AlertTriangle} color="orange" />
          <StatCard title="Detection Rules" value="03"
            subtitle="Active detection rules" icon={Bug} color="purple" />
        </div>

        <div className="content-grid">
          <section className="panel chart-panel">
            <div className="panel-heading">
              <div>
                <h3>Alert Severity Distribution</h3>
                <p>Current alerts grouped by severity</p>
              </div>
              <Shield size={20} />
            </div>
            <div className="chart">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <defs>
                    <linearGradient id="alertGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#263449" strokeDasharray="3 3" />
                  <XAxis dataKey="name" stroke="#8292a8" />
                  <YAxis allowDecimals={false} stroke="#8292a8" />
                  <Tooltip contentStyle={{ background: "#111c2d", border: "1px solid #334155" }} />
                  <Area type="monotone" dataKey="alerts" stroke="#38bdf8"
                    fill="url(#alertGradient)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          <section className="panel">
            <div className="panel-heading">
              <div><h3>Severity Overview</h3><p>Alert breakdown</p></div>
              <Activity size={20} />
            </div>
            <div className="severity-list">
              {Object.entries(severityCounts).map(([level, count]) => (
                <div className="severity-row" key={level}>
                  <span className={`severity-dot ${level.toLowerCase()}`} />
                  <span>{level}</span><strong>{count}</strong>
                </div>
              ))}
            </div>
            <button className="secondary-button full-button"
              onClick={() => setActivePage("Threat Alerts")}>
              View all alerts <ChevronRight size={16} />
            </button>
          </section>
        </div>

        <section className="panel">
          <div className="panel-heading">
            <div><h3>Recent Threat Alerts</h3><p>Latest detections from the hunting engine</p></div>
            <button className="text-button" onClick={() => setActivePage("Threat Alerts")}>
              View all <ChevronRight size={15} />
            </button>
          </div>
          {renderAlertsTable()}
        </section>
      </>
    );
  }

  function renderHunting() {
    return (
      <section className="panel hunt-panel">
        <div className="hunt-icon"><Crosshair size={30} /></div>
        <h2>Threat Hunting Engine</h2>
        <p>
          Analyze stored security events using your active detection rules.
          Results are saved as alerts in PostgreSQL.
        </p>
        <div className="rule-cards">
          <div><ShieldAlert size={20} /><strong>Brute Force Detection</strong><span>MITRE ATT&amp;CK T1110</span></div>
          <div><Terminal size={20} /><strong>Suspicious Process</strong><span>MITRE ATT&amp;CK T1059</span></div>
          <div><Network size={20} /><strong>Port Scan Detection</strong><span>MITRE ATT&amp;CK T1046</span></div>
        </div>
        <button className="primary-button hunt-button" onClick={handleRunHunt} disabled={hunting}>
          {hunting ? <LoaderCircle className="spin" size={18} /> : <Crosshair size={18} />}
          {hunting ? "Running threat hunt..." : "Run Threat Hunt"}
        </button>
        <p className="muted small">Hunting uses the events currently stored in your backend database.</p>
      </section>
    );
  }

  const pageTitle = activePage;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Shield size={23} /></div>
          <div><strong>THREAT HUNTER</strong><span>SECURITY OPERATIONS</span></div>
        </div>

        <div className="side-label">WORKSPACE</div>
        <nav>
          {navItems.map(({ label, icon: Icon }) => (
            <button key={label}
              className={`nav-item ${activePage === label ? "active" : ""}`}
              onClick={() => { setActivePage(label); setSearch(""); }}>
              <Icon size={18} /><span>{label}</span>
              {activePage === label && <ChevronRight size={15} />}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="online-dot" />
            <div><strong>Detection Engine</strong><span>Connected UI session</span></div>
          </div>
          <div className="version">THREAT HUNTER · v1.0.0</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">Workspace <ChevronRight size={14} /> <strong>{pageTitle}</strong></div>
          <div className="top-actions">
            <span className="live-label"><span className="online-dot" /> LIVE CONSOLE</span>
            <button className="icon-button" onClick={loadDashboard} title="Refresh data">
              <RefreshCw size={17} />
            </button>
            <div className="avatar">TH</div>
          </div>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div>
              <div className="eyebrow">SECURITY OPERATIONS CENTER</div>
              <h1>{pageTitle}</h1>
              <p>Monitor, investigate and hunt security threats across your environment.</p>
            </div>
            <button className="primary-button" onClick={handleRunHunt} disabled={hunting}>
              {hunting ? <LoaderCircle className="spin" size={17} /> : <Crosshair size={17} />}
              {hunting ? "Hunting..." : "Run Hunt"}
            </button>
          </div>

          {notice && <div className="notice success"><CheckCircle size={17} />{notice}<button onClick={() => setNotice("")}>×</button></div>}
          {error && <div className="notice error"><XCircle size={17} />{error}<button onClick={() => setError("")}>×</button></div>}

          {loading ? (
            <div className="loading-state"><LoaderCircle className="spin" size={25} /> Loading platform data...</div>
          ) : (
            <>
              {activePage === "Overview" && renderOverview()}

              {activePage === "Security Events" && (
                <section className="panel">
                  <div className="panel-heading">
                    <div><h3>Security Event Log</h3><p>{events.length} events retrieved from backend</p></div>
                    <div className="search-box"><Search size={16} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search events..." /></div>
                  </div>
                  {renderEventsTable()}
                </section>
              )}

              {activePage === "Threat Alerts" && (
                <section className="panel">
                  <div className="panel-heading">
                    <div><h3>Detection Alerts</h3><p>{alerts.length} alerts retrieved from backend</p></div>
                    <div className="search-box"><Search size={16} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search alerts..." /></div>
                  </div>
                  {renderAlertsTable()}

                  {selectedAlert && (
                    <section className="investigation-panel">
                      <div className="investigation-header">
                        <div>
                          <div className="eyebrow">ALERT INVESTIGATION</div>
                          <h2>{selectedAlert.rule_name}</h2>
                          <p>{selectedAlert.rule_id} · {selectedAlert.alert_id}</p>
                        </div>
                        <button
                          className="icon-button"
                          onClick={() => setSelectedAlertId(null)}
                          title="Close investigation"
                        >
                          <XCircle size={18} />
                        </button>
                      </div>

                      <div className="investigation-grid">
                        <div className="investigation-card">
                          <span>Severity</span>
                          <strong>
                            <span className={`severity ${severityClass(selectedAlert.severity)}`}>
                              {selectedAlert.severity}
                            </span>
                          </strong>
                        </div>
                        <div className="investigation-card">
                          <span>Status</span>
                          <strong>{selectedAlert.status}</strong>
                        </div>
                        <div className="investigation-card">
                          <span>Source IP</span>
                          <strong className="mono">{selectedAlert.source_ip || "—"}</strong>
                        </div>
                        <div className="investigation-card">
                          <span>Affected host</span>
                          <strong>{selectedAlert.host_name || "—"}</strong>
                        </div>
                        <div className="investigation-card">
                          <span>Attempts</span>
                          <strong>{selectedAlert.attempt_count ?? 0}</strong>
                        </div>
                        <div className="investigation-card">
                          <span>Evidence events</span>
                          <strong>{selectedAlert.evidence?.length ?? 0}</strong>
                        </div>
                      </div>

                      <div className="investigation-section">
                        <h3>Detection description</h3>
                        <p>{selectedAlert.description || "No description available."}</p>
                        <div className="time-details">
                          <span>First seen: {formatDate(selectedAlert.first_seen)}</span>
                          <span>Last seen: {formatDate(selectedAlert.last_seen)}</span>
                        </div>
                      </div>

                      <div className="investigation-section">
                        <h3>MITRE ATT&CK mapping</h3>
                        <div className="mitre-card">
                          <strong>{selectedAlert.mitre_technique || "Not mapped"}</strong>
                          <span>
                            {{
                              T1110: "Brute Force",
                              T1059: "Command and Scripting Interpreter",
                              T1046: "Network Service Discovery",
                            }[selectedAlert.mitre_technique] || "Technique details not configured"}
                          </span>
                          {selectedAlert.mitre_technique && (
                            <a
                              href={`https://attack.mitre.org/techniques/${selectedAlert.mitre_technique}/`}
                              target="_blank"
                              rel="noreferrer"
                            >
                              View MITRE ATT&CK reference
                            </a>
                          )}
                        </div>
                      </div>

                      <div className="investigation-section">
                        <h3>Evidence ({selectedAlert.evidence?.length ?? 0} events)</h3>

                        {selectedAlert.evidence?.length > 0 ? (
                          selectedAlert.evidence.map((item, index) => (
                            <details className="evidence-item" key={item.event_id || index}>
                              <summary>
                                <span>
                                  <strong>{item.event_type || "Security event"}</strong>
                                  <small>{item.event_id || "Unknown event ID"}</small>
                                </span>
                                <span className="mono">{item.process_name || item.source_ip || "View evidence"}</span>
                              </summary>

                              <div className="evidence-details">
                                <div><span>Event ID</span><strong>{item.event_id || "—"}</strong></div>
                                <div><span>Event type</span><strong>{item.event_type || "—"}</strong></div>
                                <div><span>Timestamp</span><strong>{formatDate(item.event_time)}</strong></div>
                                <div><span>Host</span><strong>{item.host_name || "—"}</strong></div>
                                <div><span>Source IP</span><strong>{item.source_ip || "—"}</strong></div>
                                <div><span>Destination IP</span><strong>{item.destination_ip || "—"}</strong></div>
                                <div><span>Username</span><strong>{item.username || "—"}</strong></div>
                                <div><span>Process</span><strong>{item.process_name || "—"}</strong></div>

                                <h4>Raw event data</h4>
                                <pre>{JSON.stringify(item.raw_event || {}, null, 2)}</pre>
                              </div>
                            </details>
                          ))
                        ) : (
                          <p className="muted">No evidence events are attached to this alert.</p>
                        )}
                      </div>

                      <div className="investigation-section">
                        <h3>Investigation status</h3>
                        <select
                          className="status-select"
                          value={selectedAlert.status || "new"}
                          onChange={(e) => handleStatusChange(selectedAlert.alert_id, e.target.value)}
                        >
                          <option value="new">New</option>
                          <option value="acknowledged">Acknowledged</option>
                          <option value="investigating">Investigating</option>
                          <option value="closed">Closed</option>
                        </select>
                      </div>

                      <section className="alert-intelligence-section">
                        <ThreatIntelligence
                          key={selectedAlert.alert_id}
                          initialIp={selectedAlert.source_ip || ""}
                          embedded={true}
                        />
                      </section>

                      <div className="investigation-section">
                        <h3>Analyst Notes</h3>
                        <textarea
                          className="analyst-notes"
                          rows="5"
                          value={analystNotes}
                          maxLength={10000}
                          disabled={savingNotes}
                          onChange={(e) => setAnalystNotes(e.target.value)}
                          placeholder="Record observations, investigation steps and findings..."
                        />

                        <div className="notes-meta">
                          <span className="muted small">
                            {analystNotes.length}/10000 characters
                          </span>

                          <span className="muted small">
                            {selectedAlert.notes_updated_at
                              ? `Last saved: ${formatDate(selectedAlert.notes_updated_at)}`
                              : "No saved notes"}
                          </span>
                        </div>

                        <div className="notes-actions">
                          <span className="muted small">
                            {analystNotes !== (selectedAlert.analyst_notes || "")
                              ? "Unsaved changes"
                              : "No unsaved changes"}
                          </span>

                          <button
                            className="primary-button"
                            onClick={handleSaveNotes}
                            disabled={
                              savingNotes ||
                              analystNotes === (selectedAlert.analyst_notes || "")
                            }
                          >
                            {savingNotes ? (
                              <LoaderCircle className="spin" size={16} />
                            ) : (
                              <CheckCircle size={16} />
                            )}

                            {savingNotes ? "Saving..." : "Save Notes"}
                          </button>
                        </div>
                      </div>

                      {selectedAlert.evidence?.some(
                        (item) => item.raw_event?.test === true
                      ) && (
                          <div className="notice error">
                            <AlertTriangle size={17} />
                            Simulated test evidence — not verified real-world activity.
                          </div>
                        )}
                    </section>
                  )}
                </section>
              )}

              {activePage === "Threat Hunting" && (
                <>
                  <AutomatedHunting />
                  {renderHunting()}
                  <CustomHunting />
                </>
              )}
              {activePage === "Threat Intelligence" && (
                <ThreatIntelligence />
              )}
              {activePage === "IOC Repository" && (
                <IOCRepository />
              )}
              {activePage === "Wazuh Integration" && (
                <WazuhIntegration
                  onSyncComplete={loadDashboard}
                />
              )}
              {activePage === "Reports" && <Reports />}
            </>
          )}

          <footer className="footer">
            <span>THREAT HUNTER · SECURITY MONITORING PLATFORM</span>
            <span><Clock size={13} /> Data from connected backend</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

export default App;
