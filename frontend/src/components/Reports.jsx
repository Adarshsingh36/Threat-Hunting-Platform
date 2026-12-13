
import { useState, useEffect } from "react";

import {
  FileText,
  ShieldCheck,
  ShieldAlert,
  Fingerprint,
  Crosshair,
  Download,
  LoaderCircle,
  BarChart3,
} from "lucide-react";

import {
  generateSecurityReport,
  getAlerts,
} from "../services/api";

const reportTypes = [
  {
    id: "summary",
    title: "Executive Summary",
    description: "Overall security posture and event statistics.",
    icon: ShieldCheck,
  },
  {
    id: "detections",
    title: "Threat Detection",
    description: "Detected threats, severity and alert status.",
    icon: ShieldAlert,
  },
  {
    id: "incident",
    title: "Incident Investigation",
    description: "Individual alert evidence and analyst notes.",
    icon: Fingerprint,
  },
  {
    id: "hunting",
    title: "Custom Hunting",
    description: "Targeted security event investigation.",
    icon: Crosshair,
  },
];

export default function Reports() {
  const [type, setType] = useState("summary");
  const [days, setDays] = useState(30);
  const [alerts, setAlerts] = useState([]);
  const [alertId, setAlertId] = useState("");

  const [source, setSource] = useState("");
  const [keyword, setKeyword] = useState("");
  const [severity, setSeverity] = useState("");

  const [report, setReport] = useState(null);
  const [generatedRequest, setGeneratedRequest] =
    useState(null);

  const [loading, setLoading] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    getAlerts()
      .then((data) => {
        const records = Array.isArray(data)
          ? data
          : data.items || data.alerts || [];

        setAlerts(records);
      })
      .catch(() => {
        setError("Unable to load alerts for incident reports.");
      });
  }, []);

  const changeType = (value) => {
    setType(value);
    setReport(null);
    setGeneratedRequest(null);
    setError("");
    setNotice("");
  };

  const buildRequest = () => {
    const query = {
      limit: 50,
      offset: 0,
    };

    if (source) query.source = source;
    if (keyword.trim()) query.keyword = keyword.trim();
    if (severity) query.severity = [severity];

    const now = new Date();

    query.start_time = new Date(
      now.getTime() - Number(days) * 86400000
    ).toISOString();

    query.end_time = now.toISOString();

    return {
      type,
      options: {
        days: Number(days),
        alertId,
        query,
      },
    };
  };

  const handleGenerate = async () => {
    if (type === "incident" && !alertId) {
      setError("Please select an alert.");
      return;
    }

    setLoading("json");
    setError("");
    setNotice("");
    setReport(null);
    setGeneratedRequest(null);

    const request = buildRequest();

    try {
      const data = await generateSecurityReport(
        request.type,
        request.options,
        "json"
      );

      setReport(data);
      setGeneratedRequest(request);
      setNotice("Report generated successfully.");
    } catch (err) {
      setError(err.message || "Report generation failed.");
    } finally {
      setLoading("");
    }
  };

  const handleExport = async (format) => {
    if (!generatedRequest) return;

    setLoading(format);
    setError("");
    setNotice("");

    try {
      const blob = await generateSecurityReport(
        generatedRequest.type,
        generatedRequest.options,
        format
      );

      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = url;
      link.download =
        `threat-hunter-${generatedRequest.type}-` +
        `${new Date().toISOString().slice(0, 10)}.${format}`;

      document.body.appendChild(link);
      link.click();
      link.remove();

      setTimeout(() => URL.revokeObjectURL(url), 1000);

      setNotice(
        `${format.toUpperCase()} report exported successfully.`
      );
    } catch (err) {
      setError(err.message || "Report export failed.");
    } finally {
      setLoading("");
    }
  };

  const distributions = [
    ["event_severity", "Event Severity"],
    ["event_sources", "Event Sources"],
    ["alert_severity", "Alert Severity"],
    ["alert_status", "Alert Status"],
  ];

  return (
    <section className="panel reports-panel">
      <div className="hunt-heading">
        <FileText size={24} />

        <div>
          <h2>Security Reports</h2>
          <p>
            Generate professional security reports from
            collected events and investigation records.
          </p>
        </div>
      </div>

      <div className="report-type-grid">
        {reportTypes.map((item) => {
          const Icon = item.icon;

          return (
            <button
              key={item.id}
              disabled={Boolean(loading)}
              className={
                "report-type-card" +
                (type === item.id ? " selected" : "")
              }
              onClick={() => changeType(item.id)}
            >
              <Icon size={25} />
              <strong>{item.title}</strong>
              <span>{item.description}</span>
            </button>
          );
        })}
      </div>

      <div className="hunt-filter-grid report-filters">
        {type !== "incident" && (
          <label>
            Reporting Period
            <select
              value={days}
              disabled={Boolean(loading)}
              onChange={(e) => setDays(e.target.value)}
            >
              <option value={1}>Last 24 hours</option>
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
              <option value={365}>Last year</option>
            </select>
          </label>
        )}

        {type === "incident" && (
          <label>
            Select Alert
            <select
              value={alertId}
              disabled={Boolean(loading)}
              onChange={(e) => setAlertId(e.target.value)}
            >
              <option value="">Choose an alert</option>

              {alerts.map((alert) => (
                <option
                  key={alert.alert_id}
                  value={alert.alert_id}
                >
                  {alert.rule_name} — {alert.host_name || "Unknown"}
                  {" — "}
                  {alert.alert_id.slice(0, 8)}
                </option>
              ))}
            </select>
          </label>
        )}

        {type === "hunting" && (
          <>
            <label>
              Event Source
              <select
                value={source}
                disabled={Boolean(loading)}
                onChange={(e) => setSource(e.target.value)}
              >
                <option value="">All sources</option>
                <option value="wazuh">Wazuh</option>
                <option value="manual">Manual</option>
                <option value="simulation">Simulation</option>
              </select>
            </label>

            <label>
              Severity
              <select
                value={severity}
                disabled={Boolean(loading)}
                onChange={(e) => setSeverity(e.target.value)}
              >
                <option value="">All severities</option>

                {["low", "medium", "high", "critical"].map(
                  (level) => (
                    <option key={level} value={level}>
                      {level.toUpperCase()}
                    </option>
                  )
                )}
              </select>
            </label>

            <label>
              Keyword
              <input
                value={keyword}
                disabled={Boolean(loading)}
                placeholder="powershell"
                onChange={(e) => setKeyword(e.target.value)}
              />
            </label>
          </>
        )}
      </div>

      <div className="hunt-actions">
        <button
          className="primary-button"
          disabled={Boolean(loading)}
          onClick={handleGenerate}
        >
          {loading === "json" ? (
            <LoaderCircle size={17} />
          ) : (
            <BarChart3 size={17} />
          )}

          {loading === "json"
            ? "Generating..."
            : "Generate Report"}
        </button>

        {["pdf", "csv"].map((format) => (
          <button
            key={format}
            className="hunt-secondary-button"
            disabled={!report || Boolean(loading)}
            onClick={() => handleExport(format)}
          >
            {loading === format ? (
              <LoaderCircle size={17} />
            ) : (
              <Download size={17} />
            )}

            {loading === format
              ? "Exporting..."
              : `Export ${format.toUpperCase()}`}
          </button>
        ))}
      </div>

      {error && (
        <div className="hunt-error">{error}</div>
      )}

      {notice && (
        <div className="report-notice">{notice}</div>
      )}

      {report && (
        <div className="hunt-results">
          <h2>{report.report_type}</h2>

          <p className="report-date">
            Generated:{" "}
            {new Date(report.generated_at).toLocaleString()}
          </p>

          {report.summary && (
            <div className="hunt-result-stats">
              {Object.entries(report.summary).map(
                ([key, value]) => (
                  <div key={key}>
                    <span>{key.replaceAll("_", " ")}</span>
                    <strong>{value}</strong>
                  </div>
                )
              )}
            </div>
          )}

          <div className="report-distribution-grid">
            {distributions.map(([key, title]) => {
              if (!report[key]) return null;

              const total = Object.values(
                report[key]
              ).reduce((sum, value) => sum + value, 0);

              return (
                <div
                  key={key}
                  className="report-distribution"
                >
                  <h3>{title}</h3>

                  {Object.entries(report[key]).map(
                    ([label, value]) => (
                      <div
                        className="report-bar-item"
                        key={label}
                      >
                        <div>
                          <span>{label}</span>
                          <strong>{value}</strong>
                        </div>

                        <div className="report-bar-track">
                          <div
                            className={
                              "report-bar-fill " + label
                            }
                            style={{
                              width: `${
                                total
                                  ? (value / total) * 100
                                  : 0
                              }%`,
                            }}
                          />
                        </div>
                      </div>
                    )
                  )}
                </div>
              );
            })}
          </div>

          {report.truncated && (
            <p className="report-date">
              This report contains a limited subset
              of matching records.
            </p>
          )}

          {report.records && (
            <div className="report-records">
              <h3>
                Report Records ({report.records.length})
              </h3>

              {report.records.map((record, index) => (
                <details
                  key={
                    record.alert_id ||
                    record.event_id ||
                    index
                  }
                >
                  <summary>
                    {record.rule_name ||
                      record.event_type ||
                      `Record ${index + 1}`}
                    {" — "}
                    {record.severity}
                    {" — "}
                    {record.host_name || "Unknown host"}
                  </summary>

                  <pre>
                    {JSON.stringify(record, null, 2)}
                  </pre>
                </details>
              ))}

              {!report.records.length && (
                <p>No matching records found.</p>
              )}
            </div>
          )}

          <p className="report-date">
            Confidential — Security Operations.
            Exports are regenerated from the database
            and may include newly received records.
          </p>
        </div>
      )}
    </section>
  );
}
