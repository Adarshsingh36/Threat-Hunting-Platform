
import { useState } from "react";
import {
  Crosshair,
  Search,
  RotateCcw,
  LoaderCircle,
  ChevronLeft,
  ChevronRight,
  Clock,
  Database,
} from "lucide-react";

import { executeCustomHunt } from "../services/api";

const initialFilters = {
  source: "",
  event_type: "",
  host_name: "",
  source_ip: "",
  destination_ip: "",
  username: "",
  process_name: "",
  keyword: "",
  severity: [],
  timeRange: "",
  limit: 50,
};

const fields = [
  ["event_type", "Event Type", "process_creation"],
  ["host_name", "Host Name", "WIN11-ENDPOINT"],
  ["source_ip", "Source IP", "192.168.1.100"],
  ["destination_ip", "Destination IP", "8.8.8.8"],
  ["username", "Username", "Administrator"],
  ["process_name", "Process Name", "powershell.exe"],
];

export default function CustomHunting() {
  const [filters, setFilters] = useState(initialFilters);
  const [result, setResult] = useState(null);
  const [activeQuery, setActiveQuery] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [selectedEvent, setSelectedEvent] = useState(null);

  const updateFilter = (field, value) => {
    setFilters((previous) => ({
      ...previous,
      [field]: value,
    }));
  };

  const toggleSeverity = (severity) => {
    setFilters((previous) => ({
      ...previous,
      severity: previous.severity.includes(severity)
        ? previous.severity.filter((item) => item !== severity)
        : [...previous.severity, severity],
    }));
  };

  const buildQuery = () => {
    const query = {
      limit: Number(filters.limit),
      offset: 0,
    };

    Object.entries(filters).forEach(([key, value]) => {
      if (key === "timeRange" || key === "limit") return;

      if (typeof value === "string" && value.trim()) {
        query[key] = value.trim();
      }

      if (Array.isArray(value) && value.length) {
        query[key] = value;
      }
    });

    if (filters.timeRange) {
      const now = new Date();

      query.start_time = new Date(
        now.getTime() -
          Number(filters.timeRange) * 60 * 60 * 1000
      ).toISOString();

      query.end_time = now.toISOString();
    }

    return query;
  };

  const runQuery = async (query) => {
    setLoading(true);
    setError("");
    setSelectedEvent(null);

    try {
      const data = await executeCustomHunt(query);

      setResult(data);
      setActiveQuery(query);
    } catch (err) {
      setError(
        typeof err.response?.data?.detail === "string"
          ? err.response.data.detail
          : err.message || "Custom hunt failed."
      );
    } finally {
      setLoading(false);
    }
  };

  const handleSearch = (event) => {
    event.preventDefault();
    runQuery(buildQuery());
  };

  const resetFilters = () => {
    setFilters(initialFilters);
    setResult(null);
    setActiveQuery(null);
    setSelectedEvent(null);
    setError("");
  };

  const changePage = (direction) => {
    if (!activeQuery || !result) return;

    runQuery({
      ...activeQuery,
      offset: Math.max(
        0,
        result.offset + direction * result.limit
      ),
    });
  };

  return (
    <section className="panel custom-hunting">
      <div className="hunt-heading">
        <Crosshair size={22} />
        <div>
          <h2>Custom Threat Hunting</h2>
          <p>
            Investigate collected security events using
            targeted search criteria.
          </p>
        </div>
      </div>

      <form onSubmit={handleSearch}>
        <div className="hunt-filter-grid">
          <label>
            Event Source
            <select
              value={filters.source}
              onChange={(e) =>
                updateFilter("source", e.target.value)
              }
            >
              <option value="">All sources</option>
              <option value="wazuh">Wazuh</option>
              <option value="manual">Manual</option>
              <option value="simulation">Simulation</option>
            </select>
          </label>

          <label>
            Time Range
            <select
              value={filters.timeRange}
              onChange={(e) =>
                updateFilter("timeRange", e.target.value)
              }
            >
              <option value="">All time</option>
              <option value="1">Last hour</option>
              <option value="6">Last 6 hours</option>
              <option value="24">Last 24 hours</option>
              <option value="168">Last 7 days</option>
              <option value="720">Last 30 days</option>
            </select>
          </label>

          {fields.map(([key, label, placeholder]) => (
            <label key={key}>
              {label}
              <input
                value={filters[key]}
                placeholder={placeholder}
                onChange={(e) =>
                  updateFilter(key, e.target.value)
                }
              />
            </label>
          ))}
        </div>

        <div className="hunt-severity">
          <label>Severity</label>

          <div className="hunt-severity-options">
            {["low", "medium", "high", "critical"].map(
              (severity) => (
                <button
                  type="button"
                  key={severity}
                  className={
                    "hunt-severity-button " +
                    severity +
                    (filters.severity.includes(severity)
                      ? " selected"
                      : "")
                  }
                  onClick={() => toggleSeverity(severity)}
                >
                  {severity.toUpperCase()}
                </button>
              )
            )}
          </div>
        </div>

        <div className="hunt-filter-grid">
          <label>
            Keyword Search
            <input
              value={filters.keyword}
              placeholder="Search raw event evidence..."
              onChange={(e) =>
                updateFilter("keyword", e.target.value)
              }
            />
          </label>

          <label>
            Results Per Page
            <select
              value={filters.limit}
              onChange={(e) =>
                updateFilter("limit", e.target.value)
              }
            >
              {[25, 50, 100, 250, 500].map((limit) => (
                <option key={limit} value={limit}>
                  {limit}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="hunt-actions">
          <button
            type="button"
            className="hunt-secondary-button"
            disabled={loading}
            onClick={resetFilters}
          >
            <RotateCcw size={16} />
            Reset Filters
          </button>

          <button
            type="submit"
            className="primary-button"
            disabled={loading}
          >
            {loading ? (
              <LoaderCircle size={16} />
            ) : (
              <Search size={16} />
            )}

            {loading ? "Executing..." : "Execute Query"}
          </button>
        </div>
      </form>

      {error && <div className="hunt-error">{error}</div>}

      {result && (
        <div className="hunt-results">
          <h3>Query Results</h3>

          <div className="hunt-result-stats">
            <div>
              <Database size={18} />
              <span>Total Matches</span>
              <strong>{result.total_matches}</strong>
            </div>

            <div>
              <Search size={18} />
              <span>Returned Events</span>
              <strong>{result.returned_events}</strong>
            </div>

            <div>
              <Clock size={18} />
              <span>Execution Time</span>
              <strong>{result.execution_time_ms} ms</strong>
            </div>
          </div>

          {result.events.length === 0 ? (
            <p>No security events matched your query.</p>
          ) : (
            <div className="hunt-table-wrapper">
              <table className="hunt-results-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Event Type</th>
                    <th>Severity</th>
                    <th>Host</th>
                    <th>Source IP</th>
                    <th>Process</th>
                    <th>Evidence</th>
                  </tr>
                </thead>

                <tbody>
                  {result.events.map((event) => (
                    <tr key={event.event_id}>
                      <td>
                        {new Date(
                          event.event_time
                        ).toLocaleString()}
                      </td>
                      <td>{event.event_type}</td>
                      <td>
                        <span
                          className={
                            "hunt-level " + event.severity
                          }
                        >
                          {event.severity}
                        </span>
                      </td>
                      <td>{event.host_name || "—"}</td>
                      <td>{event.source_ip || "—"}</td>
                      <td
                        title={event.process_name || ""}
                      >
                        {event.process_name
                          ?.split(/[\\/]/)
                          .pop() || "—"}
                      </td>
                      <td>
                        <button
                          className="hunt-secondary-button"
                          onClick={() =>
                            setSelectedEvent(event)
                          }
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="hunt-pagination">
            <span>
              Showing{" "}
              {result.returned_events
                ? result.offset + 1
                : 0}
              {" – "}
              {result.offset + result.returned_events}
              {" of "}
              {result.total_matches}
            </span>

            <div>
              <button
                className="hunt-secondary-button"
                disabled={loading || result.offset === 0}
                onClick={() => changePage(-1)}
              >
                <ChevronLeft size={16} />
                Previous
              </button>

              <button
                className="hunt-secondary-button"
                disabled={loading || !result.has_more}
                onClick={() => changePage(1)}
              >
                Next
                <ChevronRight size={16} />
              </button>
            </div>
          </div>

          {selectedEvent && (
            <div className="hunt-evidence">
              <div className="hunt-pagination">
                <h3>Security Event Evidence</h3>

                <button
                  className="hunt-secondary-button"
                  onClick={() => setSelectedEvent(null)}
                >
                  Close
                </button>
              </div>

              <pre>
                {JSON.stringify(selectedEvent, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
