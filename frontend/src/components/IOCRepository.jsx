
import { useEffect, useMemo, useState } from "react";

import {
  Database,
  ShieldAlert,
  Star,
  Search,
  RefreshCw,
  X,
  Save,
  Activity,
} from "lucide-react";

import {
  getIOCs,
  updateIOCWatchlist,
  updateIOCNotes,
} from "../services/api";

const riskColors = {
  low: "#22c55e",
  medium: "#eab308",
  high: "#f97316",
  critical: "#ef4444",
  unknown: "#94a3b8",
};

function formatDate(value) {
  return value
    ? new Date(value).toLocaleString()
    : "—";
}

export default function IOCRepository() {
  const [iocs, setIocs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");
  const [watchlistOnly, setWatchlistOnly] = useState(false);

  const [selectedId, setSelectedId] = useState(null);
  const [notes, setNotes] = useState("");

  async function loadIOCs() {
    setLoading(true);
    setError("");

    try {
      const data = await getIOCs();

      setIocs(
        Array.isArray(data)
          ? data
          : data.value || data.items || []
      );
    } catch (err) {
      setError("Failed to load IOC repository.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadIOCs();
  }, []);

  const selectedIOC = iocs.find(
    (item) => item.id === selectedId
  );

  const filteredIOCs = useMemo(() => {
    return iocs.filter((item) => {
      const matchesSearch = item.indicator
        .toLowerCase()
        .includes(search.toLowerCase().trim());

      const matchesRisk =
        riskFilter === "all" ||
        item.risk_level === riskFilter;

      const matchesWatchlist =
        !watchlistOnly || item.is_watchlisted;

      return (
        matchesSearch &&
        matchesRisk &&
        matchesWatchlist
      );
    });
  }, [iocs, search, riskFilter, watchlistOnly]);

  const stats = {
    total: iocs.length,

    dangerous: iocs.filter((item) =>
      ["high", "critical"].includes(item.risk_level)
    ).length,

    watchlisted: iocs.filter(
      (item) => item.is_watchlisted
    ).length,

    lookups: iocs.reduce(
      (sum, item) => sum + (item.lookup_count || 0),
      0
    ),
  };

  function replaceRecord(updated) {
    setIocs((previous) =>
      previous.map((item) =>
        item.id === updated.id ? updated : item
      )
    );
  }

  async function toggleWatchlist(item) {
    setSaving(true);
    setError("");
    setNotice("");

    try {
      const updated = await updateIOCWatchlist(
        item.id,
        !item.is_watchlisted
      );

      replaceRecord(updated);

      setNotice(
        updated.is_watchlisted
          ? "Indicator added to watchlist."
          : "Indicator removed from watchlist."
      );
    } catch (err) {
      setError("Failed to update watchlist.");
    } finally {
      setSaving(false);
    }
  }

  async function saveNotes() {
    if (!selectedIOC) return;

    setSaving(true);
    setError("");
    setNotice("");

    try {
      const updated = await updateIOCNotes(
        selectedIOC.id,
        notes
      );

      replaceRecord(updated);
      setNotes(updated.analyst_notes || "");
      setNotice("Analyst notes saved.");
    } catch (err) {
      setError("Failed to save analyst notes.");
    } finally {
      setSaving(false);
    }
  }

  const cards = [
    {
      label: "Total Indicators",
      value: stats.total,
      icon: Database,
      color: "#38bdf8",
    },
    {
      label: "High / Critical",
      value: stats.dangerous,
      icon: ShieldAlert,
      color: "#ef4444",
    },
    {
      label: "Watchlisted",
      value: stats.watchlisted,
      icon: Star,
      color: "#eab308",
    },
    {
      label: "Total Lookups",
      value: stats.lookups,
      icon: Activity,
      color: "#22c55e",
    },
  ];

  return (
    <div className="ioc-page">

      <div className="ioc-heading">
        <div>
          <h2>Indicator Repository</h2>
          <p>
            Investigated indicators, reputation data
            and threat watchlists.
          </p>
        </div>

        <button
          className="primary-button"
          onClick={loadIOCs}
          disabled={loading || saving}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      <div className="ioc-stats">
        {cards.map(({ label, value, icon: Icon, color }) => (
          <div className="ioc-stat-card" key={label}>
            <div className="ioc-stat-label">
              <Icon size={18} color={color} />
              <span>{label}</span>
            </div>

            <strong style={{ color }}>
              {value}
            </strong>
          </div>
        ))}
      </div>

      {error && (
        <div className="ioc-message ioc-error">
          {error}
        </div>
      )}

      {notice && (
        <div className="ioc-message ioc-success">
          {notice}
        </div>
      )}

      <div className="ioc-panel">

        <div className="ioc-toolbar">

          <div className="ioc-search">
            <Search size={18} />

            <input
              placeholder="Search indicators..."
              value={search}
              onChange={(e) =>
                setSearch(e.target.value)
              }
            />
          </div>

          <select
            value={riskFilter}
            onChange={(e) =>
              setRiskFilter(e.target.value)
            }
          >
            <option value="all">All risks</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="unknown">Unknown</option>
          </select>

          <label className="ioc-watch-filter">
            <input
              type="checkbox"
              checked={watchlistOnly}
              onChange={(e) =>
                setWatchlistOnly(e.target.checked)
              }
            />
            Watchlist only
          </label>

        </div>

        <div className="ioc-table-wrapper">
          <table className="ioc-table">

            <thead>
              <tr>
                <th>Indicator</th>
                <th>Type</th>
                <th>Risk</th>
                <th>Lookups</th>
                <th>Last Seen</th>
                <th>Watchlist</th>
              </tr>
            </thead>

            <tbody>

              {loading && (
                <tr>
                  <td colSpan={6}>
                    Loading indicators...
                  </td>
                </tr>
              )}

              {!loading && filteredIOCs.length === 0 && (
                <tr>
                  <td colSpan={6}>
                    No matching indicators found.
                  </td>
                </tr>
              )}

              {!loading && filteredIOCs.map((item) => (
                <tr
                  key={item.id}
                  className={
                    selectedId === item.id
                      ? "ioc-selected"
                      : ""
                  }
                  onClick={() => {
                    if (saving) return;

                    setSelectedId(item.id);
                    setNotes(item.analyst_notes || "");
                  }}
                >
                  <td className="ioc-indicator">
                    {item.indicator}
                  </td>

                  <td>
                    {item.indicator_type.toUpperCase()}
                  </td>

                  <td>
                    <span
                      className="ioc-risk"
                      style={{
                        color: riskColors[item.risk_level]
                          || riskColors.unknown,
                      }}
                    >
                      {item.risk_level.toUpperCase()}
                    </span>
                  </td>

                  <td>{item.lookup_count}</td>

                  <td>{formatDate(item.last_seen)}</td>

                  <td>
                    <button
                      className="ioc-star"
                      disabled={saving}
                      title={
                        item.is_watchlisted
                          ? "Remove from watchlist"
                          : "Add to watchlist"
                      }
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleWatchlist(item);
                      }}
                    >
                      <Star
                        size={20}
                        color={
                          item.is_watchlisted
                            ? "#eab308"
                            : "#94a3b8"
                        }
                        fill={
                          item.is_watchlisted
                            ? "#eab308"
                            : "none"
                        }
                      />
                    </button>
                  </td>

                </tr>
              ))}

            </tbody>
          </table>
        </div>

        <div className="ioc-table-footer">
          Showing {filteredIOCs.length} of {iocs.length}
          {" "}loaded indicators
        </div>

      </div>

      {selectedIOC && (
        <section className="ioc-panel ioc-details">

          <div className="ioc-heading">
            <div>
              <h2>{selectedIOC.indicator}</h2>
              <p>Indicator investigation details</p>
            </div>

            <button
              className="ioc-star"
              disabled={saving}
              onClick={() => setSelectedId(null)}
            >
              <X size={22} />
            </button>
          </div>

          <div className="ioc-detail-grid">

            {[
              [
                "Risk Level",
                selectedIOC.risk_level.toUpperCase(),
              ],
              [
                "Lookup Status",
                selectedIOC.lookup_status,
              ],
              [
                "Lookup Count",
                selectedIOC.lookup_count,
              ],
              [
                "First Seen",
                formatDate(selectedIOC.first_seen),
              ],
              [
                "Last Seen",
                formatDate(selectedIOC.last_seen),
              ],
              [
                "Intelligence Checked",
                formatDate(
                  selectedIOC.intelligence_checked_at
                ),
              ],
            ].map(([label, value]) => (
              <div
                className="ioc-detail-card"
                key={label}
              >
                <span>{label}</span>
                <strong>{value}</strong>
              </div>
            ))}

          </div>

          <div className="ioc-provider-grid">

            <div className="ioc-detail-card">
              <h3>VirusTotal</h3>

              <p>
                Status:{" "}
                {selectedIOC.virustotal_data?.status
                  ?? "Unavailable"}
              </p>

              <p>
                Malicious detections:{" "}
                {selectedIOC.virustotal_data?.malicious
                  ?? "—"}
              </p>

              <p>
                Suspicious detections:{" "}
                {selectedIOC.virustotal_data?.suspicious
                  ?? "—"}
              </p>

              <p>
                Owner:{" "}
                {selectedIOC.virustotal_data?.as_owner
                  ?? "—"}
              </p>
            </div>

            <div className="ioc-detail-card">
              <h3>AbuseIPDB</h3>

              <p>
                Status:{" "}
                {selectedIOC.abuseipdb_data?.status
                  ?? "Unavailable"}
              </p>

              <p>
                Abuse confidence:{" "}
                {selectedIOC.abuseipdb_data
                  ?.abuse_confidence_score != null
                  ? `${selectedIOC.abuseipdb_data.abuse_confidence_score}%`
                  : "—"}
              </p>

              <p>
                Total reports:{" "}
                {selectedIOC.abuseipdb_data?.total_reports
                  ?? "—"}
              </p>

              <p>
                ISP:{" "}
                {selectedIOC.abuseipdb_data?.isp
                  ?? "—"}
              </p>
            </div>

          </div>

          <div className="ioc-notes">

            <h3>Analyst Notes</h3>

            <textarea
              rows={5}
              maxLength={10000}
              value={notes}
              disabled={saving}
              placeholder="Record investigation observations..."
              onChange={(e) => setNotes(e.target.value)}
            />

            <div className="ioc-notes-actions">

              <span>{notes.length}/10000 characters</span>

              <button
                className="primary-button"
                onClick={saveNotes}
                disabled={
                  saving ||
                  notes === (selectedIOC.analyst_notes || "")
                }
              >
                <Save size={16} />
                {saving ? "Saving..." : "Save Notes"}
              </button>

            </div>
          </div>

        </section>
      )}

      <p className="ioc-disclaimer">
        Stored indicators are not necessarily malicious.
        Reputation scores and watchlist status support
        analyst investigation, not definitive attribution.
      </p>

    </div>
  );
}
