import { useState } from "react";
import {
  Search,
  ShieldCheck,
  ShieldAlert,
  Globe,
  Database,
  LoaderCircle,
} from "lucide-react";

import { lookupIPIntelligence } from "../services/api";

export default function ThreatIntelligence({
  initialIp = "",
  embedded = false,
}) {
  const [ip, setIp] = useState(initialIp);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleLookup(e) {
    e.preventDefault();

    if (!ip.trim() || loading) return;

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const data = await lookupIPIntelligence(ip);
      setResult(data);
    } catch (err) {
      setError(
        typeof err.response?.data?.detail === "string"
          ? err.response.data.detail
          : "Intelligence lookup failed."
      );
    } finally {
      setLoading(false);
    }
  }

  const vt = result?.providers?.virustotal;
  const abuse = result?.providers?.abuseipdb;

  const riskColors = {
    low: "#22c55e",
    medium: "#eab308",
    high: "#f97316",
    critical: "#ef4444",
    unknown: "#94a3b8",
  };

  return (
    <div className="intel-page">
      <div className="intel-heading">
        <h2>
          {embedded ? "Source IP Intelligence" : "IP Reputation Lookup"}
        </h2>
        <p>
          Investigate IP reputation using external
          threat intelligence providers.
        </p>
      </div>

      <form className="intel-search" onSubmit={handleLookup}>
        <input
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          placeholder="Enter a public IP address..."
          disabled={loading}
          required
        />

        <button
          className="primary-button"
          disabled={loading || !ip.trim()}
          type="submit"
        >
          {loading ? (
            <LoaderCircle size={18} className="spin" />
          ) : (
            <Search size={18} />
          )}

          {loading ? "Investigating..." : "Investigate IP"}
        </button>
      </form>

      {error && (
        <div className="intel-message">{error}</div>
      )}

      {result && (
        <>
          <div className="intel-summary">
            <div>
              <Globe size={20} />
              <span>Indicator</span>
              <strong>{result.indicator}</strong>
            </div>

            <div>
              <ShieldAlert size={20} />
              <span>Risk Level</span>
              <strong
                style={{
                  color: riskColors[result.risk_level],
                }}
              >
                {result.risk_level?.toUpperCase()}
              </strong>
            </div>

            <div>
              <ShieldCheck size={20} />
              <span>Lookup Status</span>
              <strong>{result.status?.toUpperCase()}</strong>
            </div>

            <div>
              <Database size={20} />
              <span>Data Source</span>
              <strong>
                {result.cached
                  ? "Cache"
                  : result.providers
                    ? "Provider lookup"
                    : "Not queried"}
              </strong>
            </div>
          </div>

          {result.message && (
            <div className="intel-message">
              {result.message}
            </div>
          )}

          {result.providers && (
            <div className="intel-provider-grid">
              <div className="intel-provider">
                <h3>VirusTotal</h3>
                <p>Status: {vt?.status ?? "Unavailable"}</p>

                <div className="intel-metric">
                  <span>Malicious detections</span>
                  <strong>{vt?.malicious ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Suspicious detections</span>
                  <strong>{vt?.suspicious ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Harmless detections</span>
                  <strong>{vt?.harmless ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Undetected</span>
                  <strong>{vt?.undetected ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Reputation</span>
                  <strong>{vt?.reputation ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Network owner</span>
                  <strong>{vt?.as_owner ?? "N/A"}</strong>
                </div>
              </div>

              <div className="intel-provider">
                <h3>AbuseIPDB</h3>
                <p>Status: {abuse?.status ?? "Unavailable"}</p>

                <div className="intel-metric">
                  <span>Abuse confidence</span>
                  <strong>
                    {abuse?.abuse_confidence_score != null
                      ? `${abuse.abuse_confidence_score}%`
                      : "N/A"}
                  </strong>
                </div>

                <div className="intel-metric">
                  <span>Total reports</span>
                  <strong>{abuse?.total_reports ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Country</span>
                  <strong>{abuse?.country ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>ISP</span>
                  <strong>{abuse?.isp ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Domain</span>
                  <strong>{abuse?.domain ?? "N/A"}</strong>
                </div>

                <div className="intel-metric">
                  <span>Tor exit node</span>
                  <strong>
                    {abuse?.is_tor == null
                      ? "N/A"
                      : abuse.is_tor ? "Yes" : "No"}
                  </strong>
                </div>
              </div>
            </div>
          )}

          {result.checked_at && (
            <p className="muted small">
              Intelligence retrieved:{" "}
              {new Date(result.checked_at).toLocaleString()}
            </p>
          )}

          <p className="muted small">
            Reputation scores are supporting intelligence,
            not definitive proof of malicious activity.
          </p>
        </>
      )}
    </div>
  );
}
