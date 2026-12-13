
import { useState, useEffect, useRef } from "react";

import {
  ShieldCheck,
  Database,
  Activity,
  RefreshCw,
  Clock,
  AlertTriangle,
  CheckCircle,
  Server,
  LoaderCircle,
} from "lucide-react";

import {
  getWazuhStatus,
  getWazuhWorkerStatus,
  syncWazuhEvents,
} from "../services/api";


function formatDate(value) {
  if (!value) return "Not available";

  return new Date(value).toLocaleString();
}


export default function WazuhIntegration({
  onSyncComplete,
}) {

  const [status, setStatus] = useState(null);
  const [worker, setWorker] = useState(null);

  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);

  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [manualResult, setManualResult] =
    useState(null);

  const busy = useRef(false);


  async function loadStatus() {

    if (busy.current) return;

    busy.current = true;

    try {

      const [connection, workerStatus] =
        await Promise.all([
          getWazuhStatus(),
          getWazuhWorkerStatus(),
        ]);

      setStatus(connection);
      setWorker(workerStatus);
      setError("");

    } catch {

      setError("Unable to retrieve Wazuh status.");

    } finally {

      setLoading(false);
      busy.current = false;

    }
  }


  useEffect(() => {

    loadStatus();

    const interval = setInterval(
      loadStatus,
      15000
    );

    return () => clearInterval(interval);

  }, []);


  async function handleSync() {

    setSyncing(true);
    setNotice("");
    setError("");

    try {

      const result = await syncWazuhEvents(
        status?.batch_size || 500
      );

      setManualResult(result);

      setNotice(
        `Sync completed: ${result.events_inserted} new events, ` +
        `${result.duplicates_skipped} duplicates skipped, ` +
        `${result.failed} failed.`
      );

      await loadStatus();

      if (onSyncComplete) {
        await onSyncComplete();
      }

    } catch (err) {

      setError(
        err.response?.data?.detail ||
        "Wazuh synchronization failed."
      );

    } finally {

      setSyncing(false);

    }
  }


  const lastResult = worker?.last_result;

  const stats = [
    {
      label: "Imported Events",
      value: status?.total_events ?? 0,
      icon: Database,
      color: "#60a5fa",
    },
    {
      label: "Background Worker",
      value: worker?.running
        ? "Active"
        : "Stopped",
      icon: Activity,
      color: worker?.running
        ? "#22c55e"
        : "#ef4444",
    },
    {
      label: "Sync Interval",
      value: `${status?.poll_interval ?? 60}s`,
      icon: Clock,
      color: "#a78bfa",
    },
    {
      label: "Last Batch Failures",
      value: lastResult?.failed ?? "—",
      icon: AlertTriangle,
      color: lastResult?.failed
        ? "#ef4444"
        : "#22c55e",
    },
  ];


  return (

    <div className="wazuh-page">

      <div className="wazuh-header">

        <div>
          <h2>
            <ShieldCheck size={25} />
            Wazuh Integration
          </h2>

          <p>
            Live endpoint security monitoring
            and automatic event ingestion
          </p>
        </div>

        <span className={
          `wazuh-connection ${
            status?.connected && !error
              ? "connected"
              : "disconnected"
          }`
        }>
          <span className="wazuh-dot" />

          {loading
            ? "Checking..."
            : error
              ? "Status unavailable"
              : status?.connected
                ? "Connected"
                : "Disconnected"}
        </span>

      </div>


      {error && (
        <div className="wazuh-message error">
          <AlertTriangle size={18} />
          {error}
        </div>
      )}

      {notice && (
        <div className="wazuh-message success">
          <CheckCircle size={18} />
          {notice}
        </div>
      )}


      <div className="wazuh-stats">

        {stats.map((stat) => {

          const Icon = stat.icon;

          return (

            <div
              className="wazuh-stat"
              key={stat.label}
            >

              <Icon
                size={22}
                color={stat.color}
              />

              <span>{stat.label}</span>

              <strong style={{
                color: stat.color,
              }}>
                {loading ? "—" : stat.value}
              </strong>

            </div>
          );
        })}

      </div>


      <div className="wazuh-details-grid">

        <section className="wazuh-panel">

          <h3>
            <Server size={19} />
            Indexer Connection
          </h3>

          {[
            ["Cluster", status?.cluster],
            ["Node", status?.node],
            ["Version", status?.version],
            [
              "Integration",
              status?.enabled
                ? "Enabled"
                : "Disabled"
            ],
            ["Batch Size", status?.batch_size],
            [
              "Latest Event",
              formatDate(status?.latest_event)
            ],
          ].map(([label, value]) => (

            <div
              className="wazuh-detail-row"
              key={label}
            >
              <span>{label}</span>
              <strong>{value ?? "—"}</strong>
            </div>

          ))}

          {status?.error && (
            <p className="wazuh-error-text">
              {status.error}
            </p>
          )}

        </section>


        <section className="wazuh-panel">

          <h3>
            <Activity size={19} />
            Automatic Synchronization
          </h3>

          {[
            [
              "Worker Status",
              worker?.running
                ? "Running"
                : "Stopped"
            ],
            [
              "Last Sync",
              formatDate(worker?.last_sync)
            ],
            [
              "Completed Cycles",
              worker?.total_syncs
            ],
            [
              "Session Imports",
              worker?.total_inserted
            ],
            [
              "Last Error",
              worker?.last_error || "None"
            ],
          ].map(([label, value]) => (

            <div
              className="wazuh-detail-row"
              key={label}
            >
              <span>{label}</span>
              <strong>{value ?? "—"}</strong>
            </div>

          ))}

        </section>

      </div>


      <section className="wazuh-panel">

        <h3>
          <RefreshCw size={19} />
          Latest Automatic Synchronization
        </h3>

        <div className="wazuh-sync-grid">

          {[
            ["Fetched", lastResult?.records_fetched],
            ["Inserted", lastResult?.events_inserted],
            ["Duplicates", lastResult?.duplicates_skipped],
            ["Failed", lastResult?.failed],
          ].map(([label, value]) => (

            <div
              className="wazuh-sync-stat"
              key={label}
            >
              <span>{label}</span>
              <strong>{value ?? "—"}</strong>
            </div>

          ))}

        </div>

      </section>


      {manualResult && (

        <section className="wazuh-panel">

          <h3>Latest Manual Synchronization</h3>

          <div className="wazuh-sync-grid">

            {[
              ["Fetched", manualResult.records_fetched],
              ["Inserted", manualResult.events_inserted],
              ["Duplicates", manualResult.duplicates_skipped],
              ["Failed", manualResult.failed],
            ].map(([label, value]) => (

              <div
                className="wazuh-sync-stat"
                key={label}
              >
                <span>{label}</span>
                <strong>{value}</strong>
              </div>

            ))}

          </div>

        </section>
      )}


      <div className="wazuh-actions">

        <span>
          Status refreshes every 15 seconds.
        </span>

        <button
          className="primary-button"
          onClick={loadStatus}
          disabled={loading || syncing}
        >
          <RefreshCw size={16} />
          Refresh Status
        </button>

        <button
          className="primary-button"
          onClick={handleSync}
          disabled={
            syncing ||
            !status?.connected ||
            !!error
          }
        >

          {syncing
            ? <LoaderCircle size={17} />
            : <RefreshCw size={17} />
          }

          {syncing ? "Synchronizing..." : "Sync Now"}

        </button>

      </div>

    </div>
  );
}
