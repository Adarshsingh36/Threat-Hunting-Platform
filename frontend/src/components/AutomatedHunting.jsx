
import { useState, useEffect } from "react";

import {
  Activity,
  ShieldCheck,
  Crosshair,
  Clock,
  AlertTriangle,
  RefreshCw,
} from "lucide-react";

import { getWazuhWorkerStatus } from "../services/api";

export default function AutomatedHunting() {
  const [worker, setWorker] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let mounted = true;
    let busy = false;

    const loadStatus = async () => {
      if (busy) return;

      busy = true;

      try {
        const data = await getWazuhWorkerStatus();

        if (mounted) {
          setWorker(data);
          setError("");
        }
      } catch (err) {
        if (mounted) {
          setError("Unable to retrieve automated hunting status.");
        }
      } finally {
        busy = false;

        if (mounted) {
          setLoading(false);
        }
      }
    };

    loadStatus();

    const interval = setInterval(loadStatus, 15000);

    return () => {
      mounted = false;
      clearInterval(interval);
    };
  }, []);

  const hunt = worker?.automated_hunting;
  const result = hunt?.last_result;

  const active = Boolean(
    worker?.running && hunt?.enabled
  );

  const status = error
    ? "Unavailable"
    : loading
    ? "Connecting"
    : hunt?.last_error
    ? "Degraded"
    : active
    ? "Active"
    : "Inactive";

  const metrics = [
    {
      label: "Automated Hunts",
      value: hunt?.total_hunts,
      icon: Crosshair,
    },
    {
      label: "Events Analyzed — Last Hunt",
      value: result?.events_analyzed,
      icon: Activity,
    },
    {
      label: "Alerts Generated — Session",
      value: hunt?.total_alerts_generated,
      icon: ShieldCheck,
    },
    {
      label: "Duplicates Skipped — Last Hunt",
      value: result?.alerts_skipped,
      icon: RefreshCw,
    },
  ];

  return (
    <section className="panel automated-hunting">
      <div className="auto-hunt-header">
        <div className="hunt-heading">
          <Activity size={24} />

          <div>
            <h2>Automated Threat Hunting</h2>
            <p>
              Continuous detection across collected
              security events.
            </p>
          </div>
        </div>

        <span
          className={
            "auto-hunt-status " +
            (status === "Active"
              ? "active"
              : "inactive")
          }
        >
          <span className="auto-hunt-dot" />
          {status}
        </span>
      </div>

      {error && (
        <div className="hunt-error">
          {error}
          {" "}Displayed statistics may be outdated.
        </div>
      )}

      <div className="hunt-result-stats">
        {metrics.map((metric) => {
          const Icon = metric.icon;

          return (
            <div key={metric.label}>
              <Icon size={20} />
              <span>{metric.label}</span>
              <strong>{metric.value ?? "—"}</strong>
            </div>
          );
        })}
      </div>

      <div className="auto-hunt-details">
        <div>
          <Clock size={18} />
          <span>Last Completed Hunt</span>

          <strong>
            {hunt?.last_hunt
              ? new Date(
                  hunt.last_hunt
                ).toLocaleString()
              : "—"}
          </strong>
        </div>

        <div>
          <RefreshCw size={18} />
          <span>Polling Interval</span>

          <strong>
            {worker?.poll_interval
              ? `${worker.poll_interval} seconds`
              : "—"}
          </strong>
        </div>

        <div>
          <ShieldCheck size={18} />
          <span>Latest Hunt Alerts</span>

          <strong>
            {result?.alerts_generated ?? "—"}
          </strong>
        </div>

        <div>
          <AlertTriangle size={18} />
          <span>Last Hunting Error</span>

          <strong>
            {hunt
              ? hunt.last_error || "None"
              : "—"}
          </strong>
        </div>
      </div>

      <p className="auto-hunt-note">
        Statistics refresh every 15 seconds.
        Session counters reset when the backend restarts.
        Zero new alerts does not guarantee the absence
        of security threats.
      </p>
    </section>
  );
}
