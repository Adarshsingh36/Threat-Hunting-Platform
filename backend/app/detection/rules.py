
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any


class BruteForceRule:
    """
    Detects repeated failed login attempts from the same
    source IP against the same host within a time window.
    """

    RULE_ID = "TH-BF-001"
    RULE_NAME = "Brute Force Login Detection"
    DESCRIPTION = "Multiple failed login attempts detected."
    MITRE_TECHNIQUE = "T1110"

    def __init__(
        self,
        threshold: int = 5,
        window_minutes: int = 5,
    ):
        if threshold < 2:
            raise ValueError("threshold must be at least 2")

        if window_minutes < 1:
            raise ValueError("window_minutes must be at least 1")

        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def detect(
        self,
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:

        grouped_events = defaultdict(list)

        for event in events:
            event_type = str(
                event.get("event_type", "")
            ).strip().lower()

            if event_type not in {
                "failed_login",
                "login_failed",
                "authentication_failure",
            }:
                continue

            source_ip = event.get("source_ip")
            host_name = event.get("host_name")
            event_time = event.get("event_time")

            if not source_ip or not host_name or not event_time:
                continue

            if isinstance(event_time, str):
                event_time = datetime.fromisoformat(
                    event_time.replace("Z", "+00:00")
                )

            if not isinstance(event_time, datetime):
                continue

            if event_time.tzinfo is None:
                continue

            event_time = event_time.astimezone(timezone.utc)

            grouped_events[(source_ip, host_name)].append(
                (event_time, event)
            )

        alerts = []

        for (source_ip, host_name), records in grouped_events.items():
            records.sort(key=lambda item: item[0])

            last_alert_end = None

            for index, (start_time, _) in enumerate(records):

                if last_alert_end is not None and start_time <= last_alert_end:
                    continue

                window_end = start_time + self.window

                matching_events = [
                    event
                    for event_time, event in records[index:]
                    if event_time <= window_end
                ]

                if len(matching_events) < self.threshold:
                    continue

                alerts.append({
                    "rule_id": self.RULE_ID,
                    "rule_name": self.RULE_NAME,
                    "description": self.DESCRIPTION,
                    "severity": "high",
                    "source_ip": source_ip,
                    "host_name": host_name,
                    "attempt_count": len(matching_events),
                    "first_seen": start_time,
                    "last_seen": max(
                        event["event_time"]
                        if isinstance(event["event_time"], datetime)
                        else datetime.fromisoformat(
                            event["event_time"].replace("Z", "+00:00")
                        )
                        for event in matching_events
                    ),
                    "mitre_technique": self.MITRE_TECHNIQUE,
                    "evidence": matching_events,
                })

                last_alert_end = window_end

        return alerts


class SuspiciousProcessRule:
    RULE_ID = "TH-PE-001"
    RULE_NAME = "Suspicious Process Execution"
    DESCRIPTION = "A potentially suspicious process was executed."
    MITRE_TECHNIQUE = "T1059"

    SUSPICIOUS_PROCESSES = {
        "mimikatz.exe",
        "psexec.exe",
        "nc.exe",
        "netcat.exe",
        "procdump.exe",
        "certutil.exe",
        "bitsadmin.exe",
    }

    def detect(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts = []

        for event in events:
            process_name = event.get("process_name")
            if not process_name:
                continue

            process = (
                str(process_name)
                .strip()
                .lower()
                .replace("\\", "/")
                .split("/")[-1]
            )

            if process not in self.SUSPICIOUS_PROCESSES:
                continue

            event_time = event.get("event_time")
            if isinstance(event_time, str):
                event_time = datetime.fromisoformat(
                    event_time.replace("Z", "+00:00")
                )

            if not isinstance(event_time, datetime) or event_time.tzinfo is None:
                continue

            event_time = event_time.astimezone(timezone.utc)

            alerts.append({
                "rule_id": self.RULE_ID,
                "rule_name": self.RULE_NAME,
                "description": self.DESCRIPTION,
                "severity": "high",
                "source_ip": event.get("source_ip"),
                "host_name": event.get("host_name"),
                "attempt_count": 1,
                "first_seen": event_time,
                "last_seen": event_time,
                "mitre_technique": self.MITRE_TECHNIQUE,
                "evidence": [event],
            })

        return alerts


class PortScanRule:
    RULE_ID = "TH-PS-001"
    RULE_NAME = "Potential Port Scan Detected"
    DESCRIPTION = "Multiple destination ports contacted by one source IP."
    MITRE_TECHNIQUE = "T1046"

    def __init__(self, threshold: int = 10, window_minutes: int = 2):
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if window_minutes < 1:
            raise ValueError("window_minutes must be at least 1")

        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def detect(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        grouped_events = defaultdict(list)

        for event in events:
            event_type = str(event.get("event_type", "")).strip().lower()

            if event_type not in {"network_connection", "connection_attempt"}:
                continue

            source_ip = event.get("source_ip")
            host_name = event.get("host_name")
            raw_event = event.get("raw_event") or {}
            destination_port = raw_event.get("destination_port")
            event_time = event.get("event_time")

            if not source_ip or not host_name or destination_port is None:
                continue

            try:
                destination_port = int(destination_port)
            except (TypeError, ValueError):
                continue

            if not 1 <= destination_port <= 65535:
                continue

            if isinstance(event_time, str):
                event_time = datetime.fromisoformat(
                    event_time.replace("Z", "+00:00")
                )

            if not isinstance(event_time, datetime) or event_time.tzinfo is None:
                continue

            event_time = event_time.astimezone(timezone.utc)

            grouped_events[(source_ip, host_name)].append(
                (event_time, event, destination_port)
            )

        alerts = []

        for (source_ip, host_name), records in grouped_events.items():
            records.sort(key=lambda item: item[0])

            last_alert_end = None

            for index, (start_time, _, _) in enumerate(records):
                if last_alert_end is not None and start_time <= last_alert_end:
                    continue

                window_end = start_time + self.window

                matching = [
                    record for record in records[index:]
                    if record[0] <= window_end
                ]

                unique_ports = {record[2] for record in matching}

                if len(unique_ports) < self.threshold:
                    continue

                evidence = [record[1] for record in matching]

                alerts.append({
                    "rule_id": self.RULE_ID,
                    "rule_name": self.RULE_NAME,
                    "description": self.DESCRIPTION,
                    "severity": "medium",
                    "source_ip": source_ip,
                    "host_name": host_name,
                    "attempt_count": len(unique_ports),
                    "first_seen": start_time,
                    "last_seen": max(record[0] for record in matching),
                    "mitre_technique": self.MITRE_TECHNIQUE,
                    "evidence": evidence,
                })

                last_alert_end = window_end

        return alerts
