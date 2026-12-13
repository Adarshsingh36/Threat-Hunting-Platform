
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any


class IOCCorrelationRule:

    RULE_ID = "TH-IOC-001"
    RULE_NAME = "IOC Indicator Match"

    SEVERITY_RANK = {
        "medium": 1,
        "high": 2,
        "critical": 3,
    }

    def __init__(self, indicators: list[dict[str, Any]]):
        self.indicators = {}

        for indicator in indicators:
            if indicator.get("indicator_type") != "ip":
                continue

            address = self.normalize_ip(
                indicator.get("indicator")
            )

            if address:
                self.indicators[address] = indicator

    @staticmethod
    def normalize_ip(value):
        if not value:
            return None

        try:
            return str(ip_address(str(value).strip()))
        except ValueError:
            return None

    @staticmethod
    def get_severity(indicator):

        risk = indicator.get("risk_level", "unknown")

        if risk == "critical":
            return "critical"

        if risk == "high":
            return "high"

        if indicator.get("is_watchlisted"):
            return "medium"

        return None

    def detect(
        self,
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:

        alerts = []

        for event in events:

            matches = []

            for field in ("source_ip", "destination_ip"):

                address = self.normalize_ip(
                    event.get(field)
                )

                if not address:
                    continue

                indicator = self.indicators.get(address)

                if not indicator:
                    continue

                severity = self.get_severity(indicator)

                if not severity:
                    continue

                matches.append({
                    "ioc_id": indicator.get("id"),
                    "indicator": address,
                    "matched_field": field,
                    "risk_level": indicator.get(
                        "risk_level", "unknown"
                    ),
                    "is_watchlisted": indicator.get(
                        "is_watchlisted", False
                    ),
                    "alert_severity": severity,
                })

            if not matches:
                continue

            event_time = event.get("event_time")

            if isinstance(event_time, str):
                try:
                    event_time = datetime.fromisoformat(
                        event_time.replace("Z", "+00:00")
                    )
                except ValueError:
                    continue

            if not isinstance(event_time, datetime):
                continue

            if event_time.tzinfo is None:
                continue

            event_time = event_time.astimezone(
                timezone.utc
            )

            severity = max(
                (
                    match["alert_severity"]
                    for match in matches
                ),
                key=lambda value: self.SEVERITY_RANK[value],
            )

            matched_ips = sorted({
                match["indicator"]
                for match in matches
            })

            evidence = {
                **event,
                "ioc_matches": matches,
            }

            description = (
                "Security event matched monitored "
                "or high-risk IP indicator(s): "
                + ", ".join(matched_ips)
                + ". Analyst investigation required."
            )

            alerts.append({
                "rule_id": self.RULE_ID,
                "rule_name": self.RULE_NAME,
                "description": description,
                "severity": severity,
                "source_ip": event.get("source_ip"),
                "host_name": event.get("host_name"),
                "attempt_count": 1,
                "first_seen": event_time,
                "last_seen": event_time,
                "mitre_technique": None,
                "evidence": [evidence],
            })

        return alerts
