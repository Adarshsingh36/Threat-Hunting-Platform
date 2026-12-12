
from typing import Any

from app.detection.rules import (
    BruteForceRule,
    SuspiciousProcessRule,
    PortScanRule,
)


class DetectionEngine:
    def __init__(self):
        self.rules = [
            BruteForceRule(threshold=5, window_minutes=5),
            SuspiciousProcessRule(),
            PortScanRule(threshold=10, window_minutes=2),
        ]

    def run(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts = []

        for rule in self.rules:
            detected_alerts = rule.detect(events)
            alerts.extend(detected_alerts)

        return alerts
