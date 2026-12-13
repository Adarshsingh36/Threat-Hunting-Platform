
from typing import Any

from app.detection.rules import (
    BruteForceRule,
    SuspiciousProcessRule,
    PortScanRule,
)

from app.detection.ioc_correlation import (
    IOCCorrelationRule,
)


class DetectionEngine:

    def __init__(
        self,
        indicators: list[dict[str, Any]] | None = None,
    ):

        self.rules = [
            BruteForceRule(
                threshold=5,
                window_minutes=5,
            ),
            SuspiciousProcessRule(),
            PortScanRule(
                threshold=10,
                window_minutes=2,
            ),
            IOCCorrelationRule(indicators or []),
        ]

    def run(
        self,
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:

        alerts = []

        for rule in self.rules:

            detected_alerts = rule.detect(events)

            alerts.extend(detected_alerts)

        return alerts
