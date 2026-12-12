
from datetime import datetime, timezone
from typing import Any


class EventNormalizer:
    """
    Converts incoming security events into a consistent
    internal format for threat hunting.
    """

    @staticmethod
    def normalize(event: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(event)

        # Standardize text fields
        normalized["source"] = str(
            normalized.get("source", "unknown")
        ).strip().lower()

        normalized["event_type"] = str(
            normalized.get("event_type", "unknown")
        ).strip().lower()

        normalized["severity"] = str(
            normalized.get("severity", "low")
        ).strip().lower()

        # Normalize event timestamp
        event_time = normalized.get("event_time")

        if isinstance(event_time, str):
            event_time = datetime.fromisoformat(
                event_time.replace("Z", "+00:00")
            )

        if event_time is None:
            event_time = datetime.now(timezone.utc)

        if not isinstance(event_time, datetime):
            raise ValueError("Invalid event_time format")

        if event_time.tzinfo is None:
            raise ValueError("event_time must include a timezone")

        normalized["event_time"] = event_time.astimezone(timezone.utc)

        # Standardize optional fields
        optional_fields = [
            "host_name",
            "source_ip",
            "destination_ip",
            "username",
            "process_name",
        ]

        for field in optional_fields:
            value = normalized.get(field)

            if isinstance(value, str):
                normalized[field] = value.strip() or None

        # Ensure raw_event is a dictionary
        raw_event = normalized.get("raw_event")

        if raw_event is not None and not isinstance(raw_event, dict):
            raise ValueError("raw_event must be a dictionary")

        return normalized
