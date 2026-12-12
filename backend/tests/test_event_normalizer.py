
from datetime import datetime, timezone

import pytest

from app.normalization.event_normalizer import EventNormalizer


def test_normalizes_text_fields():
    event = {
        "event_id": "TEST-001",
        "source": "  WINDOWS  ",
        "event_type": " FAILED_LOGIN ",
        "severity": " HIGH ",
        "event_time": datetime.now(timezone.utc),
        "host_name": " WIN-01 ",
    }

    result = EventNormalizer.normalize(event)

    assert result["source"] == "windows"
    assert result["event_type"] == "failed_login"
    assert result["severity"] == "high"
    assert result["host_name"] == "WIN-01"


def test_converts_timestamp_to_utc():
    event = {
        "event_time": "2026-12-10T10:00:00+05:30"
    }

    result = EventNormalizer.normalize(event)

    assert result["event_time"].isoformat() == "2026-12-10T04:30:00+00:00"


def test_rejects_timezone_naive_timestamp():
    event = {
        "event_time": datetime(2026, 12, 10, 10, 0, 0)
    }

    with pytest.raises(ValueError, match="timezone"):
        EventNormalizer.normalize(event)


def test_rejects_invalid_raw_event():
    event = {
        "raw_event": "not a dictionary"
    }

    with pytest.raises(ValueError, match="raw_event"):
        EventNormalizer.normalize(event)


def test_preserves_original_event_fields():
    event = {
        "event_id": "TEST-002",
        "source": "manual",
        "event_type": "failed_login",
        "severity": "high",
        "event_time": datetime.now(timezone.utc),
        "raw_event": {"attempt_count": 5},
    }

    result = EventNormalizer.normalize(event)

    assert result["event_id"] == "TEST-002"
    assert result["raw_event"]["attempt_count"] == 5
