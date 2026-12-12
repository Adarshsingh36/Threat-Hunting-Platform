
from datetime import datetime, timedelta, timezone
from app.detection.rules import SuspiciousProcessRule, PortScanRule
from app.detection.engine import DetectionEngine

def create_failed_login(
    event_id: int,
    source_ip: str,
    host_name: str,
    event_time: datetime,
) -> dict:
    return {
        "event_id": f"TEST-{event_id}",
        "source": "windows",
        "event_type": "failed_login",
        "severity": "medium",
        "event_time": event_time,
        "host_name": host_name,
        "source_ip": source_ip,
        "username": "admin",
    }


def test_detects_brute_force_attack():
    engine = DetectionEngine()

    start_time = datetime.now(timezone.utc)

    events = [
        create_failed_login(
            i,
            "192.168.1.105",
            "WIN-TEST-01",
            start_time + timedelta(seconds=i * 30),
        )
        for i in range(5)
    ]

    alerts = engine.run(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-BF-001"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["attempt_count"] == 5
    assert alerts[0]["source_ip"] == "192.168.1.105"
    assert alerts[0]["mitre_technique"] == "T1110"


def test_ignores_insufficient_failed_logins():
    engine = DetectionEngine()

    start_time = datetime.now(timezone.utc)

    events = [
        create_failed_login(
            i,
            "192.168.1.105",
            "WIN-TEST-01",
            start_time + timedelta(seconds=i * 30),
        )
        for i in range(4)
    ]

    alerts = engine.run(events)

    assert alerts == []


def test_ignores_successful_login_events():
    engine = DetectionEngine()

    start_time = datetime.now(timezone.utc)

    events = [
        {
            "event_id": f"SUCCESS-{i}",
            "event_type": "successful_login",
            "event_time": start_time + timedelta(seconds=i * 30),
            "host_name": "WIN-TEST-01",
            "source_ip": "192.168.1.105",
        }
        for i in range(10)
    ]

    alerts = engine.run(events)

    assert alerts == []


def test_separates_different_source_ips():
    engine = DetectionEngine()

    start_time = datetime.now(timezone.utc)

    events = []

    for i in range(3):
        events.append(
            create_failed_login(
                i,
                "192.168.1.105",
                "WIN-TEST-01",
                start_time + timedelta(seconds=i * 30),
            )
        )

        events.append(
            create_failed_login(
                i + 10,
                "192.168.1.106",
                "WIN-TEST-01",
                start_time + timedelta(seconds=i * 30),
            )
        )

    alerts = engine.run(events)

    assert alerts == []



def test_detects_suspicious_process():
    rule = SuspiciousProcessRule()

    events = [{
        "event_id": "PROC-001",
        "event_type": "process_execution",
        "event_time": datetime(2026, 12, 11, 17, 0, tzinfo=timezone.utc),
        "process_name": r"C:\Windows\System32\mimikatz.exe",
        "source_ip": "192.168.1.50",
        "host_name": "WIN-TEST-01",
    }]

    alerts = rule.detect(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-PE-001"
    assert alerts[0]["mitre_technique"] == "T1059"


def test_ignores_normal_process():
    rule = SuspiciousProcessRule()

    events = [{
        "event_id": "PROC-002",
        "event_type": "process_execution",
        "event_time": datetime(2026, 12, 11, 17, 0, tzinfo=timezone.utc),
        "process_name": "notepad.exe",
        "source_ip": "192.168.1.50",
        "host_name": "WIN-TEST-01",
    }]

    assert rule.detect(events) == []


def test_detects_port_scan():
    rule = PortScanRule(threshold=10, window_minutes=2)

    events = []

    for port in range(20, 30):
        events.append({
            "event_id": f"PORT-{port}",
            "event_type": "network_connection",
            "event_time": datetime(2026, 12, 11, 17, 0, tzinfo=timezone.utc),
            "source_ip": "192.168.1.50",
            "host_name": "WIN-TEST-01",
            "raw_event": {"destination_port": port},
        })

    alerts = rule.detect(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-PS-001"
    assert alerts[0]["attempt_count"] == 10
    assert alerts[0]["mitre_technique"] == "T1046"


def test_ignores_insufficient_port_scan():
    rule = PortScanRule(threshold=10, window_minutes=2)

    events = []

    for port in range(20, 25):
        events.append({
            "event_id": f"PORT-{port}",
            "event_type": "network_connection",
            "event_time": datetime(2026, 12, 11, 17, 0, tzinfo=timezone.utc),
            "source_ip": "192.168.1.50",
            "host_name": "WIN-TEST-01",
            "raw_event": {"destination_port": port},
        })

    assert rule.detect(events) == []
