
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.models import SecurityEvent, Alert
from app.normalization.event_normalizer import EventNormalizer
from app.detection.engine import DetectionEngine
from fastapi.encoders import jsonable_encoder
from app.models.ioc import IOC

def run_hunt(db: Session) -> dict:
    # 1. Fetch stored security events
    statement = select(SecurityEvent).order_by(
        SecurityEvent.event_time.asc()
    )
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(87001)")
        )
    stored_events = db.scalars(statement).all()

    if not stored_events:
        return {
            "message": "No security events available for hunting.",
            "events_analyzed": 0,
            "alerts_generated": 0,
            "alerts": [],
        }

    # 2. Normalize events
    normalized_events = [
        EventNormalizer.normalize({
            "event_id": event.event_id,
            "source": event.source,
            "event_type": event.event_type,
            "severity": event.severity,
            "event_time": event.event_time,
            "host_name": event.host_name,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "username": event.username,
            "process_name": event.process_name,
            "raw_event": event.raw_event,
        })
        for event in stored_events
    ]

    # 3. Fetch eligible IOC indicators
    ioc_statement = select(IOC).where(
        IOC.indicator_type == "ip",
        (
            IOC.risk_level.in_(["high", "critical"])
            | IOC.is_watchlisted.is_(True)
        ),
    )

    stored_iocs = db.scalars(ioc_statement).all()

    indicators = [
        {
            "id": record.id,
            "indicator": record.indicator,
            "indicator_type": record.indicator_type,
            "risk_level": record.risk_level,
            "is_watchlisted": record.is_watchlisted,
        }
        for record in stored_iocs
    ]

    # Run all four detection rules
    engine = DetectionEngine(indicators=indicators)
    detected_alerts = engine.run(normalized_events)

    # 4. Save generated alerts
    
    # 4. Save generated alerts with duplicate suppression
    saved_alerts = []
    skipped_alerts = 0

    for detected in detected_alerts:
        existing_statement = select(Alert).where(
            Alert.rule_id == detected["rule_id"],
            Alert.source_ip == detected.get("source_ip"),
            Alert.host_name == detected.get("host_name"),
            Alert.first_seen == detected["first_seen"],
        )

        existing_alert = db.scalars(existing_statement).first()

        if existing_alert:
            skipped_alerts += 1
            continue

        alert = Alert(
            rule_id=detected["rule_id"],
            rule_name=detected["rule_name"],
            description=detected["description"],
            severity=detected["severity"],
            status="new",
            source_ip=detected.get("source_ip"),
            host_name=detected.get("host_name"),
            attempt_count=detected.get("attempt_count"),
            first_seen=detected["first_seen"],
            last_seen=detected["last_seen"],
            mitre_technique=detected.get("mitre_technique"),
            evidence=jsonable_encoder(detected.get("evidence")),
        )

        db.add(alert)
        db.flush()
        saved_alerts.append(alert)

    db.commit()

    for alert in saved_alerts:
        db.refresh(alert)

    return {
        "message": "Threat hunt completed.",
        "events_analyzed": len(normalized_events),
        "alerts_generated": len(saved_alerts),
        "alerts_skipped": skipped_alerts,
        "alerts": [
            {
                "alert_id": alert.alert_id,
                "rule_name": alert.rule_name,
                "severity": alert.severity,
                "source_ip": alert.source_ip,
                "host_name": alert.host_name,
                "status": alert.status,
            }
            for alert in saved_alerts
        ],
    }
