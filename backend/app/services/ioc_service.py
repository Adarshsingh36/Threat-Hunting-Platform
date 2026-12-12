
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.ioc import IOC


def save_intelligence_result(
    db: Session,
    result: dict[str, Any],
) -> IOC | None:

    # Only persist successful or partially successful lookups.
    if result.get("status") not in ("success", "partial"):
        return None

    indicator = result.get("indicator")

    if not indicator:
        return None

    indicator_type = result.get("indicator_type", "ip")
    providers = result.get("providers", {})
    now = datetime.now(timezone.utc)

    checked_at = result.get("checked_at")

    if isinstance(checked_at, str):
        checked_at = datetime.fromisoformat(
            checked_at.replace("Z", "+00:00")
        )

    values = {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "risk_level": result.get("risk_level", "unknown"),
        "lookup_status": result["status"],
        "virustotal_data": providers.get("virustotal"),
        "abuseipdb_data": providers.get("abuseipdb"),
        "first_seen": now,
        "last_seen": now,
        "intelligence_checked_at": checked_at,
        "lookup_count": 1,
        "is_watchlisted": False,
    }

    statement = insert(IOC).values(**values)

    updates = {
        "last_seen": now,
        "lookup_count": IOC.lookup_count + 1,
        "updated_at": func.now(),
    }

    # Preserve previous complete intelligence when a
    # subsequent lookup only returns partial results.
    if result["status"] == "success":
        updates.update({
            "risk_level": values["risk_level"],
            "lookup_status": values["lookup_status"],
            "virustotal_data": values["virustotal_data"],
            "abuseipdb_data": values["abuseipdb_data"],
            "intelligence_checked_at": checked_at,
        })

    statement = statement.on_conflict_do_update(
        constraint="uq_ioc_indicator_type",
        set_=updates,
    ).returning(IOC)

    try:
        record = db.execute(
            statement,
            execution_options={"populate_existing": True},
        ).scalar_one()

        db.commit()
        db.refresh(record)

        return record

    except Exception:
        db.rollback()
        raise


def get_iocs(
    db: Session,
    limit: int = 100,
    risk_level: str | None = None,
    indicator_type: str | None = None,
    watchlisted: bool | None = None,
    search: str | None = None,
) -> list[IOC]:

    statement = select(IOC)

    if risk_level:
        statement = statement.where(
            IOC.risk_level == risk_level
        )

    if indicator_type:
        statement = statement.where(
            IOC.indicator_type == indicator_type
        )

    if watchlisted is not None:
        statement = statement.where(
            IOC.is_watchlisted == watchlisted
        )

    if search:
        statement = statement.where(
            IOC.indicator.icontains(
                search,
                autoescape=True,
            )
        )

    statement = statement.order_by(
        IOC.last_seen.desc()
    ).limit(limit)

    return list(db.scalars(statement).all())


def get_ioc_by_id(
    db: Session,
    ioc_id: int,
) -> IOC | None:

    return db.get(IOC, ioc_id)


def update_watchlist(
    db: Session,
    record: IOC,
    is_watchlisted: bool,
) -> IOC:

    record.is_watchlisted = is_watchlisted

    db.commit()
    db.refresh(record)

    return record


def update_ioc_notes(
    db: Session,
    record: IOC,
    analyst_notes: str,
) -> IOC:

    record.analyst_notes = analyst_notes.strip()

    db.commit()
    db.refresh(record)

    return record
