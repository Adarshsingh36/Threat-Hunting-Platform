
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models import Alert
from app.schemas.alert import (
    AlertCreate,
    AlertNotesUpdate,
    AlertResponse,
    AlertStatusUpdate,
)


router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.post(
    "",
    response_model=AlertResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_alert(
    alert: AlertCreate,
    db: Session = Depends(get_db),
):
    if alert.last_seen < alert.first_seen:
        raise HTTPException(
            status_code=422,
            detail="last_seen cannot be earlier than first_seen",
        )

    db_alert = Alert(**alert.model_dump())

    try:
        db.add(db_alert)
        db.commit()
        db.refresh(db_alert)
        return db_alert

    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Alert could not be created due to a database conflict",
        ) from exc


@router.get("", response_model=list[AlertResponse])
def list_alerts(
    limit: int = Query(default=50, ge=1, le=500),
    alert_status: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    statement = select(Alert)

    if alert_status:
        statement = statement.where(Alert.status == alert_status)

    if severity:
        statement = statement.where(Alert.severity == severity)

    statement = (
        statement
        .order_by(Alert.created_at.desc())
        .limit(limit)
    )

    return db.scalars(statement).all()


@router.patch(
    "/{alert_id}/status",
    response_model=AlertResponse,
)
def update_alert_status(
    alert_id: str,
    update: AlertStatusUpdate,
    db: Session = Depends(get_db),
):
    statement = select(Alert).where(Alert.alert_id == alert_id)
    alert = db.scalar(statement)

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found",
        )

    alert.status = update.status

    db.commit()
    db.refresh(alert)

    return alert


@router.patch(
    "/{alert_id}/notes",
    response_model=AlertResponse,
)
def update_alert_notes(
    alert_id: str,
    update: AlertNotesUpdate,
    db: Session = Depends(get_db),
):
    statement = select(Alert).where(Alert.alert_id == alert_id)
    alert = db.scalar(statement)

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found",
        )

    alert.analyst_notes = update.analyst_notes.strip()
    alert.notes_updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(alert)

    return alert
