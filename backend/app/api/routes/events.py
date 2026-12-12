
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models import SecurityEvent
from app.schemas.event import SecurityEventCreate, SecurityEventResponse


router = APIRouter(prefix="/events", tags=["Events"])


@router.post(
    "",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_event(
    event: SecurityEventCreate,
    db: Session = Depends(get_db),
):
    db_event = SecurityEvent(**event.model_dump())

    try:
        db.add(db_event)
        db.commit()
        db.refresh(db_event)
        return db_event

    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An event with this event_id already exists",
        ) from exc


@router.get("", response_model=list[SecurityEventResponse])
def list_events(
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
):
    statement = (
        select(SecurityEvent)
        .order_by(SecurityEvent.event_time.desc())
        .limit(limit)
    )

    return db.scalars(statement).all()
