
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.ioc import (
    IOCResponse,
    IOCWatchlistUpdate,
    IOCNotesUpdate,
    RiskLevel,
)
from app.services.ioc_service import (
    get_iocs,
    get_ioc_by_id,
    update_watchlist,
    update_ioc_notes,
)

router = APIRouter(
    prefix="/iocs",
    tags=["IOC Repository"],
)


@router.get("", response_model=list[IOCResponse])
def list_iocs(
    limit: int = Query(default=100, ge=1, le=500),
    risk_level: RiskLevel | None = None,
    indicator_type: str | None = None,
    watchlisted: bool | None = None,
    search: str | None = None,
    db: Session = Depends(get_db),
):
    return get_iocs(
        db=db,
        limit=limit,
        risk_level=risk_level,
        indicator_type=indicator_type,
        watchlisted=watchlisted,
        search=search,
    )


@router.get("/{ioc_id}", response_model=IOCResponse)
def retrieve_ioc(
    ioc_id: int,
    db: Session = Depends(get_db),
):
    record = get_ioc_by_id(db, ioc_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="IOC not found",
        )

    return record


@router.patch(
    "/{ioc_id}/watchlist",
    response_model=IOCResponse,
)
def change_watchlist(
    ioc_id: int,
    payload: IOCWatchlistUpdate,
    db: Session = Depends(get_db),
):
    record = get_ioc_by_id(db, ioc_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="IOC not found",
        )

    return update_watchlist(
        db,
        record,
        payload.is_watchlisted,
    )


@router.patch(
    "/{ioc_id}/notes",
    response_model=IOCResponse,
)
def change_notes(
    ioc_id: int,
    payload: IOCNotesUpdate,
    db: Session = Depends(get_db),
):
    record = get_ioc_by_id(db, ioc_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="IOC not found",
        )

    return update_ioc_notes(
        db,
        record,
        payload.analyst_notes,
    )
