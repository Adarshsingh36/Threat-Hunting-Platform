
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.services.hunting_service import run_hunt

from app.schemas.hunting import (
    HuntingQuery,
    HuntingQueryResponse,
)

from app.services.hunting_query_service import (
    execute_custom_query,
)


router = APIRouter(
    prefix="/hunting",
    tags=["Threat Hunting"],
)


@router.post("/run")
def execute_hunt(db: Session = Depends(get_db)):
    return run_hunt(db)


@router.post(
    "/query",
    response_model=HuntingQueryResponse,
)
def custom_hunt(
    query: HuntingQuery,
    db: Session = Depends(get_db),
):
    return execute_custom_query(db, query)
