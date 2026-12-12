
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.services.hunting_service import run_hunt

router = APIRouter(prefix="/hunting", tags=["Threat Hunting"])


@router.post("/run")
def execute_hunt(db: Session = Depends(get_db)):
    return run_hunt(db)
