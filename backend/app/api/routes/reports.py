
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.hunting import HuntingQuery

from app.services.report_service import (
    generate_summary,
    generate_detection_report,
    generate_incident_report,
    generate_hunting_report,
    export_pdf,
    export_csv,
)


router = APIRouter(
    prefix="/reports",
    tags=["Security Reports"],
)


def format_report(report, output_format, filename):

    if output_format == "pdf":
        return Response(
            content=export_pdf(report),
            media_type="application/pdf",
            headers={
                "Content-Disposition":
                    f'attachment; filename="{filename}.pdf"'
            },
        )

    if output_format == "csv":
        return Response(
            content=export_csv(report),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition":
                    f'attachment; filename="{filename}.csv"'
            },
        )

    return report


@router.get("/summary")
def security_summary(
    days: int = Query(default=7, ge=1, le=365),
    format: Literal["json", "pdf", "csv"] = "json",
    db: Session = Depends(get_db),
):

    report = generate_summary(db, days)

    return format_report(
        report,
        format,
        "security-summary",
    )


@router.get("/detections")
def detection_report(
    days: int = Query(default=7, ge=1, le=365),
    format: Literal["json", "pdf", "csv"] = "json",
    db: Session = Depends(get_db),
):

    report = generate_detection_report(db, days)

    return format_report(
        report,
        format,
        "threat-detection-report",
    )


@router.get("/incident/{alert_id}")
def incident_report(
    alert_id: str,
    format: Literal["json", "pdf", "csv"] = "json",
    db: Session = Depends(get_db),
):

    report = generate_incident_report(db, alert_id)

    if report is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found",
        )

    return format_report(
        report,
        format,
        "incident-investigation-report",
    )


@router.post("/hunting")
def hunting_report(
    query: HuntingQuery,
    format: Literal["json", "pdf", "csv"] = "json",
    db: Session = Depends(get_db),
):

    report = generate_hunting_report(db, query)

    return format_report(
        report,
        format,
        "custom-hunting-report",
    )
