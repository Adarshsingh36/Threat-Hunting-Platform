
import httpx

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from app.workers.wazuh_worker import wazuh_worker
from app.core.config import settings
from app.db.session import get_db
from app.models.security_event import SecurityEvent
from app.integrations.wazuh import wazuh_client
from app.services.wazuh_service import ingest_wazuh_events


router = APIRouter(
    prefix="/wazuh",
    tags=["Wazuh Integration"],
)


@router.get("/status")
async def wazuh_status(
    db: Session = Depends(get_db),
):

    total_events = db.scalar(
        select(func.count(SecurityEvent.id))
        .where(SecurityEvent.source == "wazuh")
    )

    latest_event = db.scalar(
        select(func.max(SecurityEvent.event_time))
        .where(SecurityEvent.source == "wazuh")
    )

    result = {
        "enabled": settings.WAZUH_ENABLED,
        "connected": False,
        "total_events": total_events or 0,
        "latest_event": latest_event,
        "batch_size": settings.WAZUH_BATCH_SIZE,
        "poll_interval": settings.WAZUH_POLL_INTERVAL,
    }

    if not settings.WAZUH_ENABLED:
        return result

    try:
        connection = await wazuh_client.check_connection()

        result["connected"] = True
        result["cluster"] = connection.get("cluster")
        result["node"] = connection.get("node")
        result["version"] = connection.get("version")

    except httpx.HTTPStatusError as exc:
        result["error"] = (
            f"Indexer returned HTTP "
            f"{exc.response.status_code}"
        )

    except httpx.RequestError:
        result["error"] = "Indexer unreachable"

    return result


@router.post("/sync")
async def sync_wazuh_events(
    limit: int = Query(default=500, ge=1, le=1000),
    db: Session = Depends(get_db),
):

    if not settings.WAZUH_ENABLED:
        raise HTTPException(
            status_code=503,
            detail="Wazuh integration is disabled",
        )

    try:
        return await ingest_wazuh_events(
            db,
            limit=limit,
        )

    except httpx.HTTPStatusError as exc:
        raise HTTPException(
            status_code=502,
            detail=(
                f"Wazuh returned HTTP "
                f"{exc.response.status_code}"
            ),
        ) from exc

    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=503,
            detail="Unable to connect to Wazuh indexer",
        ) from exc

    except RuntimeError as exc:
        raise HTTPException(
            status_code=502,
            detail="Wazuh synchronization failed",
        ) from exc

@router.get("/worker/status")
async def wazuh_worker_status():

    return wazuh_worker.get_status()