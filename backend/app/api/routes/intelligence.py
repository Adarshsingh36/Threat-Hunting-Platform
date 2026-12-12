
from fastapi import APIRouter, Query, HTTPException

from app.intelligence.engine import threat_intelligence_engine
from app.core.config import settings


router = APIRouter(
    prefix="/intelligence",
    tags=["Threat Intelligence"],
)


@router.get("/ip/{ip}")
async def lookup_ip(ip: str):

    result = await threat_intelligence_engine.lookup_ip(ip)

    if result["status"] == "invalid":
        raise HTTPException(
            status_code=400,
            detail="Invalid IP address",
        )

    return result


@router.get("/status")
def intelligence_status():

    return {
        "enabled": settings.THREAT_INTEL_ENABLED,
        "providers": {
            "virustotal": bool(
                settings.VIRUSTOTAL_API_KEY.get_secret_value()
            ),
            "abuseipdb": bool(
                settings.ABUSEIPDB_API_KEY.get_secret_value()
            ),
        },
        "cache": {
            "entries": len(threat_intelligence_engine.cache),
            "max_entries": threat_intelligence_engine.max_cache_entries,
            "ttl_seconds": settings.THREAT_INTEL_CACHE_TTL,
        },
    }
