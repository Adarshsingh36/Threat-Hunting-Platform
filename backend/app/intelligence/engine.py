
import asyncio
import ipaddress
import time

from copy import deepcopy
from datetime import datetime, timezone

from app.core.config import settings
from app.intelligence.virustotal import VirusTotalClient
from app.intelligence.abuseipdb import AbuseIPDBClient


class ThreatIntelligenceEngine:

    def __init__(self):
        self.virustotal = VirusTotalClient()
        self.abuseipdb = AbuseIPDBClient()
        self.cache = {}
        self.max_cache_entries = 1000

    def classify_risk(self, vt: dict, abuse: dict) -> str:

        vt_success = vt.get("status") == "success"
        abuse_success = abuse.get("status") == "success"

        malicious = vt.get("malicious") if vt_success else None
        suspicious = vt.get("suspicious") if vt_success else None

        abuse_score = (
            abuse.get("abuse_confidence_score")
            if abuse_success else None
        )

        if (malicious or 0) >= 10 or (abuse_score or 0) >= 90:
            return "critical"

        if (malicious or 0) >= 5 or (abuse_score or 0) >= 70:
            return "high"

        if (
            (malicious or 0) >= 1
            or (suspicious or 0) >= 3
            or (abuse_score or 0) >= 30
        ):
            return "medium"

        if (
            vt_success
            and abuse_success
            and malicious is not None
            and suspicious is not None
            and abuse_score is not None
        ):
            return "low"

        return "unknown"

    async def lookup_ip(self, ip: str) -> dict:

        try:
            address = ipaddress.ip_address(ip.strip())

        except ValueError:
            return {
                "indicator": ip,
                "indicator_type": "ip",
                "status": "invalid",
                "risk_level": "unknown",
                "message": "Invalid IP address",
            }

        ip = str(address)

        if (
            not address.is_global
            or address.is_multicast
            or getattr(address, "ipv4_mapped", None) is not None
        ):
            return {
                "indicator": ip,
                "indicator_type": "ip",
                "status": "skipped",
                "risk_level": "unknown",
                "message": "Non-public or unsupported IP address",
            }

        if not settings.THREAT_INTEL_ENABLED:
            return {
                "indicator": ip,
                "indicator_type": "ip",
                "status": "disabled",
                "risk_level": "unknown",
            }

        # Check existing cache
        now = time.monotonic()
        cached = self.cache.get(ip)

        if cached:
            if cached["expires_at"] > now:
                result = deepcopy(cached["data"])
                result["cached"] = True
                return result

            self.cache.pop(ip, None)

        # Query both providers concurrently
        vt, abuse = await asyncio.gather(
            self.virustotal.lookup_ip(ip),
            self.abuseipdb.lookup_ip(ip),
            return_exceptions=True,
        )

        if isinstance(vt, BaseException):
            vt = {
                "provider": "VirusTotal",
                "status": "error",
            }

        if isinstance(abuse, BaseException):
            abuse = {
                "provider": "AbuseIPDB",
                "status": "error",
            }

        successful_providers = sum(
            provider.get("status") == "success"
            for provider in (vt, abuse)
        )

        if successful_providers == 2:
            lookup_status = "success"

        elif successful_providers == 1:
            lookup_status = "partial"

        else:
            lookup_status = "unavailable"

        result = {
            "indicator": ip,
            "indicator_type": "ip",
            "status": lookup_status,
            "risk_level": self.classify_risk(vt, abuse),
            "cached": False,
            "successful_providers": successful_providers,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "providers": {
                "virustotal": vt,
                "abuseipdb": abuse,
            },
        }

        # Cache only complete successful lookups
        if lookup_status == "success":

            if len(self.cache) >= self.max_cache_entries:
                oldest = next(iter(self.cache))
                self.cache.pop(oldest, None)

            self.cache[ip] = {
                "data": deepcopy(result),
                "expires_at": (
                    time.monotonic()
                    + settings.THREAT_INTEL_CACHE_TTL
                ),
            }

        return result

    def clear_cache(self):
        self.cache.clear()


# Shared engine instance
threat_intelligence_engine = ThreatIntelligenceEngine()
