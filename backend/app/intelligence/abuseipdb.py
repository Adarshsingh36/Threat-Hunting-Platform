
import ipaddress

import httpx

from app.core.config import settings


class AbuseIPDBClient:

    BASE_URL = "https://api.abuseipdb.com/api/v2"

    async def lookup_ip(self, ip: str) -> dict:
        address = ipaddress.ip_address(ip)

        if not address.is_global or address.is_multicast:
            return {
                "provider": "AbuseIPDB",
                "status": "skipped",
                "reason": "Non-public IP address",
            }

        api_key = settings.ABUSEIPDB_API_KEY.get_secret_value()

        if not settings.THREAT_INTEL_ENABLED or not api_key:
            return {
                "provider": "AbuseIPDB",
                "status": "disabled",
            }

        headers = {
            "Key": api_key,
            "Accept": "application/json",
        }

        params = {
            "ipAddress": str(address),
            "maxAgeInDays": 90,
        }

        try:
            async with httpx.AsyncClient(
                timeout=settings.THREAT_INTEL_TIMEOUT
            ) as client:

                response = await client.get(
                    f"{self.BASE_URL}/check",
                    headers=headers,
                    params=params,
                )

                if response.status_code == 429:
                    return {
                        "provider": "AbuseIPDB",
                        "status": "rate_limited",
                    }

                response.raise_for_status()

                data = response.json().get("data", {})

                return {
                    "provider": "AbuseIPDB",
                    "status": "success",
                    "ip": str(address),
                    "abuse_confidence_score": data.get(
                        "abuseConfidenceScore"
                    ),
                    "total_reports": data.get("totalReports"),
                    "country": data.get("countryCode"),
                    "isp": data.get("isp"),
                    "domain": data.get("domain"),
                    "usage_type": data.get("usageType"),
                    "is_tor": data.get("isTor"),
                    "is_whitelisted": data.get("isWhitelisted"),
                    "last_reported_at": data.get("lastReportedAt"),
                }

        except httpx.HTTPStatusError as exc:
            return {
                "provider": "AbuseIPDB",
                "status": "error",
                "http_status": exc.response.status_code,
            }

        except httpx.RequestError:
            return {
                "provider": "AbuseIPDB",
                "status": "connection_error",
            }
