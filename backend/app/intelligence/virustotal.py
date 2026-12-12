
import ipaddress

import httpx

from app.core.config import settings


class VirusTotalClient:

    BASE_URL = "https://www.virustotal.com/api/v3"

    async def lookup_ip(self, ip: str) -> dict:
        address = ipaddress.ip_address(ip)

        if not address.is_global or address.is_multicast:
            return {
                "provider": "VirusTotal",
                "status": "skipped",
                "reason": "Non-public IP address",
            }

        api_key = settings.VIRUSTOTAL_API_KEY.get_secret_value()

        if not settings.THREAT_INTEL_ENABLED or not api_key:
            return {
                "provider": "VirusTotal",
                "status": "disabled",
            }

        headers = {
            "x-apikey": api_key,
            "accept": "application/json",
        }

        try:
            async with httpx.AsyncClient(
                timeout=settings.THREAT_INTEL_TIMEOUT
            ) as client:

                response = await client.get(
                    f"{self.BASE_URL}/ip_addresses/{address}",
                    headers=headers,
                )

                if response.status_code == 429:
                    return {
                        "provider": "VirusTotal",
                        "status": "rate_limited",
                    }

                if response.status_code == 404:
                    return {
                        "provider": "VirusTotal",
                        "status": "not_found",
                    }

                response.raise_for_status()

                attributes = (
                    response.json()
                    .get("data", {})
                    .get("attributes", {})
                )

                stats = attributes.get(
                    "last_analysis_stats", {}
                )

                return {
                    "provider": "VirusTotal",
                    "status": "success",
                    "ip": str(address),
                    "malicious": stats.get("malicious"),
                    "suspicious": stats.get("suspicious"),
                    "harmless": stats.get("harmless"),
                    "undetected": stats.get("undetected"),
                    "reputation": attributes.get("reputation"),
                    "country": attributes.get("country"),
                    "asn": attributes.get("asn"),
                    "as_owner": attributes.get("as_owner"),
                    "last_analysis_date": attributes.get(
                        "last_analysis_date"
                    ),
                }

        except httpx.HTTPStatusError as exc:
            return {
                "provider": "VirusTotal",
                "status": "error",
                "http_status": exc.response.status_code,
            }

        except httpx.RequestError:
            return {
                "provider": "VirusTotal",
                "status": "connection_error",
            }
