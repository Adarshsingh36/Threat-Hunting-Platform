
import httpx
from typing import Any

from app.core.config import settings


class WazuhClient:

    def __init__(self):

        self.base_url = (
            settings.WAZUH_INDEXER_URL.rstrip("/")
        )

        self.index_pattern = (
            settings.WAZUH_INDEX_PATTERN
        )

    def create_client(self):

        if not settings.WAZUH_ENABLED:
            raise RuntimeError(
                "Wazuh integration is disabled"
            )

        return httpx.AsyncClient(
            base_url=self.base_url,
            auth=(
                settings.WAZUH_INDEXER_USERNAME,
                settings.WAZUH_INDEXER_PASSWORD
                .get_secret_value(),
            ),
            verify=settings.WAZUH_VERIFY_SSL,
            timeout=settings.WAZUH_TIMEOUT,
        )

    async def check_connection(self) -> dict:

        async with self.create_client() as client:

            response = await client.get("/")

            response.raise_for_status()

            data = response.json()

            return {
                "status": "connected",
                "node": data.get("name"),
                "cluster": data.get("cluster_name"),
                "version": data.get(
                    "version", {}
                ).get("number"),
            }

    async def fetch_alerts(
        self,
        limit: int = 100,
        since: str | None = None,
    ) -> list[dict[str, Any]]:

        limit = max(1, min(limit, 1000))

        query = {"match_all": {}}

        if since:
            query = {
                "range": {
                    "timestamp": {
                        "gte": since
                    }
                }
            }

        payload = {
            "size": limit,
            "query": query,
            "sort": [
                {
                    "timestamp": {
                        "order": "desc"
                    }
                }
            ],
        }

        async with self.create_client() as client:

            response = await client.post(
                f"/{self.index_pattern}/_search",
                json=payload,
            )

            response.raise_for_status()

            data = response.json()

            if data.get("timed_out"):
                raise RuntimeError(
                    "Wazuh search timed out"
                )

            if data.get("_shards", {}).get("failed", 0):
                raise RuntimeError(
                    "Wazuh search returned failed shards"
                )

            return data.get(
                "hits", {}
            ).get("hits", [])


wazuh_client = WazuhClient()






