
import asyncio
import logging

from datetime import datetime, timezone

from app.core.config import settings
from app.db.session import SessionLocal
from app.services.wazuh_service import ingest_wazuh_events
from app.services.hunting_service import run_hunt


logger = logging.getLogger("uvicorn.error")


def execute_background_hunt():
    with SessionLocal() as db:
        return run_hunt(db)


class WazuhWorker:

    def __init__(self):
        self.task = None
        self.running = False

        # Synchronization statistics
        self.last_sync = None
        self.last_result = None
        self.last_error = None
        self.total_inserted = 0
        self.total_syncs = 0

        # Automated hunting statistics
        self.last_hunt = None
        self.last_hunt_result = None
        self.last_hunt_error = None
        self.total_hunts = 0
        self.total_alerts_generated = 0

    async def run(self):

        logger.info("Wazuh background worker started")

        try:

            while self.running:

                # Phase 1: Synchronize Wazuh records
                try:

                    with SessionLocal() as db:

                        result = await ingest_wazuh_events(
                            db,
                            limit=settings.WAZUH_BATCH_SIZE,
                        )

                    self.last_sync = datetime.now(
                        timezone.utc
                    )

                    self.last_result = result
                    self.last_error = None

                    self.total_inserted += result[
                        "events_inserted"
                    ]

                    self.total_syncs += 1

                    logger.info(
                        "Wazuh sync: fetched=%s "
                        "inserted=%s duplicates=%s failed=%s",
                        result["records_fetched"],
                        result["events_inserted"],
                        result["duplicates_skipped"],
                        result["failed"],
                    )

                except asyncio.CancelledError:
                    raise

                except Exception as exc:

                    self.last_error = type(exc).__name__

                    logger.warning(
                        "Wazuh synchronization failed: %s",
                        self.last_error,
                    )

                # Phase 2: Execute automated threat hunting
                try:

                    hunt_result = await asyncio.to_thread(
                        execute_background_hunt
                    )

                    self.last_hunt = datetime.now(
                        timezone.utc
                    )

                    self.last_hunt_result = {
                        "events_analyzed": hunt_result.get(
                            "events_analyzed", 0
                        ),
                        "alerts_generated": hunt_result.get(
                            "alerts_generated", 0
                        ),
                        "alerts_skipped": hunt_result.get(
                            "alerts_skipped", 0
                        ),
                    }

                    self.last_hunt_error = None

                    self.total_hunts += 1

                    self.total_alerts_generated += (
                        hunt_result.get("alerts_generated", 0)
                    )

                    logger.info(
                        "Automated hunt: analyzed=%s "
                        "generated=%s skipped=%s",
                        self.last_hunt_result["events_analyzed"],
                        self.last_hunt_result["alerts_generated"],
                        self.last_hunt_result["alerts_skipped"],
                    )

                except asyncio.CancelledError:
                    raise

                except Exception as exc:

                    self.last_hunt_error = type(exc).__name__

                    logger.warning(
                        "Automated threat hunt failed: %s",
                        self.last_hunt_error,
                    )

                await asyncio.sleep(
                    settings.WAZUH_POLL_INTERVAL
                )

        finally:
            self.running = False

    async def start(self):

        if not settings.WAZUH_ENABLED:
            return

        if self.task and not self.task.done():
            return

        self.running = True

        self.task = asyncio.create_task(
            self.run()
        )

    async def stop(self):

        self.running = False

        if self.task:

            self.task.cancel()

            try:
                await self.task

            except asyncio.CancelledError:
                pass

            self.task = None

        logger.info("Wazuh background worker stopped")

    def get_status(self):

        return {
            "running": self.running,
            "last_sync": self.last_sync,
            "last_result": self.last_result,
            "last_error": self.last_error,
            "total_inserted": self.total_inserted,
            "total_syncs": self.total_syncs,
            "poll_interval": settings.WAZUH_POLL_INTERVAL,

            "automated_hunting": {
                "enabled": settings.WAZUH_ENABLED,
                "last_hunt": self.last_hunt,
                "last_result": self.last_hunt_result,
                "last_error": self.last_hunt_error,
                "total_hunts": self.total_hunts,
                "total_alerts_generated":
                    self.total_alerts_generated,
            },
        }


wazuh_worker = WazuhWorker()
