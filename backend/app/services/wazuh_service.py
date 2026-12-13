
from sqlalchemy.orm import Session
from sqlalchemy.dialects.postgresql import insert

from app.core.config import settings
from app.models.security_event import SecurityEvent
from app.integrations.wazuh import wazuh_client
from app.normalization.wazuh_normalizer import WazuhNormalizer


async def ingest_wazuh_events(
    db: Session,
    limit: int | None = None,
    since: str | None = None,
) -> dict:

    if limit is None:
        limit = settings.WAZUH_BATCH_SIZE

    records = await wazuh_client.fetch_alerts(
        limit=limit,
        since=since,
    )

    inserted = 0
    duplicates = 0
    failed = 0
    errors = []

    try:

        for record in records:

            try:
                event = WazuhNormalizer.normalize(
                    record
                )

            except (ValueError, TypeError, AttributeError) as exc:

                failed += 1

                errors.append({
                    "document_id": record.get("_id"),
                    "error": str(exc),
                })

                continue

            statement = (
                insert(SecurityEvent)
                .values(**event)
                .on_conflict_do_nothing(
                    index_elements=["event_id"]
                )
                .returning(SecurityEvent.id)
            )

            result = db.execute(statement)

            if result.scalar_one_or_none() is None:
                duplicates += 1
            else:
                inserted += 1

        db.commit()

    except Exception:
        db.rollback()
        raise

    return {
        "status": (
            "partial" if failed else "success"
        ),
        "source": "wazuh",
        "records_fetched": len(records),
        "events_inserted": inserted,
        "duplicates_skipped": duplicates,
        "failed": failed,
        "errors": errors[:10],
    }
