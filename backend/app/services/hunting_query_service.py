
from time import perf_counter

from sqlalchemy import select, func, or_, cast, String
from sqlalchemy.orm import Session

from app.models import SecurityEvent
from app.schemas.hunting import HuntingQuery


def execute_custom_query(
    db: Session,
    query: HuntingQuery,
) -> dict:

    started_at = perf_counter()

    conditions = []

    # Exact-match filters
    exact_filters = {
        "source": query.source,
        "event_type": query.event_type,
        "source_ip": query.source_ip,
        "destination_ip": query.destination_ip,
    }

    for field, value in exact_filters.items():

        if value and value.strip():
            column = getattr(SecurityEvent, field)

            conditions.append(
                func.lower(column) == value.strip().lower()
            )

    # Partial-match filters
    partial_filters = {
        "host_name": query.host_name,
        "username": query.username,
        "process_name": query.process_name,
    }

    for field, value in partial_filters.items():

        if value and value.strip():
            column = getattr(SecurityEvent, field)

            conditions.append(
                column.icontains(
                    value.strip(),
                    autoescape=True,
                )
            )

    # Severity filter
    if query.severity:
        conditions.append(
            SecurityEvent.severity.in_(query.severity)
        )

    # Time-range filters
    if query.start_time:
        conditions.append(
            SecurityEvent.event_time >= query.start_time
        )

    if query.end_time:
        conditions.append(
            SecurityEvent.event_time <= query.end_time
        )

    # Keyword search
    if query.keyword and query.keyword.strip():

        keyword = query.keyword.strip()

        searchable_columns = [
            SecurityEvent.event_id,
            SecurityEvent.source,
            SecurityEvent.event_type,
            SecurityEvent.host_name,
            SecurityEvent.username,
            SecurityEvent.process_name,
            SecurityEvent.source_ip,
            SecurityEvent.destination_ip,
            cast(SecurityEvent.raw_event, String),
        ]

        conditions.append(
            or_(
                *[
                    column.icontains(
                        keyword,
                        autoescape=True,
                    )
                    for column in searchable_columns
                ]
            )
        )

    # Count matching records
    count_statement = (
        select(func.count(SecurityEvent.id))
        .where(*conditions)
    )

    total_matches = db.scalar(count_statement) or 0

    # Retrieve matching records
    statement = (
        select(SecurityEvent)
        .where(*conditions)
        .order_by(
            SecurityEvent.event_time.desc(),
            SecurityEvent.id.desc(),
        )
        .offset(query.offset)
        .limit(query.limit)
    )

    events = db.scalars(statement).all()

    execution_time = (
        perf_counter() - started_at
    ) * 1000

    return {
        "message": "Custom threat hunt completed.",
        "total_matches": total_matches,
        "returned_events": len(events),
        "execution_time_ms": round(execution_time, 2),
        "limit": query.limit,
        "offset": query.offset,
        "has_more": (
            query.offset + len(events) < total_matches
        ),
        "events": events,
    }
