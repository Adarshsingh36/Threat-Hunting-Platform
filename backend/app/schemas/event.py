
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SecurityEventCreate(BaseModel):
    event_id: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=50)
    event_type: str = Field(min_length=1, max_length=100)

    severity: Literal["low", "medium", "high", "critical"] = "low"

    event_time: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    host_name: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    username: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)

    raw_event: dict[str, Any] | None = None

    @field_validator("event_time")
    @classmethod
    def ensure_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("event_time must include a timezone")
        return value


class SecurityEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    source: str
    event_type: str
    severity: str
    event_time: datetime
    host_name: str | None
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    process_name: str | None
    raw_event: dict[str, Any] | None
    created_at: datetime
