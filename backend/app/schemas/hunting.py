
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.schemas.event import SecurityEventResponse


class HuntingQuery(BaseModel):

    source: str | None = Field(default=None, max_length=50)
    event_type: str | None = Field(default=None, max_length=100)

    severity: list[
        Literal["low", "medium", "high", "critical"]
    ] = Field(default_factory=list)

    host_name: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    username: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)

    keyword: str | None = Field(default=None, max_length=255)

    start_time: datetime | None = None
    end_time: datetime | None = None

    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def validate_time_range(self):

        for value in (self.start_time, self.end_time):
            if value is not None and value.utcoffset() is None:
                raise ValueError(
                    "Timestamps must include a timezone"
                )

        if self.start_time and self.end_time:
            if self.start_time > self.end_time:
                raise ValueError(
                    "start_time cannot be after end_time"
                )

        return self


class HuntingQueryResponse(BaseModel):

    message: str
    total_matches: int
    returned_events: int
    execution_time_ms: float

    limit: int
    offset: int
    has_more: bool

    events: list[SecurityEventResponse]
