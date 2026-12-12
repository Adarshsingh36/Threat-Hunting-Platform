
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


RiskLevel = Literal[
    "low",
    "medium",
    "high",
    "critical",
    "unknown",
]


class IOCResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    indicator: str
    indicator_type: str
    risk_level: RiskLevel
    lookup_status: str

    virustotal_data: dict[str, Any] | None = None
    abuseipdb_data: dict[str, Any] | None = None

    first_seen: datetime
    last_seen: datetime
    intelligence_checked_at: datetime | None = None

    lookup_count: int
    is_watchlisted: bool
    analyst_notes: str | None = None

    created_at: datetime
    updated_at: datetime


class IOCWatchlistUpdate(BaseModel):
    is_watchlisted: bool


class IOCNotesUpdate(BaseModel):
    analyst_notes: str = Field(max_length=10000)
