
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["new", "acknowledged", "investigating", "closed"]


class AlertCreate(BaseModel):
    rule_id: str = Field(min_length=1, max_length=50)
    rule_name: str = Field(min_length=1, max_length=150)
    description: str = Field(min_length=1, max_length=500)

    severity: AlertSeverity
    status: AlertStatus = "new"

    source_ip: str | None = Field(default=None, max_length=45)
    host_name: str | None = Field(default=None, max_length=255)
    attempt_count: int | None = Field(default=None, ge=0)

    first_seen: datetime
    last_seen: datetime

    mitre_technique: str | None = Field(default=None, max_length=30)
    evidence: list[dict[str, Any]] | None = None


class AlertStatusUpdate(BaseModel):
    status: AlertStatus


class AlertNotesUpdate(BaseModel):
    analyst_notes: str = Field(max_length=10000)


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: str
    rule_id: str
    rule_name: str
    description: str
    severity: str
    status: str
    source_ip: str | None
    host_name: str | None
    attempt_count: int | None
    first_seen: datetime
    last_seen: datetime
    mitre_technique: str | None
    evidence: list[dict[str, Any]] | None
    analyst_notes: str | None = None
    notes_updated_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
