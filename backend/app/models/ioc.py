
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    String,
    Integer,
    Boolean,
    DateTime,
    JSON,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class IOC(Base):
    __tablename__ = "iocs"

    __table_args__ = (
        UniqueConstraint(
            "indicator",
            "indicator_type",
            name="uq_ioc_indicator_type",
        ),
    )

    id: Mapped[int] = mapped_column(
        BigInteger,
        primary_key=True,
        autoincrement=True,
    )

    indicator: Mapped[str] = mapped_column(
        String(2048),
        nullable=False,
        index=True,
    )

    indicator_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        index=True,
        default="ip",
    )

    risk_level: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="unknown",
        index=True,
    )

    lookup_status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="unknown",
    )

    virustotal_data: Mapped[dict[str, Any] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    abuseipdb_data: Mapped[dict[str, Any] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    intelligence_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    lookup_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )

    is_watchlisted: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        index=True,
    )

    analyst_notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
