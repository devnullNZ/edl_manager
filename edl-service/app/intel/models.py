"""Database models. All tables are new and prefixed ``intel_``; no existing table is changed."""
from datetime import datetime, timezone

from sqlalchemy import (Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base, utcnow
from .validation import DEFAULT_MIN_PREFIX_V4, DEFAULT_MIN_PREFIX_V6


def aware(dt: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything stored here is UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


def _ts(**kw) -> Mapped:
    return mapped_column(DateTime(timezone=True), **kw)


class IntelSource(Base):
    __tablename__ = "intel_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    source_type: Mapped[str] = mapped_column(String(16), default="http")   # later: dnsbl, ...
    feed_url: Mapped[str] = mapped_column(Text)                           # encrypted: may carry an API key
    feed_format: Mapped[str] = mapped_column(String(8))                   # txt | csv | json
    format_config: Mapped[str] = mapped_column(Text, default="{}")        # JSON
    http_method: Mapped[str] = mapped_column(String(8), default="GET")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    refresh_interval_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    auth_type: Mapped[str] = mapped_column(String(8), default="none")      # none | basic | bearer | header
    auth_username: Mapped[str] = mapped_column(String(256), default="")
    auth_header_name: Mapped[str] = mapped_column(String(64), default="")
    auth_secret: Mapped[str] = mapped_column(Text, default="")            # encrypted
    headers: Mapped[str] = mapped_column(Text, default="")                # encrypted JSON object
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    allow_http: Mapped[bool] = mapped_column(Boolean, default=False)
    allow_private: Mapped[bool] = mapped_column(Boolean, default=False)
    connect_timeout: Mapped[float] = mapped_column(Float, default=10.0)
    read_timeout: Mapped[float] = mapped_column(Float, default=60.0)
    max_response_bytes: Mapped[int] = mapped_column(Integer, default=20 * 1024 * 1024)
    min_indicators: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_indicators: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_change_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    allow_empty: Mapped[bool] = mapped_column(Boolean, default=False)
    min_prefix_v4: Mapped[int] = mapped_column(Integer, default=DEFAULT_MIN_PREFIX_V4)
    min_prefix_v6: Mapped[int] = mapped_column(Integer, default=DEFAULT_MIN_PREFIX_V6)
    # state
    last_attempt_at: Mapped[datetime | None] = _ts(nullable=True)
    last_success_at: Mapped[datetime | None] = _ts(nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    etag: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(128), nullable=True)
    active_generation_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("intel_source_generations.id", use_alter=True, name="fk_intel_active_generation"),
        nullable=True, index=True)
    # scheduling and coordination (database lease, so correctness does not depend on one process)
    next_run_at: Mapped[datetime | None] = _ts(nullable=True, index=True)
    fetch_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = _ts(nullable=True)
    config_version: Mapped[int] = mapped_column(Integer, default=1)       # fences off results of an old config
    created_at: Mapped[datetime] = _ts(default=utcnow)
    updated_at: Mapped[datetime] = _ts(default=utcnow)


class IntelSourceRun(Base):
    __tablename__ = "intel_source_runs"
    __table_args__ = (Index("ix_intel_runs_source", "source_id", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"))
    lease_token: Mapped[str] = mapped_column(String(64), default="")
    started_at: Mapped[datetime] = _ts(default=utcnow, index=True)
    completed_at: Mapped[datetime | None] = _ts(nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="running", index=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    indicators_received: Mapped[int] = mapped_column(Integer, default=0)
    indicators_valid: Mapped[int] = mapped_column(Integer, default=0)      # unique valid
    indicators_invalid: Mapped[int] = mapped_column(Integer, default=0)
    indicators_too_broad: Mapped[int] = mapped_column(Integer, default=0)   # part of invalid
    indicators_duplicate: Mapped[int] = mapped_column(Integer, default=0)
    indicators_added: Mapped[int] = mapped_column(Integer, default=0)
    indicators_removed: Mapped[int] = mapped_column(Integer, default=0)
    generation_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)


class IntelIndicator(Base):
    __tablename__ = "intel_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    canonical_value: Mapped[str] = mapped_column(String(64), unique=True)
    address_family: Mapped[int] = mapped_column(Integer)                  # 4 | 6
    indicator_type: Mapped[str] = mapped_column(String(8))                # host | network
    sort_key: Mapped[str] = mapped_column(String(40))                     # fixed width: numeric order in SQL
    first_seen_at: Mapped[datetime] = _ts(default=utcnow)
    last_seen_at: Mapped[datetime] = _ts(default=utcnow)
    created_at: Mapped[datetime] = _ts(default=utcnow)

    __table_args__ = (Index("ix_intel_indicator_family_sort", "address_family", "sort_key"),)


class IntelSourceGeneration(Base):
    __tablename__ = "intel_source_generations"
    __table_args__ = (UniqueConstraint("source_id", "generation_number", name="uq_intel_generation"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"))
    generation_number: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = _ts(default=utcnow)
    activated_at: Mapped[datetime | None] = _ts(nullable=True)
    indicator_count: Mapped[int] = mapped_column(Integer, default=0)
    content_hash: Mapped[str] = mapped_column(String(64), default="")
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="staging")    # staging | active | superseded


class IntelSourceIndicator(Base):
    __tablename__ = "intel_source_indicators"
    __table_args__ = (
        UniqueConstraint("generation_id", "indicator_id", name="uq_intel_membership"),
        Index("ix_intel_membership_indicator", "indicator_id"),
        Index("ix_intel_membership_source", "source_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    generation_id: Mapped[int] = mapped_column(Integer,
                                               ForeignKey("intel_source_generations.id", ondelete="CASCADE"))
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"))
    indicator_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_indicators.id"))
    first_seen_at: Mapped[datetime] = _ts(default=utcnow)                 # carried across generations
    last_seen_at: Mapped[datetime] = _ts(default=utcnow)


class IntelList(Base):
    __tablename__ = "intel_lists"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    address_family: Mapped[int] = mapped_column(Integer)
    category: Mapped[str] = mapped_column(String(64), default="")
    # revision is bumped, in the same transaction, by anything that can change the list's content;
    # published_revision < revision means a rebuild is due (survives restarts and failures).
    revision: Mapped[int] = mapped_column(Integer, default=1)
    published_revision: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = _ts(default=utcnow)
    updated_at: Mapped[datetime] = _ts(default=utcnow)


class IntelListSource(Base):
    __tablename__ = "intel_list_sources"
    __table_args__ = (UniqueConstraint("list_id", "source_id", name="uq_intel_list_source"),
                      Index("ix_intel_list_source_source", "source_id"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    list_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_lists.id", ondelete="CASCADE"))
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = _ts(default=utcnow)


class IntelSnapshot(Base):
    """Published content of a list. A new row per change; the newest is served."""

    __tablename__ = "intel_snapshots"
    __table_args__ = (Index("ix_intel_snapshot_list", "list_id", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    list_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_lists.id", ondelete="CASCADE"))
    body: Mapped[str] = mapped_column(Text)
    indicator_count: Mapped[int] = mapped_column(Integer, default=0)
    content_hash: Mapped[str] = mapped_column(String(64))
    etag: Mapped[str] = mapped_column(String(64))
    generated_at: Mapped[datetime] = _ts(default=utcnow)
    retained: Mapped[bool] = mapped_column(Boolean, default=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
