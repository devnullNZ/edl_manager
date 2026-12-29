"""Database models. All tables are new and prefixed ``intel_``; no existing table is changed."""
from datetime import datetime, timezone

from sqlalchemy import (Boolean, DateTime, Float, ForeignKey, Index, Integer, LargeBinary, String, Text,
                        UniqueConstraint)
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
    # DNSBL scans only (NULL for HTTP runs)
    dnsbl_candidates: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_queried: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_positive: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_negative: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_unknown: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # withdrawals against the generation published when the scan finished (withdrawal protection)
    dnsbl_baseline: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_withdrawn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_withdrawn_absent: Mapped[int | None] = mapped_column(Integer, nullable=True)     # left the feeds
    dnsbl_baseline_generation: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_config_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsbl_withdrawn_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)   # immutable, rejected runs
    dnsbl_withdrawn_values: Mapped[str | None] = mapped_column(Text, nullable=True)        # JSON, rejected runs
    dnsbl_accepted_run: Mapped[int | None] = mapped_column(Integer, nullable=True)         # the acceptance used


    # TAXII syncs and expiry rebuilds only: JSON counts
    taxii_stats: Mapped[str | None] = mapped_column(Text, nullable=True)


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


class IntelDnsblProvider(Base):
    """DNSBL settings of a source with source_type "dnsbl". The zone is kept, encrypted, in
    IntelSource.feed_url (some zones embed an account key)."""

    __tablename__ = "intel_dnsbl_providers"

    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"),
                                           primary_key=True)
    ipv4: Mapped[bool] = mapped_column(Boolean, default=True)
    ipv6: Mapped[bool] = mapped_column(Boolean, default=False)
    query_timeout: Mapped[float] = mapped_column(Float, default=5.0)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=5)
    queries_per_second: Mapped[float] = mapped_column(Float, default=10.0)
    positive_codes: Mapped[str] = mapped_column(Text, default="[]")       # JSON list of A addresses / CIDRs
    negative_codes: Mapped[str] = mapped_column(Text, default="[]")       # JSON list, usually empty
    nodata_is_negative: Mapped[bool] = mapped_column(Boolean, default=False)
    query_txt: Mapped[bool] = mapped_column(Boolean, default=False)
    positive_ttl: Mapped[int] = mapped_column(Integer, default=21600)
    negative_ttl: Mapped[int] = mapped_column(Integer, default=86400)
    error_retry: Mapped[int] = mapped_column(Integer, default=900)
    test_point_v4: Mapped[bool] = mapped_column(Boolean, default=True)    # RFC 5782 health check
    test_point_v6: Mapped[bool] = mapped_column(Boolean, default=False)
    test_codes: Mapped[str] = mapped_column(Text, default="[]")          # expected for the listed test entry
    health_check: Mapped[str] = mapped_column(String(16), default="authoritative")   # or "resolver"
    max_withdrawal_percent: Mapped[float | None] = mapped_column(Float, nullable=True)   # NULL: no limit
    approved_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    revision: Mapped[int] = mapped_column(Integer, default=1)     # any setting but name/description: voids approval


class IntelDnsblResult(Base):
    """Result cache, one row per (provider, address). ``state`` is the last CONFIRMED answer ("unknown" if
    there has never been one); a failed query sets ``last_error`` and leaves ``state`` alone."""

    __tablename__ = "intel_dnsbl_results"
    __table_args__ = (UniqueConstraint("source_id", "indicator_id", name="uq_intel_dnsbl_result"),
                      Index("ix_intel_dnsbl_result_state", "source_id", "state"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"))
    indicator_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_indicators.id"))
    state: Mapped[str] = mapped_column(String(8), default="unknown")      # positive | negative | unknown
    response_code: Mapped[str | None] = mapped_column(String(255), nullable=True)
    txt: Mapped[str | None] = mapped_column(String(512), nullable=True)
    queried_at: Mapped[datetime] = _ts(default=utcnow)                    # last attempt
    confirmed_at: Mapped[datetime | None] = _ts(nullable=True)            # last positive/negative answer
    expires_at: Mapped[datetime] = _ts(default=utcnow)
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    config_version: Mapped[int] = mapped_column(Integer, default=1)
    absent_since: Mapped[datetime | None] = _ts(nullable=True)            # no longer a candidate


class IntelTaxiiSource(Base):
    """TAXII settings and synchronisation position of a source with source_type "taxii". The server URL is
    in IntelSource.feed_url and the credentials in the usual encrypted columns."""

    __tablename__ = "intel_taxii_sources"

    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"),
                                           primary_key=True)
    api_root: Mapped[str] = mapped_column(String(2000), default="")
    collection_id: Mapped[str] = mapped_column(String(128), default="")
    pattern_handling: Mapped[str] = mapped_column(String(8), default="single")   # single | or_list
    page_size: Mapped[int] = mapped_column(Integer, default=1000)
    max_objects: Mapped[int] = mapped_column(Integer, default=200_000)
    full_resync_hours: Mapped[int] = mapped_column(Integer, default=24)          # 0: only on request
    max_addresses_per_object: Mapped[int] = mapped_column(Integer, default=100)
    max_addresses: Mapped[int] = mapped_column(Integer, default=500_000)         # per retrieval and published
    max_total_bytes: Mapped[int] = mapped_column(Integer, default=256 * 1024 * 1024)   # one whole retrieval
    max_withdrawal_percent: Mapped[float | None] = mapped_column(Float, nullable=True)   # NULL: no limit
    revision: Mapped[int] = mapped_column(Integer, default=1)     # any setting but name/description: voids approval
    # position, advanced only in the transaction that applies what was retrieved
    added_after: Mapped[str | None] = mapped_column(String(40), nullable=True)
    full_requested: Mapped[bool] = mapped_column(Boolean, default=True)
    last_sync_at: Mapped[datetime | None] = _ts(nullable=True)
    last_full_at: Mapped[datetime | None] = _ts(nullable=True)
    next_transition_at: Mapped[datetime | None] = _ts(nullable=True, index=True)  # next valid_from/valid_until


class IntelTaxiiObject(Base):
    """The newest version received of each STIX indicator object. Rows outlive revocation and expiry, so an
    old page replayed later cannot bring an indicator back."""

    __tablename__ = "intel_taxii_objects"
    __table_args__ = (UniqueConstraint("source_id", "stix_id", name="uq_intel_taxii_object"),
                      Index("ix_intel_taxii_object_until", "source_id", "valid_until"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"))
    stix_id: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(16))             # ok | unsupported | invalid
    reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created: Mapped[datetime | None] = _ts(nullable=True)
    modified: Mapped[datetime | None] = _ts(nullable=True)
    valid_from: Mapped[datetime | None] = _ts(nullable=True)
    valid_until: Mapped[datetime | None] = _ts(nullable=True)
    confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    labels: Mapped[str] = mapped_column(Text, default="[]")
    external_references: Mapped[str] = mapped_column(Text, default="[]")
    absent_since: Mapped[datetime | None] = _ts(nullable=True)  # not returned by the last full retrieval
    rules: Mapped[str] = mapped_column(String(48), default="")  # settings it was classified under


class IntelTaxiiValue(Base):
    """The addresses an object's pattern names."""

    __tablename__ = "intel_taxii_values"
    __table_args__ = (UniqueConstraint("source_id", "stix_id", "value", name="uq_intel_taxii_value"),
                      Index("ix_intel_taxii_value", "value"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"))
    stix_id: Mapped[str] = mapped_column(String(100))
    value: Mapped[str] = mapped_column(String(64))
    family: Mapped[int] = mapped_column(Integer)
    indicator_type: Mapped[str] = mapped_column(String(8))
    sort_key: Mapped[str] = mapped_column(String(40))


class IntelTaxiiPending(Base):
    """The latest held retrieval of a source, exactly as received, so that an operator can apply what was
    reviewed without fetching again. One row per source."""

    __tablename__ = "intel_taxii_pending"

    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_sources.id", ondelete="CASCADE"),
                                           primary_key=True)
    run_id: Mapped[int] = mapped_column(Integer)
    baseline_generation: Mapped[int | None] = mapped_column(Integer, nullable=True)
    config_revision: Mapped[int] = mapped_column(Integer)
    withdrawn_hash: Mapped[str] = mapped_column(String(64))
    withdrawn: Mapped[str] = mapped_column(Text)                 # JSON [[address, reason]]
    summary: Mapped[str] = mapped_column(Text)                   # JSON: counts and why it was held
    payload: Mapped[bytes] = mapped_column(LargeBinary)          # compressed JSON of the retrieval
    approved: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = _ts(default=utcnow)
