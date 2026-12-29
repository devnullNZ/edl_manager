"""Provider management, status figures, withdrawal acceptance and the manual test query (shared by the API
and admin pages)."""
import json
import re
import threading
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import func, or_, select
from sqlalchemy import update as sql_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ... import settings_store
from ...db import AuditLog, utcnow
from .. import sources
from ..generations import affected_lists, mark_dirty
from ..models import (IntelDnsblProvider, IntelDnsblResult, IntelIndicator, IntelList, IntelListSource, IntelSource,
                      IntelSourceGeneration, IntelSourceRun, aware)
from ..schemas import NAME, messages
from . import SOURCE_TYPE, query, scan

ServiceError = sources.ServiceError


class ProviderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=NAME)
    description: str = Field("", max_length=1000)
    zone: str = Field(max_length=250)
    enabled: bool = False                       # enabling starts sending candidate addresses to the provider
    ipv4: bool = True
    ipv6: bool = False
    refresh_interval_seconds: int = Field(3600, ge=60, le=30 * 86400)
    query_timeout: float = Field(5.0, ge=0.5, le=30)
    max_concurrency: int = Field(5, ge=1, le=64)
    queries_per_second: float = Field(10.0, ge=0.1, le=10000)
    positive_codes: list[str] = Field(min_length=1, max_length=100)
    negative_codes: list[str] = Field(default_factory=list, max_length=100)
    nodata_is_negative: bool = False
    query_txt: bool = False
    positive_ttl: int = Field(21600, ge=60, le=30 * 86400)
    negative_ttl: int = Field(86400, ge=60, le=30 * 86400)
    error_retry: int = Field(900, ge=60, le=30 * 86400)
    test_point_v4: bool = True
    test_point_v6: bool = False
    test_codes: list[str] = Field(default_factory=list, max_length=100)     # empty: the positive codes
    health_check: Literal["authoritative", "resolver"] = "authoritative"
    max_withdrawal_percent: float | None = Field(20.0, ge=0, le=100)        # null: no limit
    list_ids: list[int] = Field(default_factory=list, max_length=1000)

    @field_validator("zone")
    @classmethod
    def _zone(cls, v):
        return query.check_zone(v)

    @model_validator(mode="after")
    def _consistent(self):
        positive, negative = query.parse_codes(self.positive_codes), query.parse_codes(self.negative_codes)
        test = query.parse_codes(self.test_codes)
        if any(p.overlaps(n) for p in positive + test for n in negative):
            raise ValueError("a response code cannot be both positive and negative")
        if not (self.ipv4 or self.ipv6):
            raise ValueError("enable IPv4, IPv6 or both")
        return self


_CONFIG = ("ipv4", "ipv6", "query_timeout", "max_concurrency", "queries_per_second", "nodata_is_negative",
           "query_txt", "positive_ttl", "negative_ttl", "error_retry", "test_point_v4", "test_point_v6", "health_check",
           "max_withdrawal_percent")
_SOURCE = ("name", "description", "enabled", "refresh_interval_seconds")
# changes that alter what a cached answer means: every address is asked again
_REQUERY = {"zone", "positive_codes", "negative_codes", "nodata_is_negative", "query_txt", "ipv4", "ipv6",
            "positive_ttl", "negative_ttl"}


def mask_zone(zone: str) -> str:
    """Account keys appear as a long label in front of some zones."""
    return ".".join("***" if re.fullmatch(r"[a-z0-9]{16,}", label) else label for label in zone.split("."))


def get(db: Session, source_id: int) -> tuple[IntelSource, IntelDnsblProvider]:
    src, cfg = db.get(IntelSource, source_id), db.get(IntelDnsblProvider, source_id)
    if src is None or cfg is None or src.source_type != SOURCE_TYPE:
        raise ServiceError(404, "no such DNSBL provider")
    return src, cfg


def all_ids(db: Session) -> list[int]:
    return list(db.scalars(select(IntelSource.id).where(IntelSource.source_type == SOURCE_TYPE)
                           .order_by(IntelSource.name)))


def _values(db: Session, src: IntelSource, cfg: IntelDnsblProvider) -> dict:
    return {**{k: getattr(src, k) for k in _SOURCE}, **{k: getattr(cfg, k) for k in _CONFIG},
            "zone": sources.plaintext(src.feed_url), "positive_codes": json.loads(cfg.positive_codes),
            "negative_codes": json.loads(cfg.negative_codes), "test_codes": json.loads(cfg.test_codes),
            "list_ids": affected_lists(db, src.id)}


def _validate(data: dict) -> ProviderIn:
    try:
        return ProviderIn.model_validate(data)
    except ValidationError as exc:
        raise ServiceError(422, *messages(exc)) from None


def _apply(src: IntelSource, cfg: IntelDnsblProvider, body: ProviderIn) -> None:
    for key in _SOURCE:
        setattr(src, key, getattr(body, key))
    for key in _CONFIG:
        setattr(cfg, key, getattr(body, key))
    cfg.positive_codes, cfg.negative_codes = json.dumps(body.positive_codes), json.dumps(body.negative_codes)
    cfg.test_codes = json.dumps(body.test_codes)


def create(db: Session, data: dict) -> IntelSource:
    body = _validate(data)
    list_ids = sources._check_ids(db, IntelList, body.list_ids, "list")
    src = IntelSource(source_type=SOURCE_TYPE, feed_format=SOURCE_TYPE, feed_url=settings_store.encrypt(body.zone),
                      auth_secret="", headers="", next_run_at=utcnow())
    cfg = IntelDnsblProvider()
    _apply(src, cfg, body)
    db.add(src)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ServiceError(409, "that name is already in use") from None
    cfg.source_id = src.id
    db.add(cfg)
    db.add_all(IntelListSource(list_id=i, source_id=src.id) for i in list_ids)
    mark_dirty(db, list_ids)
    sources._commit(db)
    return src


def update(db: Session, source_id: int, data: dict) -> list[str]:
    src, cfg = get(db, source_id)
    current = _values(db, src, cfg)
    data = dict(data)
    if data.get("zone") == mask_zone(current["zone"]):
        del data["zone"]                       # the masked form came back unchanged
    body = _validate({**current, **data})
    new = body.model_dump()
    new["list_ids"] = sorted(set(body.list_ids))
    changed = sorted(k for k in data if current[k] != new[k])
    if not changed:
        return []
    old_lists = current["list_ids"]
    list_ids = sources._check_ids(db, IntelList, body.list_ids, "list")
    _apply(src, cfg, body)
    if "zone" in changed:
        src.feed_url = settings_store.encrypt(body.zone)
    src.updated_at = utcnow()
    if set(changed) - {"name", "description"}:             # an acceptance belongs to the settings it was made under
        cfg.revision = IntelDnsblProvider.revision + 1
        cfg.approved_run_id = None
    if set(changed) - {"name", "description", "enabled", "list_ids", "refresh_interval_seconds"}:
        if set(changed) & _REQUERY:
            src.config_version = IntelSource.config_version + 1     # also discards a scan in flight
        src.next_run_at = utcnow()
    elif "enabled" in changed and body.enabled:
        src.next_run_at = utcnow()
    if "list_ids" in changed:
        for row in db.scalars(select(IntelListSource).where(IntelListSource.source_id == src.id)):
            if row.list_id not in list_ids:
                db.delete(row)
        db.add_all(IntelListSource(list_id=i, source_id=src.id) for i in list_ids if i not in old_lists)
    if "enabled" in changed or "list_ids" in changed:
        mark_dirty(db, set(old_lists) | set(list_ids))
    sources._commit(db)
    db.refresh(src)
    return changed


def describe_changes(db: Session, source_id: int, changed: list[str]) -> str:
    """For the audit log. The zone value is never written."""
    src, cfg = get(db, source_id)
    values = _values(db, src, cfg)
    return "changed: " + ", ".join(k if k in ("zone", "description", "name") else f"{k}={values[k]}"
                                   for k in changed)


def cache_stats(db: Session, source_id: int) -> dict:
    now = utcnow()
    r = IntelDnsblResult
    count = lambda *w: db.scalar(select(func.count()).select_from(r).where(r.source_id == source_id, *w))  # noqa: E731
    present = r.absent_since.is_(None)
    return {"entries": count(), "positive": count(present, r.state == query.POSITIVE),
            "negative": count(present, r.state == query.NEGATIVE), "unknown": count(present, r.state == query.UNKNOWN),
            "with_errors": count(present, r.last_error.is_not(None)), "expired": count(present, r.expires_at <= now),
            "not_candidates": count(r.absent_since.is_not(None))}


def cache_entries(db: Session, source_id: int, state: str | None, errors_only: bool, limit: int, offset: int) -> dict:
    r = IntelDnsblResult
    q = select(r, IntelIndicator.canonical_value).join(IntelIndicator, IntelIndicator.id == r.indicator_id) \
        .where(r.source_id == source_id)
    if state:
        q = q.where(r.state == state)
    if errors_only:
        q = q.where(r.last_error.is_not(None))
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.execute(q.order_by(r.queried_at.desc(), r.id).limit(limit).offset(offset)).all()
    return {"total": total, "results": [
        {"address": value, "state": x.state, "response_code": x.response_code, "txt": x.txt,
         "queried_at": aware(x.queried_at), "confirmed_at": aware(x.confirmed_at), "expires_at": aware(x.expires_at),
         "last_error": x.last_error, "candidate": x.absent_since is None} for x, value in rows]}


def warnings(cfg: IntelDnsblProvider) -> list[str]:
    return [f"IPv{family} addresses are queried but there is no IPv{family} health check"
            for family, queried, checked in ((4, cfg.ipv4, cfg.test_point_v4), (6, cfg.ipv6, cfg.test_point_v6))
            if queried and not checked]


def pending_withdrawal(db: Session, src: IntelSource) -> dict | None:
    """The rejected scan an operator can still accept, if there is one."""
    cfg = db.get(IntelDnsblProvider, src.id)
    run = db.scalars(select(IntelSourceRun).where(IntelSourceRun.source_id == src.id,
                                                  IntelSourceRun.dnsbl_withdrawn_values.is_not(None))
                     .order_by(IntelSourceRun.id.desc()).limit(1)).first()
    if run is None or run.status != "rejected" or run.dnsbl_baseline_generation != src.active_generation_id \
            or run.dnsbl_config_revision != cfg.revision:
        return None
    if db.scalar(select(IntelSourceRun.id).where(IntelSourceRun.source_id == src.id, IntelSourceRun.id > run.id,
                                                 IntelSourceRun.status == "success").limit(1)):
        return None
    return {"run_id": run.id, "at": aware(run.started_at), "withdrawn": run.dnsbl_withdrawn,
            "baseline": run.dnsbl_baseline, "percent": round(100.0 * run.dnsbl_withdrawn / run.dnsbl_baseline, 1),
            "not_listed": run.dnsbl_withdrawn - run.dnsbl_withdrawn_absent,
            "left_feeds": run.dnsbl_withdrawn_absent, "accepted": cfg.approved_run_id == run.id}


def withdrawals(db: Session, source_id: int, run_id: int, limit: int, offset: int) -> dict:
    get(db, source_id)
    run = db.get(IntelSourceRun, run_id)
    if run is None or run.source_id != source_id:
        raise ServiceError(404, "no such run")
    if not run.dnsbl_withdrawn_values:
        raise ServiceError(404, "no address list is kept for this run (only the latest rejected scan has one)")
    rows = [{"address": v, "reason": reason} for reason, values in json.loads(run.dnsbl_withdrawn_values).items()
            for v in values]
    return {"run_id": run_id, "total": len(rows), "results": rows[offset:offset + limit]}


_AUDIT_DETAIL = 3900                                     # audit.record truncates at 4000


def _audit_acceptance(db: Session, name: str, pending: dict, digest: str, addresses: list[str], actor: str,
                      ip: str | None) -> None:
    """In the acceptance's own transaction, and whether or not general audit logging is on: the addresses in
    as many entries as they need."""
    parts: list[list[str]] = [[]]
    size = 0
    for address in addresses:
        if size + len(address) + 2 > _AUDIT_DETAIL and parts[-1]:
            parts.append([])
            size = 0
        parts[-1].append(address)
        size += len(address) + 2
    run = pending["run_id"]
    rows = [("intel.dnsbl.accept_withdrawal",
             f"run {run}: {pending['withdrawn']} of {pending['baseline']} ({pending['percent']}%), "
             f"{pending['not_listed']} not listed, {pending['left_feeds']} left the feeds; sha256 {digest}; "
             f"addresses follow in {len(parts)} entr{'y' if len(parts) == 1 else 'ies'}")]
    rows += [("intel.dnsbl.accept_withdrawal_set", f"run {run} part {n}/{len(parts)}: {', '.join(part)}")
             for n, part in enumerate(parts, 1)]
    db.add_all(AuditLog(kind="admin", actor=actor[:128], action=action, target=name[:256], detail=detail, ip=ip)
               for action, detail in rows)


def accept_withdrawal(db: Session, source_id: int, run_id: int, *, actor: str, ip: str | None) -> dict:
    """Accept exactly what one rejected scan would have removed, and queue the run that applies it."""
    src, cfg = get(db, source_id)
    if not src.enabled:
        raise ServiceError(409, "enable the provider first")
    db.rollback()
    # This write locks the source row first, so other acceptances and a worker's claim wait for this commit.
    free = db.execute(sql_update(IntelSource).where(
        IntelSource.id == source_id, IntelSource.enabled.is_(True),
        or_(IntelSource.lease_owner.is_(None), IntelSource.lease_expires_at < utcnow()),
    ).values(fetch_requested=True).execution_options(synchronize_session=False)).rowcount
    if free != 1:
        db.rollback()
        raise ServiceError(409, "a scan is running or the provider was disabled; review the latest result")
    src, cfg = get(db, source_id)
    db.refresh(src)
    db.refresh(cfg)
    pending = pending_withdrawal(db, src)
    if pending is None or pending["run_id"] != run_id:
        db.rollback()
        raise ServiceError(409, "that run can no longer be accepted; review the latest rejected scan")
    won = db.execute(sql_update(IntelDnsblProvider).where(
        IntelDnsblProvider.source_id == source_id, IntelDnsblProvider.revision == cfg.revision,
        or_(IntelDnsblProvider.approved_run_id.is_(None), IntelDnsblProvider.approved_run_id != run_id),
    ).values(approved_run_id=run_id).execution_options(synchronize_session=False)).rowcount
    if won != 1:
        db.rollback()
        raise ServiceError(409, "that run has already been accepted")
    run = db.get(IntelSourceRun, run_id)
    addresses = sorted(v for values in json.loads(run.dnsbl_withdrawn_values).values() for v in values)
    if scan.set_hash(addresses) != run.dnsbl_withdrawn_hash:
        db.rollback()
        raise ServiceError(409, "the stored address list does not match its hash; wait for the next scan")
    _audit_acceptance(db, src.name, pending, run.dnsbl_withdrawn_hash, addresses, actor, ip)
    db.commit()
    return pending


def health(db: Session, src: IntelSource) -> dict:
    runs = list(db.scalars(select(IntelSourceRun).where(IntelSourceRun.source_id == src.id,
                                                        IntelSourceRun.status != "running")
                           .order_by(IntelSourceRun.id.desc()).limit(50)))
    last = runs[0] if runs else None
    if not src.enabled:
        status = "disabled"
    elif last is None:
        status = "never run"
    elif last.status != "success":
        status = "unavailable" if last.status == "failed" else "rejected"
    else:
        status = "degraded" if last.dnsbl_unknown else "healthy"
    r = IntelDnsblResult
    last_query = db.scalar(select(func.max(r.confirmed_at)).where(r.source_id == src.id))
    return {"status": status, "warnings": warnings(db.get(IntelDnsblProvider, src.id)),
            "pending_withdrawal": pending_withdrawal(db, src), "last_successful_query": aware(last_query),
            "last_refresh": aware(last.completed_at) if last else None,
            "last_successful_refresh": aware(src.last_success_at), "last_error": src.last_error,
            "last_run": {k: getattr(last, "dnsbl_" + k) for k in
                         ("candidates", "queried", "positive", "negative", "unknown")} if last else None,
            "recent_failures": [{"at": aware(x.started_at), "status": x.status, "error": x.error_message}
                                for x in runs if x.status != "success"][:10]}


def serialise(db: Session, source_id: int) -> dict:
    src, cfg = get(db, source_id)
    values = _values(db, src, cfg)
    active = db.get(IntelSourceGeneration, src.active_generation_id) if src.active_generation_id else None
    values.pop("list_ids")
    values.update(
        id=src.id, zone=mask_zone(values["zone"]), lists=sources.source_lists(db, src.id),
        running=src.lease_owner is not None and aware(src.lease_expires_at) > utcnow(),
        refresh_requested=src.fetch_requested, next_run_at=aware(src.next_run_at),
        indicator_count=active.indicator_count if active else None, cache=cache_stats(db, src.id),
        health=health(db, src), created_at=aware(src.created_at), updated_at=aware(src.updated_at))
    return values


def request_scan(db: Session, source_id: int) -> IntelSource:
    src, _ = get(db, source_id)
    if not src.enabled:
        raise ServiceError(409, "enable the provider first: a scan sends it every candidate address")
    sources.request_fetch(db, src)
    return src


def test_query(db: Session, source_id: int, address: str) -> dict:
    """One live query. Nothing is cached and no membership changes."""
    src, _ = get(db, source_id)
    address = address.strip()
    allowed = {*query.TEST_LISTED.values(), *query.TEST_UNLISTED.values()}
    if address not in allowed and not query.public_host(address):
        raise ServiceError(422, "enter one public IP address (or an RFC 5782 test address such as 127.0.0.2)")
    try:
        provider = scan.load_provider(db, src)
    except scan.Unavailable as exc:
        raise ServiceError(409, str(exc)) from None
    db.rollback()                                   # no transaction open while waiting for DNS
    limiter, stop = query.limiter_for(source_id, provider.rate), threading.Event()
    result = query.lookup(scan.resolver_for(provider), address, provider.zone, provider.rules,
                          want_txt=provider.want_txt, throttle=lambda: limiter.wait(stop))
    return {"address": address, "state": result.state, "response_code": result.code, "txt": result.txt,
            "error": result.error}
