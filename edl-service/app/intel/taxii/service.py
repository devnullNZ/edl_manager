"""TAXII source management, discovery, test retrieval and status (shared by the API and admin pages)."""
import json
import re
import threading
import time
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import func, or_, select, update as sql_update
from sqlalchemy.orm import Session

from ...db import AuditLog, utcnow
from .. import fetch, sources
from ..adapters import FeedError
from ..models import (IntelSource, IntelSourceRun, IntelTaxiiObject, IntelTaxiiPending, IntelTaxiiSource,
                      IntelTaxiiValue, aware)
from ..schemas import SourceIn, _header, messages
from ..validation import ValidationPolicy
from . import SOURCE_TYPE, client, stix, sync

ServiceError = sources.ServiceError
_COLLECTION = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")


def _plain_url(url: str, allow_http: bool) -> None:
    fetch.check_url(url, allow_http)
    if "?" in url or "#" in url:
        raise ValueError("must not contain a query or fragment (use the authentication settings for keys)")


class TaxiiSourceIn(SourceIn):
    """The settings every source has, checked for TAXII."""

    source_type: Literal["taxii"] = "taxii"
    feed_format: Literal["taxii"] = "taxii"

    @model_validator(mode="after")
    def _consistent(self):
        try:
            _plain_url(self.feed_url, self.allow_http)
        except fetch.FetchError as exc:
            raise ValueError(str(exc)) from None
        if self.min_indicators is not None and self.max_indicators is not None \
                and self.min_indicators > self.max_indicators:
            raise ValueError("minimum indicator count exceeds the maximum")
        if self.auth_type == "basic" and (not self.auth_username or ":" in self.auth_username):
            raise ValueError("basic authentication needs a username (without ':')")
        if self.auth_type == "header":
            _header(self.auth_header_name)
        if self.headers is not None:
            if len(self.headers) > 20:
                raise ValueError("at most 20 custom headers")
            for name, value in self.headers.items():
                _header(name, value)
        return self


class TaxiiSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_root: str = Field("", max_length=2000)
    collection_id: str = Field("", max_length=128)
    pattern_handling: Literal["single", "or_list"] = "single"
    page_size: int = Field(1000, ge=1, le=10000)
    max_objects: int = Field(200_000, ge=1, le=2_000_000)
    full_resync_hours: int = Field(24, ge=0, le=8760)
    max_addresses_per_object: int = Field(stix.MAX_VALUES, ge=1, le=2000)
    max_addresses: int = Field(500_000, ge=1, le=5_000_000)
    max_total_bytes: int = Field(256 * 1024 * 1024, ge=1024, le=2**31 - 1)
    max_withdrawal_percent: float | None = Field(20.0, ge=0, le=100)      # null: no limit

    @field_validator("collection_id")
    @classmethod
    def _collection(cls, v):
        if v and (not _COLLECTION.fullmatch(v) or set(v) == {"."}):
            raise ValueError("not a valid collection id")
        return v


class TaxiiIn(TaxiiSettings, TaxiiSourceIn):
    """Request body for documentation: connection settings and TAXII settings together."""

    model_config = ConfigDict(extra="forbid")


_SETTINGS = tuple(TaxiiSettings.model_fields)
# changes after which stored objects no longer describe what the source would retrieve
_RESYNC = {"feed_url", "api_root", "collection_id", "pattern_handling", "max_addresses_per_object", "min_prefix_v4",
           "min_prefix_v6"}


def _settings(data: dict, allow_http: bool) -> TaxiiSettings:
    try:
        body = TaxiiSettings.model_validate(data)
        if body.api_root:
            _plain_url(body.api_root, allow_http)
    except ValidationError as exc:
        raise ServiceError(422, *messages(exc)) from None
    except (ValueError, fetch.FetchError) as exc:
        raise ServiceError(422, f"api_root: {exc}") from None
    return body


def _require_target(enabled: bool, settings: TaxiiSettings) -> None:
    if enabled and not (settings.api_root and settings.collection_id):
        raise ServiceError(422, "set the API Root and collection before enabling")


def get(db: Session, source_id: int) -> tuple[IntelSource, IntelTaxiiSource]:
    src, cfg = db.get(IntelSource, source_id), db.get(IntelTaxiiSource, source_id)
    if src is None or cfg is None or src.source_type != SOURCE_TYPE:
        raise ServiceError(404, "no such TAXII source")
    return src, cfg


def all_ids(db: Session) -> list[int]:
    return list(db.scalars(select(IntelSource.id).where(IntelSource.source_type == SOURCE_TYPE)
                           .order_by(IntelSource.name)))


def create(db: Session, data: dict) -> IntelSource:
    data = dict(data)
    part = {k: data.pop(k) for k in _SETTINGS if k in data}
    data.setdefault("enabled", False)
    data["source_type"] = data["feed_format"] = SOURCE_TYPE
    body = sources._validate(TaxiiSourceIn, data)
    settings = _settings(part, body.allow_http)
    _require_target(body.enabled, settings)
    cfg = IntelTaxiiSource(**settings.model_dump())
    return sources.create_source(db, data, model=TaxiiSourceIn, extra=cfg)


def _keep_credentials_at_home(src: IntelSource, data: dict, old_url: str, new_url: str) -> None:
    """Requests go to the API Root. If it moves to another server, every stored secret has to be given again
    or removed: none of them was entered for that server."""
    try:
        if client.origin(old_url) == client.origin(new_url):
            return
    except ValueError:
        raise ServiceError(422, "feed_url: not a valid URL") from None
    errors = []
    if src.auth_secret and data.get("auth_type", src.auth_type) != "none" and not data.get("auth_secret"):
        errors.append("auth_secret: enter it again (or set authentication to none), the API Root is on another server")
    if src.headers and data.get("headers") is None:
        errors.append("headers: enter them again (or send {}), the API Root is on another server")
    if errors:
        raise ServiceError(422, *errors)


def _not_to_the_old_server(old_url: str, new_url: str, api_root: str) -> None:
    """Secrets entered along with a new discovery server must not be sent to an API Root left on another one."""
    try:
        stays_behind = client.origin(old_url) != client.origin(new_url) != client.origin(api_root)
    except ValueError:
        raise ServiceError(422, "feed_url: not a valid URL") from None
    if stays_behind:
        raise ServiceError(422, "api_root: the discovery URL moved to another server; change or clear the API Root "
                                "before entering credentials for it")


def _locked(db: Session, source_id: int) -> tuple[IntelSource, IntelTaxiiSource]:
    """``get``, holding the source row's write lock until the transaction ends. A sync or expiry rebuild locks
    that row before it writes the TAXII row; anything that writes both must do the same or they can deadlock."""
    get(db, source_id)
    if sync._lock(db, source_id) is None:
        raise ServiceError(404, "no such TAXII source")
    src, cfg = get(db, source_id)
    db.refresh(cfg)
    return src, cfg


def delete(db: Session, source_id: int) -> str:
    """Returns the deleted source's name."""
    src, _ = _locked(db, source_id)
    name = src.name
    sources.delete_source(db, src)
    return name


def update(db: Session, source_id: int, data: dict) -> list[str]:
    src, cfg = _locked(db, source_id)
    data = dict(data)
    part = {k: data.pop(k) for k in _SETTINGS if k in data}
    data.pop("source_type", None)
    data.pop("feed_format", None)
    current = {k: getattr(cfg, k) for k in _SETTINGS}
    settings = _settings({**current, **part}, data.get("allow_http", src.allow_http))
    _require_target(data.get("enabled", src.enabled), settings)
    changed = sorted(k for k in part if getattr(settings, k) != current[k])
    server = data.get("feed_url") or sources.plaintext(src.feed_url)
    if "api_root" in changed:
        _keep_credentials_at_home(src, data, current["api_root"] or sources.plaintext(src.feed_url),
                                  settings.api_root or server)
    elif settings.api_root and (data.get("auth_secret") or data.get("headers")):
        _not_to_the_old_server(sources.plaintext(src.feed_url), server, settings.api_root)
    for key in changed:
        setattr(cfg, key, getattr(settings, key))
    # the position is reset in the same commit as the change that makes it meaningless
    moved = set(changed) & _RESYNC or server != sources.plaintext(src.feed_url) or any(
        k in data and str(data[k]) != str(getattr(src, k)) for k in ("min_prefix_v4", "min_prefix_v6"))
    if moved:
        cfg.added_after, cfg.full_requested = None, True
    if changed:
        src.config_version = IntelSource.config_version + 1        # fences off a sync in flight
        src.next_run_at = utcnow()
    others = {k for k, v in data.items() if k not in ("name", "description")
              and (k in ("auth_secret", "headers") or v != _current(db, src, k))}
    if changed or others:                                          # an acceptance belongs to these settings
        cfg.revision = IntelTaxiiSource.revision + 1
    try:
        source_changed = sources.update_source(db, src, data, model=TaxiiSourceIn)
    except ServiceError:
        db.rollback()
        raise
    db.commit()                          # commits what update_source had nothing to commit; releases the lock
    return sorted(changed + source_changed)


def _current(db: Session, src: IntelSource, key: str):
    if key == "list_ids":
        return sources.affected_lists(db, src.id)
    if key == "feed_url":
        return sources.plaintext(src.feed_url)
    return getattr(src, key, None)


def describe_changes(db: Session, source_id: int, changed: list[str]) -> str:
    """For the audit log: never a URL, header or secret."""
    src, cfg = get(db, source_id)
    shown = {*sources._AUDIT_VALUES, "collection_id", "pattern_handling", "max_objects", "max_addresses",
             "max_addresses_per_object", "max_total_bytes", "max_withdrawal_percent"}
    return "changed: " + ", ".join(
        f"{k}={getattr(cfg if k in _SETTINGS else src, k)}" if k in shown else k for k in changed)


def _last_run(db: Session, source_id: int, *where) -> IntelSourceRun | None:
    return db.scalars(select(IntelSourceRun).where(IntelSourceRun.source_id == source_id, *where)
                      .order_by(IntelSourceRun.id.desc()).limit(1)).first()


def health(db: Session, src: IntelSource, cfg: IntelTaxiiSource) -> dict:
    synced = (IntelSourceRun.status != "running", IntelSourceRun.lease_token != "")    # not expiry rebuilds
    last = _last_run(db, src.id, *synced)
    if not src.enabled:
        status = "disabled"
    elif last is None:
        status = "never run"
    elif last.status != "success":
        status = "unavailable" if last.status == "failed" else "rejected"
    else:
        status = "healthy"
    return {"status": status, "pending_withdrawal": pending_withdrawal(db, src, cfg),
            "held_full_resync": held_full_resync(db, src.id), "stale_review": stale_review(db, src, cfg),
            "last_successful_sync": aware(cfg.last_sync_at),
            "last_full_sync": aware(cfg.last_full_at), "last_error": src.last_error,
            "incremental": cfg.added_after is not None and not cfg.full_requested,
            "last_run": None if last is None else {
                "status": last.status, "at": aware(last.started_at), **json.loads(last.taxii_stats or "{}")}}


def pending_withdrawal(db: Session, src: IntelSource, cfg: IntelTaxiiSource) -> dict | None:
    """The held retrieval an operator can still accept, if there is one."""
    p = db.get(IntelTaxiiPending, src.id, populate_existing=True)
    if p is None or sync.staleness(db, src, cfg, p) is not None:
        return None
    summary = json.loads(p.summary)
    for key in ("digest", "position"):
        summary.pop(key)
    percent = round(100.0 * summary["withdrawn"] / summary["baseline"], 1) if summary["baseline"] else 0.0
    return {"run_id": p.run_id, "at": aware(p.created_at), "percent": percent, "sha256": p.withdrawn_hash,
            "accepted": p.approved, **summary}


def stale_review(db: Session, src: IntelSource, cfg: IntelTaxiiSource) -> dict | None:
    """A held retrieval that can no longer be accepted, and why."""
    p = db.get(IntelTaxiiPending, src.id, populate_existing=True)
    reason = None if p is None else sync.staleness(db, src, cfg, p)
    if reason is None:
        return None
    return {"run_id": p.run_id, "at": aware(p.created_at), "full": json.loads(p.summary)["full"],
            "reason": reason}


def held_full_resync(db: Session, source_id: int) -> dict | None:
    """A full retrieval was held and none has succeeded since, whether or not it can still be accepted."""
    p = db.get(IntelTaxiiPending, source_id, populate_existing=True)
    if p is None or not json.loads(p.summary)["full"]:
        return None
    return {"run_id": p.run_id, "at": aware(p.created_at), "why": json.loads(p.summary)["why"]}


def withdrawals(db: Session, source_id: int, run_id: int, limit: int, offset: int) -> dict:
    get(db, source_id)
    p = db.get(IntelTaxiiPending, source_id)
    if p is None or p.run_id != run_id:
        raise ServiceError(404, "no address list is kept for this run (only the latest held retrieval has one)")
    rows = json.loads(p.withdrawn)
    src, cfg = get(db, source_id)
    return {"run_id": run_id, "total": len(rows), "sha256": p.withdrawn_hash,
            "stale": sync.staleness(db, src, cfg, p),
            "results": [{"address": a, "reason": r} for a, r in rows[offset:offset + limit]]}


_AUDIT_DETAIL = 3900                                     # audit.record truncates at 4000


def _audit_acceptance(db: Session, name: str, pending: dict, addresses: list[str], actor: str,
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
    reasons = ", ".join(f"{n} {r.replace('_', ' ')}" for r, n in sorted(pending["reasons"].items()))
    rows = [("intel.taxii.accept_withdrawal",
             f"run {run}: {pending['withdrawn']} of {pending['baseline']} ({pending['percent']}%); {reasons or 'none'}; "
             f"sha256 {pending['sha256']}; addresses follow in {len(parts)} entr{'y' if len(parts) == 1 else 'ies'}")]
    rows += [("intel.taxii.accept_withdrawal_set", f"run {run} part {n}/{len(parts)}: {', '.join(part)}")
             for n, part in enumerate(parts, 1)]
    db.add_all(AuditLog(kind="admin", actor=actor[:128], action=action, target=name[:256], detail=detail, ip=ip)
               for action, detail in rows)


def accept_withdrawal(db: Session, source_id: int, run_id: int, *, actor: str, ip: str | None) -> dict:
    """Accept exactly what one held retrieval would do, and queue the run that applies it from the kept copy."""
    src, _ = get(db, source_id)
    if not src.enabled:
        raise ServiceError(409, "enable the source first")
    db.rollback()
    # This write locks the source row first, so other acceptances and a worker's claim wait for this commit.
    free = db.execute(sql_update(IntelSource).where(
        IntelSource.id == source_id, IntelSource.enabled.is_(True),
        or_(IntelSource.lease_owner.is_(None), IntelSource.lease_expires_at < utcnow()),
    ).values(fetch_requested=True).execution_options(synchronize_session=False)).rowcount
    if free != 1:
        db.rollback()
        raise ServiceError(409, "a synchronisation is running or the source was disabled; review the latest result")
    src, cfg = get(db, source_id)
    db.refresh(src)
    db.refresh(cfg)
    held = db.get(IntelTaxiiPending, source_id, populate_existing=True)
    reason = ("it is not the current held retrieval (replaced, already applied or superseded)"
              if held is None or held.run_id != run_id else sync.staleness(db, src, cfg, held))
    if reason is not None:
        name = src.name
        db.rollback()
        sync.audit_stale(db, name, run_id, reason, actor=actor, ip=ip)
        db.commit()
        raise ServiceError(409, f"run {run_id} is stale and can no longer be accepted: {reason}. Nothing was applied; "
                                "retrieve again (Full resync for a full retrieval) and review the new result")
    pending = pending_withdrawal(db, src, cfg)
    if pending is None:                  # a validity time passed since the check above
        db.rollback()
        raise ServiceError(409, f"run {run_id} is stale and can no longer be accepted; review a new retrieval")
    won = db.execute(sql_update(IntelTaxiiPending).where(
        IntelTaxiiPending.source_id == source_id, IntelTaxiiPending.run_id == run_id,
        IntelTaxiiPending.approved.is_(False),
    ).values(approved=True).execution_options(synchronize_session=False)).rowcount
    if won != 1:
        db.rollback()
        raise ServiceError(409, "that run has already been accepted")
    addresses = sorted(a for a, _ in json.loads(db.get(IntelTaxiiPending, source_id).withdrawn))
    if sync.set_hash(addresses) != pending["sha256"]:
        db.rollback()
        raise ServiceError(409, "the stored address list does not match its hash; wait for the next retrieval")
    _audit_acceptance(db, src.name, pending, addresses, actor, ip)
    db.commit()
    return pending


def serialise(db: Session, source_id: int) -> dict:
    src, cfg = get(db, source_id)
    out = sources.serialise_source(db, src)
    for key in ("feed_format", "format_config", "http_method"):
        out.pop(key)
    out.update({k: getattr(cfg, k) for k in _SETTINGS})
    out.update(authentication=("none" if src.auth_type == "none" else f"{src.auth_type} (configured)"),
               added_after=cfg.added_after, full_resync_pending=cfg.full_requested,
               objects=sync.object_counts(db, source_id, utcnow()), health=health(db, src, cfg))
    return out


def request_sync(db: Session, source_id: int, *, full: bool = False) -> IntelSource:
    src, cfg = get(db, source_id)
    if not (cfg.api_root and cfg.collection_id):
        raise ServiceError(409, "set the API Root and collection first")
    if full:
        cfg.full_requested = True
        cfg.revision = IntelTaxiiSource.revision + 1
        src.config_version = IntelSource.config_version + 1
    sources.request_fetch(db, src)
    return src


def _call(fn, *args):
    try:
        return fn(*args)
    except (fetch.FetchError, FeedError, client.TaxiiError) as exc:
        raise ServiceError(502, str(exc)) from None


def _connection(db: Session, source_id: int):
    src, cfg = get(db, source_id)
    spec = _call(sync.request_spec, src)
    settings = {k: getattr(cfg, k) for k in _SETTINGS}
    policy = ValidationPolicy(min_prefix_v4=src.min_prefix_v4, min_prefix_v6=src.min_prefix_v6)
    db.rollback()                        # no transaction open while waiting for the server
    spec.deadline_seconds = min(spec.deadline_seconds, 60)
    return spec, TaxiiSettings(**settings), policy


def test_connection(db: Session, source_id: int) -> dict:
    spec, settings, _ = _connection(db, source_id)
    if settings.api_root and settings.collection_id:
        found = _call(client.collection, spec, settings.api_root, settings.collection_id)
        return {"ok": True, "collection": found}
    return {"ok": True, "discovery": _call(client.discover, spec)}


def discover(db: Session, source_id: int) -> dict:
    """API Roots of the server and their collections. Credentials go only to the configured servers."""
    spec, settings, _ = _connection(db, source_id)
    found = _call(client.discover, spec)
    trusted = {client.origin(u) for u in (spec.url, settings.api_root) if u}
    roots = []
    for url in found["api_roots"][:20]:
        entry = {"url": url, "collections": [], "error": None}
        if client.origin(url) not in trusted:
            entry["error"] = "on another server: set it as the API Root to list its collections"
        else:
            try:
                entry["collections"] = client.collections(spec, url)
            except (fetch.FetchError, client.TaxiiError) as exc:
                entry["error"] = str(exc)
        roots.append(entry)
    return {"title": found["title"], "default": found["default"], "api_roots": roots}


def test_retrieval(db: Session, source_id: int) -> dict:
    """One small page, classified. Nothing is stored or published."""
    spec, settings, policy = _connection(db, source_id)
    if not (settings.api_root and settings.collection_id):
        raise ServiceError(409, "set the API Root and collection first")

    def first_page():
        return next(client.pages(spec, settings.api_root, settings.collection_id, added_after=None, limit=20,
                                 max_objects=10_000, budget=client.Budget(time.monotonic() + 60)))

    page = _call(first_page)
    counts, samples = Counter(), []
    for raw in page.objects[:100]:
        item = stix.read_object(raw, settings.pattern_handling, policy, settings.max_addresses_per_object)
        if isinstance(item, str):
            counts[item] += 1
            continue
        counts["revoked" if item.revoked else item.status] += 1
        samples.append({"id": item.stix_id, "status": "revoked" if item.revoked else item.status,
                        "reason": item.reason, "values": [v.value for v in item.values]})
    return {"objects": len(page.objects), "counts": dict(counts), "samples": samples[:20]}


def objects(db: Session, source_id: int, status: str | None, limit: int, offset: int) -> dict:
    get(db, source_id)
    o = IntelTaxiiObject
    q = select(o).where(o.source_id == source_id)
    if status == "revoked":
        q = q.where(o.revoked.is_(True))
    elif status:
        q = q.where(o.status == status)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = list(db.scalars(q.order_by(o.stix_id).limit(limit).offset(offset)))
    values: dict[str, list[str]] = {}
    for stix_id, value in db.execute(select(IntelTaxiiValue.stix_id, IntelTaxiiValue.value).where(
            IntelTaxiiValue.source_id == source_id, IntelTaxiiValue.stix_id.in_([r.stix_id for r in rows]))):
        values.setdefault(stix_id, []).append(value)
    return {"total": total, "objects": [{**describe(r), "values": sorted(values.get(r.stix_id, []))} for r in rows]}


def describe(row: IntelTaxiiObject) -> dict:
    return {"id": row.stix_id, "status": row.status, "reason": row.reason, "revoked": row.revoked,
            "created": aware(row.created), "modified": aware(row.modified), "valid_from": aware(row.valid_from),
            "valid_until": aware(row.valid_until), "confidence": row.confidence, "name": row.name,
            "labels": json.loads(row.labels), "external_references": json.loads(row.external_references),
            "in_collection": row.absent_since is None}
