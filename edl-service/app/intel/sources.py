"""Create / change / delete sources and lists (shared by the API and the admin pages)."""
import json
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from pydantic import ValidationError
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import settings_store
from ..config import get_bootstrap
from ..db import utcnow
from .generations import affected_lists, mark_dirty
from .models import (IntelDnsblProvider, IntelDnsblResult, IntelList, IntelListSource, IntelSource,
                     IntelSourceGeneration, IntelSourceIndicator, IntelSourceRun, IntelSnapshot, IntelTaxiiObject,
                     IntelTaxiiPending, IntelTaxiiSource, IntelTaxiiValue, aware)
from .publication import latest_snapshot
from .schemas import ListIn, ListPatch, SourceIn, messages

# fields copied 1:1 between SourceIn and IntelSource
_PLAIN = ("name", "description", "source_type", "feed_format", "http_method", "enabled", "refresh_interval_seconds",
          "auth_type", "auth_username", "auth_header_name", "verify_tls", "allow_http", "allow_private",
          "connect_timeout", "read_timeout", "max_response_bytes", "min_indicators", "max_indicators",
          "max_change_percent", "min_prefix_v4", "min_prefix_v6", "allow_empty")
# safety settings: their new values are written to the audit log
_AUDIT_VALUES = ("min_indicators", "max_indicators", "max_change_percent", "min_prefix_v4", "min_prefix_v6",
                 "allow_empty", "allow_http", "allow_private", "verify_tls")
_COSMETIC = {"name", "description", "enabled"}


class ServiceError(Exception):
    def __init__(self, status: int, *errors: str):
        super().__init__("; ".join(errors))
        self.status, self.errors = status, list(errors)


def plaintext(stored: str) -> str:
    """"" when empty or undecryptable."""
    return (settings_store.decrypt(stored)[0] or "") if stored else ""


def redact_url(url: str) -> str:
    """Query values are often API keys: never show them."""
    parts = urlsplit(url)
    if not parts.query:
        return url
    query = "&".join(f"{k}=***" for k, _ in parse_qsl(parts.query, keep_blank_values=True)) or "***"
    return urlunsplit(parts._replace(query=query))


def _origin(url: str):
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port


def describe_changes(src: IntelSource, changed: list[str]) -> str:
    return "changed: " + ", ".join(f"{k}={getattr(src, k)}" if k in _AUDIT_VALUES else k for k in changed)


def source_lists(db: Session, source_id: int) -> list[dict]:
    return [{"id": i, "name": n} for i, n in db.execute(
        select(IntelList.id, IntelList.name).join(IntelListSource, IntelListSource.list_id == IntelList.id)
        .where(IntelListSource.source_id == source_id).order_by(IntelList.name))]


def serialise_source(db: Session, src: IntelSource) -> dict:
    out = {k: getattr(src, k) for k in _PLAIN}
    headers = json.loads(plaintext(src.headers) or "{}")
    active = db.get(IntelSourceGeneration, src.active_generation_id) if src.active_generation_id else None
    running = src.lease_owner is not None and aware(src.lease_expires_at) > utcnow()
    out.update(
        change_protection="disabled" if src.max_change_percent is None else "enabled",
        id=src.id, feed_url=redact_url(plaintext(src.feed_url)), format_config=json.loads(src.format_config or "{}"),
        auth_secret_configured=bool(src.auth_secret), header_names=sorted(headers), lists=source_lists(db, src.id),
        last_attempt_at=aware(src.last_attempt_at), last_success_at=aware(src.last_success_at),
        last_status=src.last_status, last_error=src.last_error, last_http_status=src.last_http_status,
        next_run_at=aware(src.next_run_at), running=running,
        fetch_requested=src.fetch_requested, active_generation_id=src.active_generation_id,
        indicator_count=active.indicator_count if active else None,
        created_at=aware(src.created_at), updated_at=aware(src.updated_at))
    return out


def _validate(model, data):
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise ServiceError(422, *messages(exc)) from None


def _check_ids(db: Session, model, ids: list[int], what: str) -> list[int]:
    ids = sorted(set(ids))
    found = set(db.scalars(select(model.id).where(model.id.in_(ids)))) if ids else set()
    if missing := [i for i in ids if i not in found]:
        raise ServiceError(422, f"no such {what}: {', '.join(map(str, missing))}")
    return ids


def _commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise ServiceError(409, "that name is already in use") from None


def _apply(src: IntelSource, body: SourceIn) -> None:
    for key in _PLAIN:
        setattr(src, key, getattr(body, key))
    src.format_config = json.dumps(body.format_config, sort_keys=True)
    if body.auth_type == "none":
        src.auth_secret = ""
    elif body.auth_secret:
        src.auth_secret = settings_store.encrypt(body.auth_secret)
    if body.headers is not None:
        src.headers = settings_store.encrypt(json.dumps(body.headers)) if body.headers else ""


def create_source(db: Session, data: dict, *, model=SourceIn, extra=None) -> IntelSource:
    """``extra`` is a per-type settings row, saved with the source."""
    body = _validate(model, data)
    if body.auth_type != "none" and not body.auth_secret:
        raise ServiceError(422, "auth_secret: required for this authentication type")
    list_ids = _check_ids(db, IntelList, body.list_ids, "list")
    src = IntelSource(feed_url=settings_store.encrypt(body.feed_url), auth_secret="", headers="", next_run_at=utcnow())
    _apply(src, body)
    db.add(src)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ServiceError(409, "that name is already in use") from None
    if extra is not None:
        extra.source_id = src.id
        db.add(extra)
    db.add_all(IntelListSource(list_id=i, source_id=src.id) for i in list_ids)
    mark_dirty(db, list_ids)
    _commit(db)
    return src


def update_source(db: Session, src: IntelSource, data: dict, *, model=SourceIn) -> list[str]:
    """Partial update. Returns the names of the fields that changed."""
    current = {k: getattr(src, k) for k in _PLAIN}
    old_url = plaintext(src.feed_url)
    old_lists = affected_lists(db, src.id)
    current.update(feed_url=old_url, format_config=json.loads(src.format_config or "{}"), list_ids=old_lists)
    data = dict(data)
    if data.get("feed_url") == redact_url(old_url):
        del data["feed_url"]          # the masked form came back unchanged
    if data.get("auth_secret") == "":
        del data["auth_secret"]
    body = _validate(model, {**current, **data})
    moved = _origin(body.feed_url) != _origin(old_url)
    if body.auth_type != "none" and not body.auth_secret:
        if not src.auth_secret or body.auth_type != src.auth_type or moved:
            raise ServiceError(422, "auth_secret: enter it again (new authentication type or feed server)")
    if moved and src.headers and body.headers is None:
        raise ServiceError(422, "headers: enter them again (or send {}) because the feed server changed")
    changed = sorted(k for k in data if k in ("auth_secret", "headers") or current.get(k) != getattr(body, k))
    if "list_ids" in data and sorted(set(body.list_ids)) == old_lists:
        changed = [k for k in changed if k != "list_ids"]
    if not changed:
        return []
    list_ids = _check_ids(db, IntelList, body.list_ids, "list")
    toggled = "enabled" in changed
    _apply(src, body)
    if "feed_url" in changed:
        src.feed_url = settings_store.encrypt(body.feed_url)
    src.updated_at = utcnow()
    if set(changed) - _COSMETIC - {"list_ids"}:
        # a different request or different rules: refetch in full, and fence off a run already in flight
        src.config_version = IntelSource.config_version + 1
        src.etag = src.last_modified = None
        src.next_run_at = utcnow()
    elif toggled and body.enabled:
        src.next_run_at = utcnow()
    if "list_ids" in changed:
        db.execute(delete(IntelListSource).where(IntelListSource.source_id == src.id,
                                                 IntelListSource.list_id.not_in(list_ids)))
        db.add_all(IntelListSource(list_id=i, source_id=src.id) for i in list_ids if i not in old_lists)
    if toggled or "list_ids" in changed:
        mark_dirty(db, set(old_lists) | set(list_ids))
    _commit(db)
    db.refresh(src)
    return changed


def delete_source(db: Session, src: IntelSource) -> None:
    """Removes the source, its generations and its run history; affected lists are recalculated."""
    now = utcnow()
    if src.lease_owner is not None and aware(src.lease_expires_at) > now:
        raise ServiceError(409, "the source is being refreshed; try again when the run has finished")
    mark_dirty(db, affected_lists(db, src.id))
    db.execute(update(IntelSource).where(IntelSource.id == src.id).values(active_generation_id=None))
    for model in (IntelTaxiiPending, IntelTaxiiValue, IntelTaxiiObject, IntelTaxiiSource, IntelDnsblResult, IntelDnsblProvider,
                  IntelSourceIndicator, IntelSourceGeneration,
                  IntelSourceRun, IntelListSource):
        db.execute(delete(model).where(model.source_id == src.id))
    db.execute(delete(IntelSource).where(IntelSource.id == src.id))
    db.commit()


def request_fetch(db: Session, src: IntelSource) -> None:
    src.fetch_requested = True
    db.commit()


# ---------------------------------------------------------------- lists
def serialise_list(db: Session, lst: IntelList) -> dict:
    snap = latest_snapshot(db, lst.id)
    sources = [{"id": i, "name": n, "enabled": e} for i, n, e in db.execute(
        select(IntelSource.id, IntelSource.name, IntelSource.enabled)
        .join(IntelListSource, IntelListSource.source_id == IntelSource.id)
        .where(IntelListSource.list_id == lst.id).order_by(IntelSource.name))]
    capacity = get_bootstrap().intel_firewall_ip_capacity
    return {"exceeds_firewall_capacity": bool(snap and snap.indicator_count > capacity),
            "published_empty": bool(snap and snap.indicator_count == 0),
            "id": lst.id, "name": lst.name, "description": lst.description, "category": lst.category,
            "address_family": f"ipv{lst.address_family}", "enabled": lst.enabled, "url": f"/edl/ip/{lst.name}",
            "indicator_count": snap.indicator_count if snap else None,
            "published_at": aware(snap.generated_at) if snap else None,
            "etag": snap.etag if snap else None, "content_hash": snap.content_hash if snap else None,
            "retained": bool(snap and snap.retained),
            "note": snap.note if snap and snap.retained else None, "rebuild_pending": lst.published_revision < lst.revision,
            "last_error": lst.last_error, "sources": sources}


def create_list(db: Session, data: dict) -> IntelList:
    body = _validate(ListIn, data)
    if db.scalar(select(IntelList.id).where(func.lower(IntelList.name) == body.name.lower())) is not None:
        raise ServiceError(409, "that name is already in use")
    source_ids = _check_ids(db, IntelSource, body.source_ids, "source")
    lst = IntelList(name=body.name, description=body.description, category=body.category, enabled=body.enabled,
                    address_family=4 if body.address_family == "ipv4" else 6)
    db.add(lst)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ServiceError(409, "that name is already in use") from None
    db.add_all(IntelListSource(list_id=lst.id, source_id=i) for i in source_ids)
    _commit(db)
    return lst


def update_list(db: Session, lst: IntelList, data: dict) -> list[str]:
    body = _validate(ListPatch, data)
    changed: list[str] = []
    dirty = False
    for key in ("description", "category", "enabled"):
        value = getattr(body, key)
        if value is not None and value != getattr(lst, key):
            setattr(lst, key, value)
            changed.append(key)
            dirty |= key == "enabled"
    if body.source_ids is not None:
        wanted = _check_ids(db, IntelSource, body.source_ids, "source")
        have = sorted(db.scalars(select(IntelListSource.source_id).where(IntelListSource.list_id == lst.id)))
        if wanted != have:
            db.execute(delete(IntelListSource).where(IntelListSource.list_id == lst.id,
                                                     IntelListSource.source_id.not_in(wanted)))
            db.add_all(IntelListSource(list_id=lst.id, source_id=i) for i in wanted if i not in have)
            changed.append("source_ids")
            dirty = True
    if changed:
        lst.updated_at = utcnow()
        if dirty:
            db.flush()
            mark_dirty(db, [lst.id])
        db.commit()
        db.refresh(lst)
    return changed
