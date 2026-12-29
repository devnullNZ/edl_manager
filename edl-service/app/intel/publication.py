"""IntelSnapshot publication. A list is rebuilt when its revision is ahead of the published one. A failed
rebuild changes nothing that is served and is retried."""
import hashlib
import logging
import threading

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session, defer, sessionmaker

from ..config import get_bootstrap, get_settings
from ..db import utcnow
from .aggregation import build_body
from .models import IntelList, IntelListSource, IntelSnapshot, IntelSource

log = logging.getLogger("edl.intel")
_lock = threading.Lock()                       # one build at a time: bounds memory
_cache: dict[int, tuple[tuple[int, str], bytes]] = {}   # list id -> ((snapshot id, hash), body)


def latest_snapshot(db: Session, list_id: int) -> IntelSnapshot | None:
    """Newest snapshot without its body loaded."""
    return db.scalars(select(IntelSnapshot).where(IntelSnapshot.list_id == list_id)
                      .order_by(IntelSnapshot.id.desc()).limit(1).options(defer(IntelSnapshot.body))).first()


def _has_data(db: Session, list_id: int) -> bool:
    return db.scalar(select(IntelSource.id).join(IntelListSource, IntelListSource.source_id == IntelSource.id)
                     .where(IntelListSource.list_id == list_id,
                            IntelSource.active_generation_id.is_not(None)).limit(1)) is not None


def _publish(db: Session, list_id: int) -> bool:
    lst = db.get(IntelList, list_id)
    if lst is None or not lst.enabled or lst.published_revision >= lst.revision:
        return False
    revision = lst.revision
    body, count = build_body(db, lst)
    digest = hashlib.sha256(body.encode()).hexdigest()
    # the row lock taken here orders concurrent publishers; an older build can never overwrite a newer one
    won = db.execute(update(IntelList).where(IntelList.id == list_id, IntelList.published_revision < revision)
                     .values(published_revision=revision, last_error=None)).rowcount
    if won != 1:
        db.rollback()
        return False
    last = latest_snapshot(db, list_id)
    changed = False
    if last is None and not _has_data(db, list_id):
        pass    # never had data: publish nothing (the feed answers 503) rather than an empty list
    elif count == 0 and last is not None and last.indicator_count > 0 \
            and get_settings().edl_empty_behaviour == "keep-previous":
        last.retained = True
        last.note = "Retained: nothing is eligible now (empty-list behaviour: keep-previous)."
    elif last is None or last.content_hash != digest:
        db.add(IntelSnapshot(list_id=list_id, body=body, indicator_count=count, content_hash=digest,
                             etag=digest[:32], generated_at=utcnow()))
        db.flush()
        keep = list(db.scalars(select(IntelSnapshot.id).where(IntelSnapshot.list_id == list_id)
                               .order_by(IntelSnapshot.id.desc()).limit(get_bootstrap().intel_snapshot_retention)))
        db.execute(delete(IntelSnapshot).where(IntelSnapshot.list_id == list_id, IntelSnapshot.id.not_in(keep)))
        changed = True
        if count > get_bootstrap().intel_firewall_ip_capacity:
            log.warning("intelligence list %s has %s entries, above the firewall capacity of %s; published in "
                        "full, a firewall ignores the excess", lst.name, count,
                        get_bootstrap().intel_firewall_ip_capacity)
    elif last.retained:
        last.retained, last.note = False, None
    db.commit()
    return changed


def publish_list(factory: sessionmaker, list_id: int) -> bool:
    """Rebuild one list if due. Returns whether the published content changed. Never raises."""
    with _lock, factory() as db:
        try:
            return _publish(db, list_id)
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            log.exception("could not rebuild intelligence list %s; the previous snapshot is still served", list_id)
            try:
                db.execute(update(IntelList).where(IntelList.id == list_id).values(
                    last_error=f"last rebuild failed ({type(exc).__name__}); previous content still served"))
                db.commit()
            except Exception:  # noqa: BLE001
                db.rollback()
            return False


def publish_dirty(factory: sessionmaker) -> int:
    with factory() as db:
        due = list(db.scalars(select(IntelList.id).where(IntelList.enabled.is_(True),
                                                         IntelList.published_revision < IntelList.revision)
                              .order_by(IntelList.id)))
    return sum(publish_list(factory, list_id) for list_id in due)


def snapshot_bytes(db: Session, meta: IntelSnapshot) -> bytes:
    key = (meta.id, meta.content_hash)
    hit = _cache.get(meta.list_id)
    if hit is None or hit[0] != key:
        body = db.scalar(select(IntelSnapshot.body).where(IntelSnapshot.id == meta.id))
        hit = _cache[meta.list_id] = (key, body.encode())
    return hit[1]
