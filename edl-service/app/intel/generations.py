"""The life of one source refresh: claim -> fetch -> parse -> check -> stage -> activate.

The active generation is changed only by the single short transaction in ``_activate``. It is fenced by the
lease token and the configuration version, so a run that was superseded (lease expired and taken over, or
source edited meanwhile) cannot activate. Every other outcome leaves the previous generation in place."""
import json
import logging
import random
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from .. import settings_store
from ..config import get_bootstrap
from ..db import utcnow
from . import fetch as fetching
from .adapters import FeedError, adapter_for
from .models import (IntelIndicator, IntelList, IntelListSource, IntelSource, IntelSourceGeneration,
                     IntelSourceIndicator, IntelSourceRun, aware)
from .staging import Candidate, Superseded, read_candidate, stage
from .validation import ValidationPolicy

log = logging.getLogger("edl.intel")


class Rejected(Exception):
    """Retrieved, but failed validation or a safety threshold."""


def _lease() -> timedelta:
    return timedelta(seconds=get_bootstrap().intel_lease_seconds)


@contextmanager
def heartbeat(factory, source_id: int, token: str, give_up_after: float | None = None):
    """Keep the lease alive while this process is working on the source, so the lease can be short and a
    dead worker is noticed quickly. Renewal stops after the longest a run can reasonably take, so a hung
    (but living) worker cannot hold a source for ever."""
    done = threading.Event()
    b = get_bootstrap()
    give_up = time.monotonic() + (give_up_after or b.intel_fetch_deadline_seconds + 900)

    def beat() -> None:
        while not done.wait(b.intel_lease_seconds / 4):
            if time.monotonic() > give_up:
                return
            try:
                renew(factory, source_id, token)
            except Exception:  # noqa: BLE001 - try again at the next beat
                log.warning("source %s: could not renew the lease", source_id)

    thread = threading.Thread(target=beat, name=f"intel-lease-{source_id}", daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join(timeout=5)


def renew(factory, source_id: int, token: str) -> bool:
    with factory() as db:
        n = db.execute(update(IntelSource).where(IntelSource.id == source_id, IntelSource.lease_owner == token)
                       .values(lease_expires_at=utcnow() + _lease())).rowcount
        db.commit()
    return n == 1


def claim(db: Session, source_id: int) -> str | None:
    """Take the source's lease. None if another worker holds it."""
    now, token = utcnow(), uuid.uuid4().hex
    won = db.execute(update(IntelSource).where(
        IntelSource.id == source_id,
        or_(IntelSource.lease_owner.is_(None), IntelSource.lease_expires_at < now),
    ).values(lease_owner=token, lease_expires_at=now + _lease(),
             fetch_requested=False, last_attempt_at=now)).rowcount
    db.commit()
    return token if won == 1 else None


def next_run_time(interval: int, now: datetime) -> datetime:
    return now + timedelta(seconds=interval * (1 + random.uniform(0, get_bootstrap().intel_schedule_jitter)))


def _request_headers(src: IntelSource) -> dict[str, str]:
    def plain(stored: str) -> str:
        if not stored:
            return ""
        value, _ = settings_store.decrypt(stored)
        if value is None:
            raise FeedError("a stored credential cannot be decrypted with ENCRYPTION_KEY; re-enter it")
        return value

    headers: dict[str, str] = json.loads(plain(src.headers) or "{}")
    secret = plain(src.auth_secret)
    if src.auth_type == "basic":
        import base64
        headers["Authorization"] = "Basic " + base64.b64encode(f"{src.auth_username}:{secret}".encode()).decode()
    elif src.auth_type == "bearer":
        headers["Authorization"] = f"Bearer {secret}"
    elif src.auth_type == "header":
        headers[src.auth_header_name] = secret
    return headers


def _fetch_spec(src: IntelSource) -> fetching.FetchSpec:
    url, _ = settings_store.decrypt(src.feed_url)
    if url is None:
        raise FeedError("the stored feed URL cannot be decrypted with ENCRYPTION_KEY; re-enter it")
    conditional = src.active_generation_id is not None
    b = get_bootstrap()
    return fetching.FetchSpec(
        url=url, headers=_request_headers(src), verify_tls=src.verify_tls, allow_http=src.allow_http,
        allow_private=src.allow_private, connect_timeout=src.connect_timeout, read_timeout=src.read_timeout,
        max_bytes=src.max_response_bytes, deadline_seconds=b.intel_fetch_deadline_seconds,
        max_redirects=b.intel_max_redirects, etag=src.etag if conditional else None,
        last_modified=src.last_modified if conditional else None)


def _check_thresholds(src: IntelSource, c: Candidate, previous: dict, previous_count: int | None,
                      added: int, removed: int) -> None:
    count = len(c.indicators)
    if src.max_indicators is not None and count > src.max_indicators:
        raise Rejected(f"more than the maximum of {src.max_indicators} indicators")
    has_content = bool(c.received or c.empty_values)
    empty_permitted = count == 0 and not has_content and src.allow_empty
    # "permit empty feeds" means a feed with nothing in it, never one with records that yield no indicator
    if count == 0 and not empty_permitted:
        why = (f"no acceptable indicators ({c.invalid} invalid, of which {c.too_broad} too broad; "
               f"{c.empty_values} records without a value)")
        if previous_count:
            hint = "" if has_content else " (permit empty feeds on the source to accept this)"
            raise Rejected(f"empty feed: {why}; the previous generation has {previous_count} indicators{hint}")
        raise Rejected(why)
    if src.min_indicators is not None and count < src.min_indicators and not empty_permitted:
        raise Rejected(f"{count} indicators is below the minimum of {src.min_indicators}")
    if src.max_change_percent is not None and previous_count and not empty_permitted:
        percent = 100.0 * (added + removed) / previous_count
        if percent > src.max_change_percent:
            raise Rejected(f"change of {percent:.1f}% (+{added} -{removed} against {previous_count}) exceeds "
                           f"the limit of {src.max_change_percent:g}%")


def affected_lists(db: Session, source_id: int) -> list[int]:
    return sorted(db.scalars(select(IntelListSource.list_id).where(IntelListSource.source_id == source_id)))


def mark_dirty(db: Session, list_ids) -> None:
    """Call inside the transaction that changes what a list contains. Sorted: consistent lock order."""
    for list_id in sorted(set(list_ids)):
        db.execute(update(IntelList).where(IntelList.id == list_id)
                   .values(revision=IntelList.revision + 1))


def _finish(db: Session, run_id: int, source_id: int, token: str, status: str, started: float, *,
            error: str | None = None, **stats) -> None:
    """Record a run that did NOT activate a generation (also used for 304)."""
    now = utcnow()
    db.execute(update(IntelSourceRun).where(IntelSourceRun.id == run_id).values(
        status=status, completed_at=now, error_message=error, duration_ms=int((time.monotonic() - started) * 1000),
        **stats))
    src = db.get(IntelSource, source_id, populate_existing=True)
    if src is not None and src.lease_owner == token:
        src.last_status, src.last_error = status, error
        src.last_http_status = stats.get("http_status")
        if status == "not_modified":
            src.last_success_at = now
    db.commit()


def run_source(factory: sessionmaker, source_id: int, token: str, stop: threading.Event | None = None) -> str:
    """Refresh one claimed source. Returns the run status. Never raises."""
    with heartbeat(factory, source_id, token):
        return _run(factory, source_id, token, stop)


def _run(factory: sessionmaker, source_id: int, token: str, stop: threading.Event | None) -> str:
    started = time.monotonic()
    run_id = None
    generation_id = None
    stats: dict = {}
    try:
        with factory() as db:
            src = db.get(IntelSource, source_id)
            if src is None or src.lease_owner != token:
                return "skipped"
            run = IntelSourceRun(source_id=source_id, lease_token=token)
            db.add(run)
            db.commit()
            run_id, config_version = run.id, src.config_version
        # no session is open while downloading and parsing
        spec = _fetch_spec(src)
        result = fetching.fetch(spec, stop)
        stats["http_status"] = result.status
        stats["response_size"] = result.size
        if result.not_modified:
            if not (spec.etag or spec.last_modified):
                raise FeedError("HTTP 304 to an unconditional request")
            with factory() as db:
                _finish(db, run_id, source_id, token, "not_modified", started, **stats)
            return "not_modified"
        with result.body:
            candidate = read_candidate(
                adapter_for(src.feed_format, json.loads(src.format_config or "{}")), result.body,
                src.max_indicators, ValidationPolicy(min_prefix_v4=src.min_prefix_v4,
                                                     min_prefix_v6=src.min_prefix_v6))
        stats.update(indicators_received=candidate.received, indicators_valid=len(candidate.indicators),
                     indicators_invalid=candidate.invalid, indicators_duplicate=candidate.duplicate,
                     indicators_too_broad=candidate.too_broad)

        with factory() as db:
            previous: dict[str, datetime] = {}
            previous_count = None
            if src.active_generation_id is not None:
                previous = {v: aware(seen) for v, seen in db.execute(
                    select(IntelIndicator.canonical_value, IntelSourceIndicator.first_seen_at)
                    .join(IntelSourceIndicator, IntelSourceIndicator.indicator_id == IntelIndicator.id)
                    .where(IntelSourceIndicator.generation_id == src.active_generation_id)
                    .execution_options(yield_per=10000))}
                previous_count = len(previous)
            added = sum(1 for v in candidate.indicators if v not in previous)
            removed = sum(1 for v in previous if v not in candidate.indicators)
            stats.update(indicators_added=added, indicators_removed=removed)
            _check_thresholds(src, candidate, previous, previous_count, added, removed)

            number = 1 + (db.scalar(select(func.max(IntelSourceGeneration.generation_number))
                                    .where(IntelSourceGeneration.source_id == source_id)) or 0)
            generation = IntelSourceGeneration(source_id=source_id, generation_number=number, run_id=run_id,
                                               indicator_count=len(candidate.indicators),
                                               content_hash=candidate.content_hash())
            db.add(generation)
            db.commit()
            generation_id = generation.id
            stage(db, source_id=source_id, generation_id=generation_id, candidate=candidate,
                  first_seen=previous, now=utcnow())
            _activate(db, source_id=source_id, token=token, config_version=config_version,
                      generation_id=generation_id, run_id=run_id, result=result, started=started,
                      stats=stats, changed=previous_count is None or bool(added or removed))
        _safely(prune, factory, source_id)
        log.info("source %s: activated generation %s (+%s -%s)", source_id, number, added, removed)
        return "success"
    except Exception as exc:  # noqa: BLE001 - one source must never take down the worker
        if isinstance(exc, Rejected):
            status, message = "rejected", str(exc)
        elif isinstance(exc, (fetching.FetchError, FeedError)):
            status, message = "failed", str(exc)
            if isinstance(exc, fetching.FetchError):
                stats["http_status"], stats["response_size"] = exc.status, exc.size
        elif isinstance(exc, Superseded):
            status, message = "failed", "discarded: the source was edited or the run lost its lease"
        else:
            status, message = "failed", f"internal error ({type(exc).__name__}); see the application log"
            # type and location only: exception text could contain request data
            log.error("source %s: %s during refresh", source_id, type(exc).__name__)
        log.warning("source %s: run %s: %s", source_id, status, message)
        if run_id is not None:
            _safely(_abandon, factory, run_id, source_id, token, status, started, generation_id, message, stats)
        return status
    finally:
        _safely(release, factory, source_id, token)


def _safely(fn, *args) -> None:
    try:
        fn(*args)
    except Exception:  # noqa: BLE001
        log.exception("intel housekeeping step %s failed", fn.__name__)


def _abandon(factory, run_id, source_id, token, status, started, generation_id, message, stats) -> None:
    with factory() as db:
        if generation_id is not None:
            _drop_generations(db, [generation_id], only_staging=True)
        _finish(db, run_id, source_id, token, status, started, error=message, **stats)


def _activate(db: Session, *, source_id, token, config_version, generation_id, run_id, result, started,
              stats, changed: bool) -> None:
    now = utcnow()
    previous_id = db.scalar(select(IntelSource.active_generation_id).where(IntelSource.id == source_id))
    won = db.execute(update(IntelSource).where(
        IntelSource.id == source_id, IntelSource.lease_owner == token, IntelSource.config_version == config_version,
    ).values(active_generation_id=generation_id, last_success_at=now, last_status="success", last_error=None,
             last_http_status=result.status, etag=result.etag, last_modified=result.last_modified)).rowcount
    won_generation = db.execute(update(IntelSourceGeneration).where(
        IntelSourceGeneration.id == generation_id, IntelSourceGeneration.run_id == run_id,
        IntelSourceGeneration.status == "staging").values(status="active", activated_at=now)).rowcount
    if won != 1 or won_generation != 1:
        db.rollback()
        raise Superseded()
    if previous_id is not None:
        db.execute(update(IntelSourceGeneration).where(IntelSourceGeneration.id == previous_id)
                   .values(status="superseded"))
    db.execute(update(IntelSourceRun).where(IntelSourceRun.id == run_id).values(
        status="success", completed_at=now, generation_id=generation_id,
        duration_ms=int((time.monotonic() - started) * 1000), **stats))
    if changed:
        mark_dirty(db, affected_lists(db, source_id))
    db.commit()


def release(factory, source_id: int, token: str) -> None:
    with factory() as db:
        src = db.get(IntelSource, source_id)
        if src is None or src.lease_owner != token:
            return
        db.execute(update(IntelSource).where(IntelSource.id == source_id, IntelSource.lease_owner == token).values(
            lease_owner=None, lease_expires_at=None,
            next_run_at=next_run_time(src.refresh_interval_seconds, utcnow())))
        db.commit()


def _drop_generations(db: Session, ids: list[int], *, only_staging: bool = False) -> None:
    """Delete generations and their memberships. The active one is never touched."""
    q = select(IntelSourceGeneration.id).where(
        IntelSourceGeneration.id.in_(ids),
        IntelSourceGeneration.id.not_in(select(IntelSource.active_generation_id)
                                        .where(IntelSource.active_generation_id.is_not(None))))
    if only_staging:
        q = q.where(IntelSourceGeneration.status == "staging")
    doomed = list(db.scalars(q))
    if doomed:
        db.execute(delete(IntelSourceIndicator).where(IntelSourceIndicator.generation_id.in_(doomed)))
        db.execute(delete(IntelSourceGeneration).where(IntelSourceGeneration.id.in_(doomed)))
    db.commit()


def prune(factory, source_id: int) -> None:
    """Keep the newest N activated generations (the active one included) and recent run history."""
    b = get_bootstrap()
    with factory() as db:
        ids = list(db.scalars(select(IntelSourceGeneration.id).where(
            IntelSourceGeneration.source_id == source_id, IntelSourceGeneration.status != "staging")
            .order_by(IntelSourceGeneration.generation_number.desc())))
        _drop_generations(db, ids[b.intel_generation_retention:])
        db.execute(delete(IntelSourceRun).where(
            IntelSourceRun.source_id == source_id, IntelSourceRun.status != "running",
            IntelSourceRun.started_at < utcnow() - timedelta(days=b.intel_run_retention_days)))
        db.commit()


def recover_interrupted(factory) -> int:
    """Fail runs whose worker is gone (restart or crash) and discard their staged data."""
    now, recovered = utcnow(), 0
    with factory() as db:
        rows = db.execute(select(IntelSourceRun, IntelSource).join(IntelSource, IntelSource.id == IntelSourceRun.source_id)
                          .where(IntelSourceRun.status == "running")).all()
        for run, src in rows:
            if src.lease_owner == run.lease_token:
                # take the lease away atomically: from here the old worker can no longer activate. A
                # heartbeat that renewed it meanwhile makes this match nothing, and the run is left alone.
                taken = db.execute(update(IntelSource).where(
                    IntelSource.id == src.id, IntelSource.lease_owner == run.lease_token,
                    IntelSource.lease_expires_at < now).values(lease_owner=None, lease_expires_at=None)
                    .execution_options(synchronize_session=False)).rowcount
                if taken != 1:
                    db.rollback()
                    continue
            staged = list(db.scalars(select(IntelSourceGeneration.id).where(
                IntelSourceGeneration.run_id == run.id, IntelSourceGeneration.status == "staging")))
            run.status, run.completed_at = "failed", now
            run.error_message = "interrupted (application restart or crash); nothing was activated"
            src.last_status, src.last_error = "failed", run.error_message
            db.commit()
            _drop_generations(db, staged, only_staging=True)
            recovered += 1
    return recovered
