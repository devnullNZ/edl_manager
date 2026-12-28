"""One scan of one provider: health check -> pick due candidates -> query in bounded batches (each batch
cached only after the provider is confirmed still healthy) -> build the provider's generation from the
cache and activate it through the same fenced transaction HTTP feeds use.

Nothing a failed, interrupted or unhealthy scan does can change what is published. No database session is
open while DNS queries are running.

A scan that would withdraw too much is rejected. If an operator accepts it, the next run sends no DNS queries:
it applies the cache, and only if that withdraws exactly the set that was reviewed."""
import hashlib
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from types import SimpleNamespace

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from ... import settings_store
from ...config import get_bootstrap
from ...db import utcnow
from .. import generations
from ..models import (IntelDnsblProvider, IntelDnsblResult, IntelIndicator, IntelSource, IntelSourceGeneration,
                      IntelSourceIndicator, IntelSourceRun, aware)
from ..normalise import Parsed
from ..staging import Candidate, Superseded, stage
from . import SOURCE_TYPE, query

log = logging.getLogger("edl.intel")
_IN = 900


class Unavailable(Exception):
    """The provider cannot be trusted right now: change nothing."""


class Refused(Exception):
    """A safety limit: change nothing."""


class Withheld(Refused):
    """The scan would withdraw more than the provider allows: an operator has to accept it."""


@dataclass(frozen=True)
class Provider:
    zone: str
    rules: query.Rules
    families: tuple[int, ...]
    test_families: tuple[int, ...]
    timeout: float
    concurrency: int
    rate: float
    want_txt: bool
    ttl: dict
    error_retry: int
    test_codes: tuple
    health_check: str


def load_provider(db: Session, src: IntelSource) -> Provider:
    cfg = db.get(IntelDnsblProvider, src.id)
    zone, _ = settings_store.decrypt(src.feed_url)
    if cfg is None or zone is None:
        raise Unavailable("the stored zone cannot be read with ENCRYPTION_KEY; enter it again")
    families = tuple(f for f, on in ((4, cfg.ipv4), (6, cfg.ipv6)) if on)
    return Provider(
        zone=zone, families=families,
        test_families=tuple(f for f, on in ((4, cfg.test_point_v4), (6, cfg.test_point_v6)) if on),
        rules=query.Rules(query.parse_codes(json.loads(cfg.positive_codes)),
                          query.parse_codes(json.loads(cfg.negative_codes)), cfg.nodata_is_negative),
        timeout=cfg.query_timeout, concurrency=cfg.max_concurrency, rate=cfg.queries_per_second,
        want_txt=cfg.query_txt, ttl={query.POSITIVE: cfg.positive_ttl, query.NEGATIVE: cfg.negative_ttl},
        error_retry=cfg.error_retry, test_codes=query.parse_codes(json.loads(cfg.test_codes)),
        health_check=cfg.health_check)


def resolver_for(provider: Provider):
    """Replaced by tests."""
    return query.make_resolver(get_bootstrap().intel_dnsbl_resolvers, provider.timeout)


def authority_for(provider: Provider, resolver, throttle):
    """A lookup that asks the zone's own servers, or None when the provider is checked through the resolver
    only. Replaced by tests."""
    if provider.health_check != "authoritative":
        return None
    servers: list[str] = []

    def ask(address: str, rules: query.Rules) -> query.Result:
        if not servers:
            try:
                servers.extend(query.authoritative_servers(resolver, provider.zone, throttle=throttle))
            except LookupError as exc:
                return query.Result(query.UNKNOWN, error=str(exc))
        return query.authoritative_lookup(servers, address, provider.zone, rules, provider.timeout,
                                          throttle=throttle)
    return ask


def health_check(provider: Provider, resolver, authority, throttle) -> None:
    """The RFC 5782 test entries, plus a name no cache can hold. Without this a dead or mistyped zone
    answers NXDOMAIN to everything, which would look exactly like "nothing is listed"."""
    negative, nodata = provider.rules.negative, provider.rules.nodata_is_negative
    listed = query.Rules(provider.test_codes or provider.rules.positive, negative, nodata)
    unlisted = query.Rules(provider.rules.positive + provider.test_codes, negative, nodata)

    def require(got: query.Result, expected: str, what: str) -> None:
        if got.state == expected:
            return
        detail = ", ".join(x for x in (f"answered {got.code}" if got.code else "", got.error or "") if x)
        raise Unavailable(f"health check failed: {what} should be "
                          f"{'listed' if expected == query.POSITIVE else 'unlisted'} but the result was {got.state}"
                          + (f" ({detail})" if detail else ""))

    for family in provider.test_families:
        for address, expected, rules in ((query.TEST_LISTED[family], query.POSITIVE, listed),
                                         (query.TEST_UNLISTED[family], query.NEGATIVE, unlisted)):
            what = f"the IPv{family} test entry {address}"
            require(query.lookup(resolver, address, provider.zone, rules, throttle=throttle), expected, what)
            if authority is not None:
                require(authority(address, rules), expected, f"{what}, asked of the zone's own servers,")
    require(query.probe(resolver, provider.zone, unlisted, throttle=throttle), query.NEGATIVE, "a random name")


def candidate_ids():
    """Host addresses currently reported by an enabled source that is not itself a DNSBL."""
    return select(IntelSourceIndicator.indicator_id).join(
        IntelSource, IntelSource.active_generation_id == IntelSourceIndicator.generation_id
    ).where(IntelSource.enabled.is_(True), IntelSource.source_type != SOURCE_TYPE)


def candidates(db: Session, families: tuple[int, ...]) -> dict[int, Parsed]:
    rows = db.execute(select(IntelIndicator.id, IntelIndicator.canonical_value, IntelIndicator.address_family,
                             IntelIndicator.indicator_type, IntelIndicator.sort_key)
                      .where(IntelIndicator.indicator_type == "host", IntelIndicator.address_family.in_(families),
                             IntelIndicator.id.in_(candidate_ids()))
                      .execution_options(yield_per=10000))
    return {r.id: Parsed(r.canonical_value, r.address_family, r.indicator_type, r.sort_key) for r in rows}


def _plan(db: Session, source_id: int, config_version: int, pool: dict[int, Parsed]) -> list[int]:
    """Note which cached addresses left or re-entered the pool, and return the ids due a query. Nothing is
    deleted here: only a successful scan purges (``_purge``)."""
    now = utcnow()
    fresh, gone, back = set(), [], []
    for r in db.execute(select(IntelDnsblResult.indicator_id, IntelDnsblResult.expires_at,
                               IntelDnsblResult.config_version, IntelDnsblResult.absent_since)
                        .where(IntelDnsblResult.source_id == source_id).execution_options(yield_per=10000)):
        if r.indicator_id not in pool:
            if r.absent_since is None:
                gone.append(r.indicator_id)
        elif r.absent_since is not None:
            back.append(r.indicator_id)
        elif r.config_version == config_version and aware(r.expires_at) > now:
            fresh.add(r.indicator_id)
    for k in range(0, len(gone), _IN):
        db.execute(update(IntelDnsblResult).where(IntelDnsblResult.source_id == source_id,
                                                  IntelDnsblResult.indicator_id.in_(gone[k:k + _IN]))
                   .values(absent_since=now))
    _returned(db, source_id, back)
    db.commit()
    # value order: the same order every process locks shared rows in
    return sorted((i for i in pool if i not in fresh), key=lambda i: pool[i].sort_key)


def _returned(db: Session, source_id: int, ids: list[int]) -> None:
    """Addresses that are candidates again: clear the mark at once, whatever happens to the next query (so
    retention can never remove them), and make them due."""
    for k in range(0, len(ids), _IN):
        db.execute(update(IntelDnsblResult).where(IntelDnsblResult.source_id == source_id,
                                                  IntelDnsblResult.indicator_id.in_(ids[k:k + _IN]))
                   .values(absent_since=None, expires_at=utcnow()))


def _purge(factory, source_id: int) -> None:
    """Retention, after a successful scan only. Never a current candidate, nor anything still published."""
    keep = utcnow() - timedelta(days=get_bootstrap().intel_dnsbl_cache_retention_days)
    with factory() as db:
        published = select(IntelSourceIndicator.indicator_id).join(
            IntelSource, IntelSource.active_generation_id == IntelSourceIndicator.generation_id
        ).where(IntelSource.id == source_id)
        db.execute(delete(IntelDnsblResult).where(
            IntelDnsblResult.source_id == source_id, IntelDnsblResult.absent_since <= keep,
            IntelDnsblResult.indicator_id.not_in(candidate_ids()), IntelDnsblResult.indicator_id.not_in(published)))
        db.commit()


def _store(db: Session, provider: Provider, source_id: int, config_version: int,
           results: list[tuple[int, query.Result]]) -> None:
    now = utcnow()
    confirmed, failed = [], []
    for indicator_id, r in results:
        row = {"source_id": source_id, "indicator_id": indicator_id, "state": r.state, "response_code": r.code,
               "txt": r.txt, "queried_at": now, "config_version": config_version, "absent_since": None,
               "last_error": r.error}
        if r.state == query.UNKNOWN:
            failed.append({**row, "confirmed_at": None, "expires_at": now + timedelta(seconds=provider.error_retry)})
        else:
            confirmed.append({**row, "confirmed_at": now,
                              "expires_at": now + timedelta(seconds=provider.ttl[r.state])})
    insert = (postgresql if db.get_bind().dialect.name == "postgresql" else sqlite).insert
    # a failed query must not overwrite the last confirmed state, code or explanation
    keeps = {"queried_at", "expires_at", "last_error", "config_version", "absent_since"}
    for rows, columns in ((confirmed, None), (failed, keeps)):
        if rows:
            stmt = insert(IntelDnsblResult.__table__).values(rows)
            names = columns or [c for c in rows[0] if c not in ("source_id", "indicator_id")]
            db.execute(stmt.on_conflict_do_update(index_elements=["source_id", "indicator_id"],
                                                  set_={c: stmt.excluded[c] for c in names}))
    db.commit()


def _still_ours(db: Session, source_id: int, token: str, config_version: int) -> None:
    row = db.execute(select(IntelSource.lease_owner, IntelSource.config_version, IntelSource.enabled)
                     .where(IntelSource.id == source_id)).first()
    if row is None or row.lease_owner != token or row.config_version != config_version:
        raise Superseded()
    if not row.enabled:
        raise Unavailable("the provider was disabled; nothing more is sent to it")


def _query_all(factory, provider: Provider, source_id: int, token: str, config_version: int,
               pool: dict[int, Parsed], due: list[int], stop: threading.Event, stats: dict) -> None:
    b = get_bootstrap()
    resolver, limiter = resolver_for(provider), query.limiter_for(source_id, provider.rate)
    deadline = time.monotonic() + b.intel_dnsbl_max_scan_seconds

    def throttle() -> bool:
        return limiter.wait(stop)

    authority = authority_for(provider, resolver, throttle)
    health_check(provider, resolver, authority, throttle)

    def one(indicator_id: int):
        if time.monotonic() > deadline:
            return None
        address = pool[indicator_id].value
        if not query.public_host(address):        # stored indicators are validated; check again anyway
            return None
        try:
            return indicator_id, query.lookup(resolver, address, provider.zone, provider.rules,
                                              want_txt=provider.want_txt, throttle=throttle)
        except query.Stopped:
            return None

    with ThreadPoolExecutor(provider.concurrency, thread_name_prefix="intel-dnsbl-q") as workers:
        for start in range(0, len(due), b.intel_dnsbl_batch_size):
            batch = due[start:start + b.intel_dnsbl_batch_size]
            with factory() as db:
                _still_ours(db, source_id, token, config_version)
                # never ask about an address that has left every candidate source since the scan began
                current: set[int] = set()
                for k in range(0, len(batch), _IN):
                    current.update(db.scalars(candidate_ids().where(
                        IntelSourceIndicator.indicator_id.in_(batch[k:k + _IN]))))
            results = [r for r in workers.map(one, [i for i in batch if i in current]) if r is not None]
            if stop.is_set():
                raise Unavailable("stopped before the scan finished")
            if time.monotonic() > deadline:
                raise Unavailable("the scan exceeded INTEL_DNSBL_MAX_SCAN_SECONDS; it resumes from the cache")
            # if the provider broke during the batch its NXDOMAIN answers mean nothing: discard them
            health_check(provider, resolver, authority, throttle)
            if not provider.test_families and len(results) >= 20 \
                    and all(r.state == query.UNKNOWN for _, r in results):
                raise Unavailable(f"every query in a batch failed ({results[0][1].error})")
            with factory() as db:
                _still_ours(db, source_id, token, config_version)
                _store(db, provider, source_id, config_version, results)
            stats["dnsbl_queried"] += len(results)


def set_hash(values) -> str:
    return hashlib.sha256("\n".join(sorted(values)).encode()).hexdigest()


def approved_run(db: Session, src: IntelSource, cfg: IntelDnsblProvider) -> IntelSourceRun | None:
    """The accepted rejected scan, while the provider's settings and published generation are still those it
    was judged against."""
    run = db.get(IntelSourceRun, cfg.approved_run_id) if cfg.approved_run_id else None
    if run is None or run.source_id != src.id or run.status != "rejected" or not run.dnsbl_withdrawn_hash \
            or run.dnsbl_baseline_generation != src.active_generation_id \
            or run.dnsbl_config_revision != cfg.revision:
        return None
    return run


def _check_withdrawal(db: Session, source_id: int, revision: int, run_id: int, generation_id: int,
                      baseline: int, removed: list[str], candidates_now: set[str], stats: dict) -> None:
    """Compared with what is published now, so answers cached by an earlier rejected scan count every time."""
    cfg = db.get(IntelDnsblProvider, source_id, populate_existing=True)
    limit = cfg.max_withdrawal_percent
    if limit is None or 100.0 * len(removed) / baseline <= limit:
        return
    split = {"not_listed": sorted(v for v in removed if v in candidates_now),
             "left_feeds": sorted(v for v in removed if v not in candidates_now)}
    stats.update(dnsbl_config_revision=revision, dnsbl_withdrawn_hash=set_hash(removed),
                 dnsbl_withdrawn_values=json.dumps(split))
    # only the latest rejected scan keeps its address list (every one keeps its hash)
    db.execute(update(IntelSourceRun).where(IntelSourceRun.source_id == source_id, IntelSourceRun.id != run_id)
               .values(dnsbl_withdrawn_values=None))
    db.commit()
    raise Withheld(f"would withdraw {len(removed)} of {baseline} published addresses "
                   f"({100.0 * len(removed) / baseline:.1f}%: {len(split['not_listed'])} answered not listed, "
                   f"{len(split['left_feeds'])} left the feeds), over the limit of {limit:g}%; nothing changed. "
                   f"Review run {run_id} and accept it if this is expected")


def _discard_acceptance(db: Session, source_id: int, approved: IntelSourceRun, removed: int) -> None:
    db.execute(update(IntelDnsblProvider).where(IntelDnsblProvider.source_id == source_id)
               .values(approved_run_id=None))
    db.execute(update(IntelSourceRun).where(IntelSourceRun.source_id == source_id)
               .values(dnsbl_withdrawn_values=None))
    db.execute(update(IntelSource).where(IntelSource.id == source_id).values(fetch_requested=True))
    db.commit()
    raise Refused(f"the withdrawal set is no longer the one accepted from run {approved.id} ({removed} now, "
                  f"{approved.dnsbl_withdrawn} reviewed); acceptance discarded, nothing changed; a new scan follows")


def _publish(factory, provider: Provider, source_id: int, token: str, config_version: int, run_id: int,
             started: float, stats: dict, made: list[int], revision: int, approved_id: int | None) -> None:
    with factory() as db:
        _still_ours(db, source_id, token, config_version)
        src = db.get(IntelSource, source_id)
        pool = candidates(db, provider.families)
        rows = db.execute(select(IntelDnsblResult.indicator_id, IntelDnsblResult.state, IntelDnsblResult.last_error,
                                 IntelDnsblResult.absent_since)
                          .where(IntelDnsblResult.source_id == source_id).execution_options(yield_per=10000)).all()
        states = {r.indicator_id: (r.state, r.last_error) for r in rows}
        _returned(db, source_id, [r.indicator_id for r in rows if r.absent_since is not None and r.indicator_id in pool])
        db.commit()
        listed = {p.value: p for i, p in pool.items() if states.get(i, ("", ""))[0] == query.POSITIVE}
        unknown = sum(1 for i in pool if i in states and states[i][1])
        positive = sum(1 for i in pool if states.get(i, ("", ""))[0] == query.POSITIVE)
        negative = sum(1 for i in pool if states.get(i, ("", ""))[0] == query.NEGATIVE)
        stats.update(dnsbl_candidates=len(pool), dnsbl_positive=positive, dnsbl_unknown=unknown,
                     dnsbl_negative=negative, indicators_received=len(pool), indicators_valid=len(listed))
        # a confirmed "not listed" is as usable as a confirmed "listed": only no answer at all is unavailable
        if src.active_generation_id is None and unknown and not positive and not negative:
            raise Unavailable(f"no usable responses: none of {unknown} addresses has a confirmed answer")
        candidate = Candidate(indicators=listed)
        digest = candidate.content_hash()
        active = db.get(IntelSourceGeneration, src.active_generation_id) if src.active_generation_id else None
        approved = None
        if approved_id is not None:
            approved = approved_run(db, src, db.get(IntelDnsblProvider, source_id, populate_existing=True))
            if approved is None or approved.id != approved_id:
                raise Refused("the accepted scan no longer applies to these settings; nothing changed")
        # nothing changed: no new generation
        if approved is None and active is not None and active.content_hash == digest:
            generations._finish(db, run_id, source_id, token, "success", started, **stats)
            db.execute(update(IntelSource).where(IntelSource.id == source_id, IntelSource.lease_owner == token)
                       .values(last_success_at=utcnow()))
            db.commit()
            return
        previous = {}
        if active is not None:
            previous = {v: aware(seen) for v, seen in db.execute(
                select(IntelIndicator.canonical_value, IntelSourceIndicator.first_seen_at)
                .join(IntelSourceIndicator, IntelSourceIndicator.indicator_id == IntelIndicator.id)
                .where(IntelSourceIndicator.generation_id == active.id).execution_options(yield_per=10000))}
        added = sum(1 for v in listed if v not in previous)
        removed = [v for v in previous if v not in listed]
        stats.update(indicators_added=added, indicators_removed=len(removed))
        if active is not None:
            here = {p.value for p in pool.values()}
            stats.update(dnsbl_baseline=len(previous), dnsbl_withdrawn=len(removed),
                         dnsbl_withdrawn_absent=sum(1 for v in removed if v not in here),
                         dnsbl_baseline_generation=active.id)
        if approved is not None:                       # exactly the reviewed set, or nothing
            if set_hash(removed) != approved.dnsbl_withdrawn_hash:
                _discard_acceptance(db, source_id, approved, len(removed))
            stats["dnsbl_accepted_run"] = approved.id
        elif removed:
            _check_withdrawal(db, source_id, revision, run_id, active.id, len(previous), removed, here, stats)
        number = 1 + (db.scalar(select(func.max(IntelSourceGeneration.generation_number))
                                .where(IntelSourceGeneration.source_id == source_id)) or 0)
        generation = IntelSourceGeneration(source_id=source_id, generation_number=number, run_id=run_id,
                                           indicator_count=len(listed), content_hash=digest)
        db.add(generation)
        db.commit()
        made.append(generation.id)
        stage(db, source_id=source_id, generation_id=generation.id, candidate=candidate, first_seen=previous,
              now=utcnow())
        generations._activate(db, source_id=source_id, token=token, config_version=config_version,
                              generation_id=generation.id, run_id=run_id,
                              result=SimpleNamespace(status=None, etag=None, last_modified=None),
                              started=started, stats=stats, changed=active is None or bool(added or removed))


def _finish_approval(factory, source_id: int) -> None:
    """An acceptance is used once: the next successful scan spends it."""
    with factory() as db:
        db.execute(update(IntelDnsblProvider).where(IntelDnsblProvider.source_id == source_id)
                   .values(approved_run_id=None))
        db.commit()


def run_scan(factory, source_id: int, token: str, stop: threading.Event | None = None) -> str:
    """Scan one claimed provider. Returns the run status. Never raises."""
    stop = stop or threading.Event()
    with generations.heartbeat(factory, source_id, token, get_bootstrap().intel_dnsbl_max_scan_seconds + 900):
        return _run(factory, source_id, token, stop)


def _run(factory, source_id: int, token: str, stop: threading.Event) -> str:
    started, run_id, made, stats = time.monotonic(), None, [], {"dnsbl_queried": 0}
    try:
        with factory() as db:
            src = db.get(IntelSource, source_id)
            if src is None or src.lease_owner != token:
                return "skipped"
            run = IntelSourceRun(source_id=source_id, lease_token=token)
            db.add(run)
            db.commit()
            run_id, config_version = run.id, src.config_version
            _still_ours(db, source_id, token, config_version)
            provider = load_provider(db, src)
            cfg = db.get(IntelDnsblProvider, source_id)
            revision = cfg.revision
            accepted = approved_run(db, src, cfg)
            approved_id = accepted.id if accepted else None
            if cfg.approved_run_id and accepted is None:
                cfg.approved_run_id = None                      # stale: settings or generation moved on
                db.commit()
            pool = candidates(db, provider.families)
            for family in provider.families:
                if family not in provider.test_families:
                    log.warning("dnsbl source %s: IPv%s addresses are queried without an IPv%s health check",
                                source_id, family, family)
            limit = get_bootstrap().intel_dnsbl_max_candidates
            stats["dnsbl_candidates"] = len(pool)
            if len(pool) > limit:
                raise Refused(f"{len(pool)} candidates exceed INTEL_DNSBL_MAX_CANDIDATES ({limit})")
            due = _plan(db, source_id, config_version, pool)
        if approved_id is None:          # an accepted withdrawal is applied from the cache as reviewed
            _query_all(factory, provider, source_id, token, config_version, pool, due, stop, stats)
        _publish(factory, provider, source_id, token, config_version, run_id, started, stats, made, revision,
                 approved_id)
        generations._safely(_finish_approval, factory, source_id)
        generations._safely(_purge, factory, source_id)
        generations._safely(generations.prune, factory, source_id)
        log.info("dnsbl source %s: %s candidates, %s queried, %s listed, %s unknown", source_id,
                 stats.get("dnsbl_candidates"), stats["dnsbl_queried"], stats.get("dnsbl_positive"),
                 stats.get("dnsbl_unknown"))
        return "success"
    except Exception as exc:  # noqa: BLE001 - one provider must never take down the worker
        if isinstance(exc, Refused):
            status, message = "rejected", str(exc)
        elif isinstance(exc, Unavailable):
            status, message = "failed", str(exc)
        elif isinstance(exc, Superseded):
            status, message = "failed", "discarded: the source was edited or the run lost its lease"
        else:
            status, message = "failed", f"internal error ({type(exc).__name__}); see the application log"
            log.error("dnsbl source %s: %s during scan", source_id, type(exc).__name__)
        log.warning("dnsbl source %s: run %s: %s", source_id, status, message)
        if run_id is not None:
            generations._safely(generations._abandon, factory, run_id, source_id, token, status, started,
                                made[0] if made else None, message, stats)
            if isinstance(exc, Withheld):
                generations._safely(generations.prune, factory, source_id)
        return status
    finally:
        generations._safely(generations.release, factory, source_id, token)
