"""Synchronise one TAXII source, and apply validity times to what has been stored.

Nothing is written while pages are being retrieved. The objects, the new generation, the active pointer and
the retrieval position are then committed in ONE transaction, so a failed, refused or interrupted sync leaves
no trace in them.

A retrieval that would withdraw too much is HELD: nothing is applied, and the retrieval is kept exactly as
received. If an operator accepts it, the next run sends no request: it applies the kept retrieval, and only if
that withdraws exactly the set that was reviewed.

A held retrieval is only good against the state it was judged against: the settings revision, the published
generation, the retrieval position and the stored objects. Once any of these moves it is STALE: kept so that it
can be seen, never applied, and a new retrieval has to be held and reviewed.

``expire`` needs no network and no lease: it rebuilds a source's generation from the stored objects when a
``valid_until`` or ``valid_from`` has passed. Both lock the source row before reading what is published."""
import hashlib
import json
import logging
import threading
import time
import zlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import case, delete, func, or_, select, text, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from ...config import get_bootstrap
from ...db import AuditLog, utcnow
from .. import fetch, generations
from ..adapters import FeedError
from ..models import (IntelIndicator, IntelSource, IntelSourceGeneration, IntelSourceIndicator, IntelSourceRun,
                      IntelTaxiiObject, IntelTaxiiPending, IntelTaxiiSource, IntelTaxiiValue, aware)
from ..normalise import Parsed
from ..staging import Candidate, Superseded, write_members
from ..validation import ValidationPolicy
from . import client, stix

log = logging.getLogger("edl.intel")
_IN = 900
_ROWS = 1000
_COLUMNS = ("status", "reason", "revoked", "created", "modified", "valid_from", "valid_until", "confidence",
            "name", "labels", "external_references")
_TIMES = ("created", "modified", "valid_from", "valid_until")
_FOREVER = datetime.max.replace(tzinfo=timezone.utc)
# A new version that moves valid_until to within this time is a withdrawal, however it is worded.
SHORTENED = timedelta(hours=24)
_FULL_RETRY = timedelta(hours=1)


class Withheld(generations.Rejected):
    """Held for an operator: nothing is applied."""

    def __init__(self, message: str, removed: dict[str, str], baseline: int):
        super().__init__(message)
        self.removed, self.baseline = removed, baseline


def request_spec(src: IntelSource) -> fetch.FetchSpec:
    """URL, credentials and protections exactly as for an HTTP feed, without conditional headers."""
    spec = generations._fetch_spec(src)
    spec.etag = spec.last_modified = None
    return spec


def _rules(src: IntelSource, cfg: IntelTaxiiSource) -> str:
    """The settings that decide how an object is classified."""
    return f"{cfg.pattern_handling}:{src.min_prefix_v4}:{src.min_prefix_v6}:{cfg.max_addresses_per_object}"


def plausible_position(value: str | None, now: datetime) -> str | None:
    """A server's "date added" that can safely be asked from, or None. Slightly ahead of this clock is held
    at now; far ahead, or implausibly old, is refused, so it can never hide later objects."""
    moment = stix.timestamp(value)
    if moment is None or moment.year < 1970 or moment > now + timedelta(days=1):
        return None
    return value if moment <= now else now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _prefer(new: stix.StixIndicator, old: stix.StixIndicator) -> bool:
    """Between two copies in one retrieval. Revocation wins; then the newer; then the readable one."""
    if old.revoked:
        return False
    if new.revoked:
        return True
    if new.modified is None:
        return False
    if old.modified is None or new.modified > old.modified:
        return True
    return new.modified == old.modified and new.status == stix.OK != old.status


def _wins(new: stix.StixIndicator, old, rules: str) -> bool:
    """Does a retrieved version replace the stored one? Revocation is final, whatever the order of arrival,
    and the same version is judged again only if this source's rules have changed."""
    if old.revoked:
        return False
    if new.revoked:
        return True
    if new.modified is None:
        return False
    if old.modified is None or new.modified > aware(old.modified):
        return True
    return new.modified == aware(old.modified) and old.rules != rules


def retrieve(spec, cfg, policy, added_after, budget, stop) -> tuple[dict, str | None, Counter]:
    """All pages, reduced to the newest version of each indicator. Returns (objects, position, counts)."""
    found: dict[str, stix.StixIndicator] = {}
    counts, position, reliable, addresses = Counter(), None, True, 0
    for page in client.pages(spec, cfg.api_root, cfg.collection_id, added_after=added_after,
                             limit=cfg.page_size, max_objects=cfg.max_objects, budget=budget, stop=stop):
        counts["pages"] += 1
        counts["retrieved"] += len(page.objects)
        counts["bytes"] += page.size
        if page.objects:
            last = plausible_position(page.added_last, utcnow())
            if last is None:
                reliable = False
            elif position is None or stix.timestamp(last) > stix.timestamp(position):
                position = last
        for raw in page.objects:
            item = stix.read_object(raw, cfg.pattern_handling, policy, cfg.max_addresses_per_object)
            if isinstance(item, str):
                counts[item] += 1                       # ignored | invalid
                continue
            addresses += len(item.values)
            if addresses > cfg.max_addresses:
                raise client.TaxiiError(f"the retrieval names more than {cfg.max_addresses} addresses")
            old = found.get(item.stix_id)
            if old is not None:
                counts["duplicate"] += 1
            if old is None or _prefer(item, old):
                found[item.stix_id] = item
    return found, position if reliable else None, counts


def _serialise(found: dict) -> str:
    rows = []
    for item in found.values():
        row = dict(vars(item))                  # not asdict(): its deep copy is slow for 100,000 objects
        for key in _TIMES:
            row[key] = None if row[key] is None else row[key].isoformat()
        row["values"] = [[v.value, v.family, v.type, v.sort_key] for v in item.values]
        rows.append(row)
    return json.dumps(rows)


def _pack(objects: str, meta: dict) -> bytes:
    return zlib.compress(f'{{"meta": {json.dumps(meta)}, "objects": {objects}}}'.encode(), 3)


def _unpack(payload: bytes) -> tuple[dict, dict]:
    document = json.loads(zlib.decompress(payload))
    found = {}
    for row in document["objects"]:
        row.update({k: None if row[k] is None else datetime.fromisoformat(row[k]) for k in _TIMES})
        row["values"] = tuple(Parsed(*v) for v in row["values"])
        found[row["stix_id"]] = stix.StixIndicator(**row)
    return found, document["meta"]


def _insert(db: Session, model):
    return (postgresql if db.get_bind().dialect.name == "postgresql" else sqlite).insert(model.__table__)


def _values_of(db: Session, source_id: int, ids: list[str]):
    v = IntelTaxiiValue
    for k in range(0, len(ids), _IN):
        yield from db.execute(select(v.stix_id, v.value).where(v.source_id == source_id,
                                                              v.stix_id.in_(ids[k:k + _IN])))


def _apply(db: Session, source_id: int, found: dict, full: bool, now: datetime,
           rules: str) -> tuple[dict[str, str], int]:
    """Merge retrieved objects into the store (no commit). Returns ({address: why its object stopped
    supporting it}, number of objects changed, number of objects back in the collection)."""
    o = IntelTaxiiObject
    stored = {r.stix_id: r for r in db.execute(
        select(o.stix_id, o.modified, o.revoked, o.valid_until, o.absent_since, o.rules)
        .where(o.source_id == source_id).execution_options(yield_per=10000))}
    changed = [item for i, item in found.items() if i not in stored or _wins(item, stored[i], rules)]
    why = {i.stix_id: "revoked" if i.revoked else "unreadable" if i.status != stix.OK else
           "expiry_changed" if i.valid_until is not None else "replaced"
           for i in changed if i.stix_id in stored}
    reasons = {value: why[stix_id] for stix_id, value in _values_of(db, source_id, list(why))}

    upsert = _insert(db, o)        # one statement, many parameter sets: compiling it per row is very slow
    columns = (*_COLUMNS, "absent_since", "rules")
    upsert = upsert.on_conflict_do_update(index_elements=["source_id", "stix_id"],
                                          set_={c: upsert.excluded[c] for c in columns})
    for k in range(0, len(changed), _ROWS):
        part = changed[k:k + _ROWS]
        known = [item.stix_id for item in part if item.stix_id in stored]     # only these can have values
        db.execute(upsert, [{"source_id": source_id, "stix_id": item.stix_id, "absent_since": None, "rules": rules,
                             **{c: getattr(item, c) for c in _COLUMNS}} for item in part])
        if known:
            db.execute(delete(IntelTaxiiValue).where(IntelTaxiiValue.source_id == source_id,
                                                     IntelTaxiiValue.stix_id.in_(known)))
        values = [{"source_id": source_id, "stix_id": item.stix_id, "value": v.value, "family": v.family,
                   "indicator_type": v.type, "sort_key": v.sort_key} for item in part for v in item.values]
        if values:
            db.execute(IntelTaxiiValue.__table__.insert(), values)

    def mark(ids: list[str], value) -> None:
        for k in range(0, len(ids), _IN):
            db.execute(update(o).where(o.source_id == source_id, o.stix_id.in_(ids[k:k + _IN]))
                       .values(absent_since=value))

    back = [i for i in found if i in stored and stored[i].absent_since is not None]
    mark(back, None)
    if full:
        gone = [i for i, r in stored.items() if i not in found and r.absent_since is None]
        mark(gone, now)
        reasons.update({value: "missing" for _, value in _values_of(db, source_id, gone)})
    return reasons, len(changed), len(back)


def _live(source_id: int, now: datetime):
    o = IntelTaxiiObject
    return (o.source_id == source_id, o.absent_since.is_(None), o.revoked.is_(False), o.status == stix.OK,
            or_(o.valid_until.is_(None), o.valid_until > now))


def _joined(source_id: int, now: datetime, *columns):
    o, v = IntelTaxiiObject, IntelTaxiiValue
    return select(*columns).select_from(v).join(o, (o.source_id == v.source_id) & (o.stix_id == v.stix_id)) \
        .where(*_live(source_id, now), o.valid_from <= now)


def eligible(db: Session, source_id: int, now: datetime) -> Candidate:
    """What this source contributes at ``now``."""
    v = IntelTaxiiValue
    rows = db.execute(_joined(source_id, now, v.value, v.family, v.indicator_type, v.sort_key)
                      .execution_options(yield_per=10000))
    return Candidate(indicators={r.value: Parsed(r.value, r.family, r.indicator_type, r.sort_key) for r in rows})


def support(db: Session, source_id: int, now: datetime) -> dict[str, datetime]:
    """{address contributed at ``now``: until when the stored objects support it}."""
    o, v = IntelTaxiiObject, IntelTaxiiValue
    endless = func.max(case((o.valid_until.is_(None), 1), else_=0))
    rows = db.execute(_joined(source_id, now, v.value, endless, func.max(o.valid_until)).group_by(v.value)
                      .execution_options(yield_per=10000))
    return {value: _FOREVER if forever else aware(until) for value, forever, until in rows}


def withdrawn(published, before: dict, after: dict, as_of: datetime) -> list[str]:
    """Published addresses that a retrieval takes away: gone at once, or with support cut short to within
    ``SHORTENED``. Expiry that stored objects had already announced is not in ``before``."""
    horizon = as_of + SHORTENED
    return [v for v in published if v in before
            and (v not in after or (after[v] < before[v] and after[v] <= horizon))]


def next_transition(db: Session, source_id: int, now: datetime) -> datetime | None:
    """The next moment the contribution can change by itself, rounded up to a whole minute so that a feed
    with many different times is not rebuilt continuously."""
    o = IntelTaxiiObject
    times = [aware(t) for t in (
        db.scalar(select(func.min(o.valid_from)).where(*_live(source_id, now), o.valid_from > now)),
        db.scalar(select(func.min(o.valid_until)).where(*_live(source_id, now)))) if t is not None]
    if not times:
        return None
    soonest = min(times)
    minute = soonest.replace(second=0, microsecond=0)
    if minute >= soonest or minute >= _FOREVER - timedelta(minutes=1):
        return minute if minute >= soonest else soonest
    return minute + timedelta(minutes=1)


def object_counts(db: Session, source_id: int, now: datetime) -> dict:
    o = IntelTaxiiObject

    def count(*where):
        return db.scalar(select(func.count()).select_from(o).where(o.source_id == source_id, *where))
    present, ok = o.absent_since.is_(None), (o.revoked.is_(False), o.status == stix.OK)
    return {"total": count(), "active": count(present, *ok, o.valid_from <= now,
                                              or_(o.valid_until.is_(None), o.valid_until > now)),
            "not_yet_valid": count(present, *ok, o.valid_from > now),
            "expired": count(present, *ok, o.valid_until <= now), "revoked": count(o.revoked.is_(True)),
            "unsupported": count(present, o.status == stix.UNSUPPORTED),
            "invalid": count(present, o.status == stix.INVALID), "absent": count(o.absent_since.is_not(None))}


def _published(db: Session, src: IntelSource) -> dict[str, datetime]:
    if src.active_generation_id is None:
        return {}
    return {v: aware(seen) for v, seen in db.execute(
        select(IntelIndicator.canonical_value, IntelSourceIndicator.first_seen_at)
        .join(IntelSourceIndicator, IntelSourceIndicator.indicator_id == IntelIndicator.id)
        .where(IntelSourceIndicator.generation_id == src.active_generation_id)
        .execution_options(yield_per=10000))}


def _new_generation(db: Session, source_id: int, run_id: int, candidate: Candidate, first_seen, now) -> int:
    number = 1 + (db.scalar(select(func.max(IntelSourceGeneration.generation_number))
                            .where(IntelSourceGeneration.source_id == source_id)) or 0)
    generation = IntelSourceGeneration(source_id=source_id, generation_number=number, run_id=run_id,
                                       indicator_count=len(candidate.indicators),
                                       content_hash=candidate.content_hash())
    db.add(generation)
    db.flush()
    write_members(db, source_id=source_id, generation_id=generation.id, candidate=candidate,
                  first_seen=first_seen, now=now)
    if len(candidate.indicators) >= _ROWS and db.get_bind().dialect.name == "postgresql":
        # Rows of this transaction are invisible to autovacuum. Without statistics, publication right after
        # a large load is planned for near-empty tables and its join takes quadratic time.
        db.execute(text("ANALYZE intel_indicators, intel_source_indicators, intel_taxii_objects, intel_taxii_values"))
    return generation.id


def _lock(db: Session, source_id: int, *where) -> IntelSource | None:
    """Take the source row's write lock, so a sync and an expiry rebuild never publish over each other."""
    won = db.execute(update(IntelSource).where(IntelSource.id == source_id, *where)
                     .values(config_version=IntelSource.config_version)
                     .execution_options(synchronize_session=False)).rowcount
    return db.get(IntelSource, source_id, populate_existing=True) if won == 1 else None


def _check_limits(src: IntelSource, cfg: IntelTaxiiSource, candidate, published) -> None:
    """Hard limits: raise the limit on the source, there is nothing to accept."""
    count = len(candidate.indicators)
    if src.max_indicators is not None and count > src.max_indicators:
        raise generations.Rejected(f"more than the maximum of {src.max_indicators} indicators")
    if count > cfg.max_addresses:
        raise generations.Rejected(f"more than the maximum of {cfg.max_addresses} addresses")


def _objections(src: IntelSource, cfg: IntelTaxiiSource, candidate, published, baseline: int,
                removed: dict[str, str], added: int, full: bool) -> list[str]:
    """Why an operator has to look at this first. Empty: apply it."""
    out, count = [], len(candidate.indicators)
    limit = cfg.max_withdrawal_percent
    if limit is not None and baseline and 100.0 * len(removed) / baseline > limit:
        reasons = ", ".join(f"{n} {r.replace('_', ' ')}" for r, n in sorted(Counter(removed.values()).items()))
        out.append(f"would withdraw {len(removed)} of {baseline} published addresses "
                   f"({100.0 * len(removed) / baseline:.1f}%: {reasons}), over the limit of {limit:g}%")
    if not full:
        return out
    missing = sum(1 for r in removed.values() if r == "missing")
    if count == 0 and missing and not src.allow_empty:
        out.append(f"the full retrieval would empty a source with {len(published)} indicators")
    if src.min_indicators is not None and count < src.min_indicators and (missing or not published):
        out.append(f"{count} indicators is below the minimum of {src.min_indicators}")
    if src.max_change_percent is not None and published:
        percent = 100.0 * (added + missing) / len(published)
        if percent > src.max_change_percent:
            out.append(f"change of {percent:.1f}% (+{added} -{missing} against {len(published)}) exceeds the "
                       f"limit of {src.max_change_percent:g}%")
    return out


def set_hash(values) -> str:
    return hashlib.sha256("\n".join(sorted(values)).encode()).hexdigest()


def _expiry_due(db: Session, src: IntelSource, cfg: IntelTaxiiSource) -> bool:
    """Has a validity time passed that changes what is published, but has not been applied yet?"""
    now = utcnow()
    if cfg.next_transition_at is None or aware(cfg.next_transition_at) > now or src.active_generation_id is None:
        return False
    active = db.get(IntelSourceGeneration, src.active_generation_id)
    return active.content_hash != eligible(db, src.id, now).content_hash()


def staleness(db: Session, src: IntelSource, cfg: IntelTaxiiSource, pending: IntelTaxiiPending) -> str | None:
    """Why a held retrieval must no longer be accepted or applied. None: the state it was judged against is
    still the current one. Changes to the stored objects alone are recorded by ``mark_stale``."""
    summary = json.loads(pending.summary)
    if summary.get("stale"):
        return summary["stale"]
    if pending.config_revision != cfg.revision:
        return "the source settings changed or a full resynchronisation was requested"
    if pending.baseline_generation != src.active_generation_id:
        return "the published generation changed"
    if "position" not in summary or summary["position"] != cfg.added_after:
        return "the retrieval position changed"
    if _expiry_due(db, src, cfg):
        return "an indicator validity time passed"
    return None


def audit_stale(db: Session, name: str, run_id: int, reason: str, *, actor: str, ip: str | None = None) -> None:
    """Always written, like the acceptance itself. No commit."""
    db.add(AuditLog(kind="admin", actor=actor[:128], action="intel.taxii.accept_stale", target=name[:256],
                    detail=f"run {run_id}: stale, not applied: {reason}", ip=ip))


def mark_stale(db: Session, source_id: int, reason: str) -> None:
    """Record, in the caller's transaction and under the source row's lock, that a held retrieval no longer
    applies. The first reason stands. An acceptance that had not been applied yet is withdrawn and audited."""
    pending = db.get(IntelTaxiiPending, source_id, populate_existing=True)
    if pending is None:
        return
    summary = json.loads(pending.summary)
    summary.setdefault("stale", reason)
    pending.summary = json.dumps(summary)
    if pending.approved:
        pending.approved = False
        audit_stale(db, db.get(IntelSource, source_id).name, pending.run_id, summary["stale"], actor="system")


def approved_retrieval(db: Session, src: IntelSource, cfg: IntelTaxiiSource) -> IntelTaxiiPending | None:
    """The accepted held retrieval, while the state it was judged against is still current."""
    pending = db.get(IntelTaxiiPending, src.id, populate_existing=True)
    if pending is None or not pending.approved or staleness(db, src, cfg, pending) is not None:
        return None
    return pending


def _hold(factory, source_id: int, token: str, config_version: int, evaluated: dict, held: Withheld,
          found: dict, meta: dict) -> None:
    """Keep a held retrieval (only the latest). Nothing else about the source's data changes. A retrieval
    identical to the one already held leaves it as it is, unless that one is stale, so a review is not outdated
    by a repeat."""
    with factory() as db:
        src = _lock(db, source_id, IntelSource.lease_owner == token, IntelSource.config_version == config_version)
        if src is None or src.active_generation_id != evaluated["generation"]:
            raise Superseded()
        cfg = db.get(IntelTaxiiSource, source_id, populate_existing=True)
        removed = sorted(held.removed.items())
        objects = _serialise(found)
        digest = hashlib.sha256(f'{meta["full"]}:{objects}'.encode()).hexdigest()
        old = db.get(IntelTaxiiPending, source_id)
        same = old is not None and json.loads(old.summary)["digest"] == digest \
            and (old.config_revision, old.withdrawn) == (evaluated["revision"], json.dumps(removed)) \
            and staleness(db, src, cfg, old) is None
        if not same:
            if old is not None and old.approved:
                mark_stale(db, source_id, "a newer retrieval was held")
                db.flush()
            db.execute(delete(IntelTaxiiPending).where(IntelTaxiiPending.source_id == source_id)
                       .execution_options(synchronize_session="fetch"))
            db.add(IntelTaxiiPending(
                source_id=source_id, run_id=evaluated["run"], baseline_generation=src.active_generation_id,
                config_revision=evaluated["revision"], withdrawn_hash=set_hash(held.removed),
                withdrawn=json.dumps(removed), payload=_pack(objects, meta),
                summary=json.dumps({"withdrawn": len(removed), "baseline": held.baseline, "full": meta["full"],
                                    "reasons": Counter(held.removed.values()), "why": str(held),
                                    "digest": digest, "position": cfg.added_after})))
        # a requested full retrieval has been made; without a position it stays full anyway
        db.execute(update(IntelTaxiiSource).where(IntelTaxiiSource.source_id == source_id)
                   .values(full_requested=False))
        db.commit()


def _refuse_accepted(factory, source_id: int, reason: str) -> None:
    """The accepted copy cannot be applied: keep it as stale, never retry it, and retrieve again."""
    with factory() as db:
        if _lock(db, source_id) is None:
            return
        mark_stale(db, source_id, reason)
        db.execute(update(IntelSource).where(IntelSource.id == source_id).values(fetch_requested=True))
        db.commit()


def _defer_full(factory, source_id: int) -> None:
    """A periodic full retrieval failed or was held. Carry on incrementally (new revocations and additions
    must not wait for it) and try the full one again later."""
    with factory() as db:
        cfg = db.get(IntelTaxiiSource, source_id)
        if cfg is not None and cfg.full_resync_hours > 0:
            cfg.last_full_at = utcnow() - timedelta(hours=cfg.full_resync_hours) + _FULL_RETRY
            db.commit()


def run_sync(factory, source_id: int, token: str, stop: threading.Event | None = None) -> str:
    """Synchronise one claimed source. Returns the run status. Never raises."""
    with generations.heartbeat(factory, source_id, token, get_bootstrap().intel_taxii_max_retrieval_seconds + 900):
        return _run(factory, source_id, token, stop)


def _run(factory, source_id: int, token: str, stop) -> str:
    started, run_id, stats, detail, periodic = time.monotonic(), None, {}, {}, False
    try:
        with factory() as db:
            src = db.get(IntelSource, source_id)
            if src is None or src.lease_owner != token:
                return "skipped"
            run = IntelSourceRun(source_id=source_id, lease_token=token)
            db.add(run)
            db.commit()
            run_id, config_version = run.id, src.config_version
            cfg = db.get(IntelTaxiiSource, source_id)
            revision, rules = cfg.revision, _rules(src, cfg)
            approved = approved_retrieval(db, src, cfg)
            if approved is None and _lock(db, source_id) is not None:
                waiting = db.get(IntelTaxiiPending, source_id, populate_existing=True)
                reason = staleness(db, src, cfg, waiting) if waiting is not None and waiting.approved else None
                if reason is not None:                          # accepted, but the state has moved on
                    mark_stale(db, source_id, reason)
                db.commit()
            if not cfg.api_root or not cfg.collection_id:
                raise FeedError("set the API Root and collection first")

        if approved is not None:                               # apply exactly what was reviewed: no request
            found, meta = _unpack(approved.payload)
            full, position = meta["full"], meta["position"]
            as_of = datetime.fromisoformat(meta["retrieved_at"])
            counts = Counter(meta["counts"])
        else:
            now = utcnow()
            after = plausible_position(cfg.added_after, now)
            due = cfg.full_resync_hours > 0 and (cfg.last_full_at is None or
                                                 now - aware(cfg.last_full_at) >= timedelta(hours=cfg.full_resync_hours))
            full = cfg.full_requested or after is None or due
            periodic = due and not cfg.full_requested and after is not None
            if full:
                after = None
            else:
                overlap = timedelta(seconds=get_bootstrap().intel_taxii_overlap_seconds)
                after = (stix.timestamp(after) - overlap).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            detail["mode"] = "full" if full else "incremental"
            policy = ValidationPolicy(min_prefix_v4=src.min_prefix_v4, min_prefix_v6=src.min_prefix_v6)
            spec = request_spec(src)
            budget = client.Budget(time.monotonic() + get_bootstrap().intel_taxii_max_retrieval_seconds,
                                   cfg.max_total_bytes)
            client.collection(spec, cfg.api_root, cfg.collection_id, stop, budget)     # fails early and clearly
            found, position, counts = retrieve(spec, cfg, policy, after, budget, stop)
            as_of = utcnow()
            stats.update(http_status=200, response_size=min(counts.pop("bytes", 0), 2**31 - 1))
        detail.update(counts, mode="full" if full else "incremental")
        if approved is not None:
            detail["accepted_run"] = approved.run_id

        held = None
        with factory() as db:
            src = _lock(db, source_id, IntelSource.lease_owner == token, IntelSource.config_version == config_version)
            if src is None:
                raise Superseded()
            cfg = db.get(IntelTaxiiSource, source_id, populate_existing=True)
            if cfg.revision != revision:
                raise Superseded()
            if approved is not None and approved_retrieval(db, src, cfg) is None:
                waiting = db.get(IntelTaxiiPending, source_id, populate_existing=True)
                reason = waiting and staleness(db, src, cfg, waiting) or "the acceptance was withdrawn"
                db.rollback()
                _refuse_accepted(factory, source_id, reason)
                raise generations.Rejected(f"the accepted retrieval is stale ({reason}); nothing changed")
            now = utcnow()
            published = _published(db, src)
            before = support(db, source_id, as_of)
            live = {v for v, until in before.items() if until > now}       # less what has expired since
            reasons, changed_objects, returned = _apply(db, source_id, found, full, now, rules)
            # only addresses named in ``reasons`` can have lost support
            after_support = support(db, source_id, as_of) if reasons else before
            candidate = eligible(db, source_id, now)
            added = sum(1 for v in candidate.indicators if v not in published)
            baseline = sum(1 for v in published if v in live)
            removed = {v: reasons.get(v, "replaced")
                       for v in withdrawn(published, before, after_support, as_of) if v in live}
            tally = Counter()
            for item in found.values():
                if item.revoked:
                    tally["revoked"] += 1
                elif item.status != stix.OK:
                    tally[item.status] += 1
                elif item.valid_until is not None and item.valid_until <= now:
                    tally["expired"] += 1
                elif item.valid_from > now:
                    tally["not_yet_valid"] += 1
                else:
                    tally["accepted"] += 1
            tally["invalid"] += counts.get("invalid", 0)        # refused before anything could be stored
            detail.update(tally, processed=len(found), changed=changed_objects, withdrawn=len(removed))
            gone = sum(1 for v in published if v not in candidate.indicators)
            stats.update(indicators_received=detail.get("retrieved", 0), indicators_valid=len(candidate.indicators),
                         indicators_invalid=tally["invalid"] + tally["unsupported"],
                         indicators_duplicate=detail.get("duplicate", 0), indicators_added=added,
                         indicators_removed=gone, taxii_stats=json.dumps(detail))
            try:
                _check_limits(src, cfg, candidate, published)
            except generations.Rejected as exc:
                db.rollback()
                if approved is not None:       # never retry a copy that cannot be applied
                    _refuse_accepted(factory, source_id, str(exc))
                elif changed_objects or returned:
                    # newer data was seen but could not be applied: an older copy must not go in instead
                    with factory() as other:
                        if _lock(other, source_id) is not None:
                            mark_stale(other, source_id, "a later retrieval found changes that could not be applied")
                            other.commit()
                raise
            if approved is None:
                why = _objections(src, cfg, candidate, published, baseline, removed, added, full)
                if why:
                    held = Withheld(f"{'; '.join(why)}; nothing changed. Review the held retrieval and accept it "
                                    "if this is expected", removed, baseline)
                    evaluated = {"run": run_id, "revision": revision, "generation": src.active_generation_id}
                    db.rollback()
            else:
                expected = [v for v, _ in json.loads(approved.withdrawn) if v in live]    # less what has expired
                if set_hash(removed) != set_hash(expected):
                    db.rollback()
                    reason = f"the withdrawal set is no longer the one accepted from run {approved.run_id}"
                    _refuse_accepted(factory, source_id, reason)
                    raise generations.Rejected(f"{reason}; acceptance discarded, nothing changed; a new retrieval "
                                               "follows")

            if held is None:
                values = {"last_sync_at": as_of, "next_transition_at": next_transition(db, source_id, now)}
                if full:
                    # no reliable position: stay on full retrieval
                    values.update(added_after=position, full_requested=False, last_full_at=as_of)
                elif position is None:
                    if detail.get("retrieved"):
                        values["added_after"] = None
                elif plausible_position(cfg.added_after, now) is None \
                        or stix.timestamp(position) > stix.timestamp(cfg.added_after):
                    values["added_after"] = position
                moved = values.get("added_after", cfg.added_after) != cfg.added_after
                db.execute(update(IntelTaxiiSource).where(IntelTaxiiSource.source_id == source_id).values(**values))

                active = db.get(IntelSourceGeneration, src.active_generation_id) if src.active_generation_id else None
                unchanged = active is not None and active.content_hash == candidate.content_hash()
                # A held retrieval is finished with once it, or a full one, has been applied. Anything else that
                # changes the source makes it stale: it stays on record, so that it cannot go unnoticed.
                if approved is not None or full:
                    pending = db.get(IntelTaxiiPending, source_id)
                    if pending is not None:
                        db.delete(pending)
                elif changed_objects or returned or moved or not unchanged:
                    mark_stale(db, source_id, "a later synchronisation changed the source")
                if unchanged:
                    src.last_success_at = now
                    generations._finish(db, run_id, source_id, token, "success", started, **stats)
                else:
                    generation = _new_generation(db, source_id, run_id, candidate, published, now)
                    generations._activate(db, source_id=source_id, token=token, config_version=config_version,
                                          generation_id=generation, run_id=run_id,
                                          result=SimpleNamespace(status=200, etag=None, last_modified=None),
                                          started=started, stats=stats, changed=active is None or bool(added or gone))
        if held is not None:
            _hold(factory, source_id, token, config_version, evaluated, held, found,
                  {"full": full, "position": position, "retrieved_at": as_of.isoformat(),
                   "counts": {k: detail[k] for k in ("pages", "retrieved", "ignored", "invalid", "duplicate")
                              if k in detail}})
            raise held
        generations._safely(_purge, factory, source_id)
        generations._safely(generations.prune, factory, source_id)
        log.info("taxii source %s: %s retrieval, %s objects, +%s -%s", source_id, detail["mode"],
                 detail.get("retrieved", 0), added, gone)
        return "success"
    except Exception as exc:  # noqa: BLE001 - one source must never take down the worker
        if isinstance(exc, generations.Rejected):
            status, message = "rejected", str(exc)
        elif isinstance(exc, (fetch.FetchError, FeedError, client.TaxiiError)):
            status, message = "failed", str(exc)
            if isinstance(exc, fetch.FetchError):
                stats["http_status"] = exc.status
        elif isinstance(exc, Superseded):
            status, message = "failed", "discarded: the source was edited or the run lost its lease"
        else:
            status, message = "failed", f"internal error ({type(exc).__name__}); see the application log"
            log.error("taxii source %s: %s during sync", source_id, type(exc).__name__)
        log.warning("taxii source %s: run %s: %s", source_id, status, message)
        if periodic and not isinstance(exc, Superseded):
            generations._safely(_defer_full, factory, source_id)
        if run_id is not None:
            if detail:
                stats["taxii_stats"] = json.dumps(detail)
            generations._safely(generations._abandon, factory, run_id, source_id, token, status, started,
                                None, message, stats)
        return status
    finally:
        generations._safely(generations.release, factory, source_id, token)


def _purge(factory, source_id: int) -> None:
    """Forget objects that full retrievals stopped returning long ago (revocations are kept)."""
    keep = utcnow() - timedelta(days=get_bootstrap().intel_taxii_tombstone_days)
    o = IntelTaxiiObject
    with factory() as db:
        doomed = list(db.scalars(select(o.stix_id).where(o.source_id == source_id, o.absent_since <= keep,
                                                         o.revoked.is_(False))))
        for k in range(0, len(doomed), _IN):
            for model in (IntelTaxiiValue, IntelTaxiiObject):
                db.execute(delete(model).where(model.source_id == source_id, model.stix_id.in_(doomed[k:k + _IN])))
        db.commit()


def _expire_one(factory, source_id: int) -> bool:
    with factory() as db:
        src = _lock(db, source_id)
        if src is None:
            return False
        started, now = time.monotonic(), utcnow()
        db.execute(update(IntelTaxiiSource).where(IntelTaxiiSource.source_id == source_id)
                   .values(next_transition_at=next_transition(db, source_id, now)))
        active = db.get(IntelSourceGeneration, src.active_generation_id) if src.active_generation_id else None
        candidate = eligible(db, source_id, now)
        if active is None or active.content_hash == candidate.content_hash():
            db.commit()
            return False
        published = _published(db, src)
        added = sum(1 for v in candidate.indicators if v not in published)
        removed = sum(1 for v in published if v not in candidate.indicators)
        run = IntelSourceRun(source_id=source_id, status="success", completed_at=now, indicators_added=added,
                             indicators_removed=removed, indicators_valid=len(candidate.indicators),
                             taxii_stats=json.dumps({"mode": "expiry"}))
        db.add(run)
        db.flush()
        generation = _new_generation(db, source_id, run.id, candidate, published, now)
        run.generation_id, run.duration_ms = generation, int((time.monotonic() - started) * 1000)
        db.execute(update(IntelSourceGeneration).where(IntelSourceGeneration.id == active.id)
                   .values(status="superseded"))
        db.execute(update(IntelSourceGeneration).where(IntelSourceGeneration.id == generation)
                   .values(status="active", activated_at=now))
        src.active_generation_id = generation
        mark_stale(db, source_id, "indicator validity times were applied")
        generations.mark_dirty(db, generations.affected_lists(db, source_id))
        db.commit()
    generations._safely(generations.prune, factory, source_id)
    log.info("taxii source %s: validity times applied (+%s -%s)", source_id, added, removed)
    return True


def expire(factory) -> int:
    """Apply validity times that have passed, for every TAXII source (disabled ones too, so that enabling
    one cannot publish something already expired)."""
    with factory() as db:
        due = list(db.scalars(select(IntelTaxiiSource.source_id)
                              .where(IntelTaxiiSource.next_transition_at <= utcnow())))
    changed = 0
    for source_id in due:
        try:
            changed += _expire_one(factory, source_id)
        except Exception:  # noqa: BLE001 - one source must not stop the others; retried next pass
            log.exception("taxii source %s: could not apply validity times", source_id)
    return changed
