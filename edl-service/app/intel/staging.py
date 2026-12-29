"""Turn a downloaded feed into a candidate set, and stage it as a not-yet-active generation."""
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import IO

from sqlalchemy import insert, select, text
from sqlalchemy.dialects import sqlite
from sqlalchemy.orm import Session

from .adapters import FeedAdapter, ParseStats
from .models import IntelIndicator, IntelSourceGeneration, IntelSourceIndicator
from .normalise import InvalidIndicator, Parsed, TooBroad, normalise
from .validation import DEFAULT_POLICY, ValidationPolicy

BATCH = 5000
_IN = 900


class Superseded(Exception):
    """This run no longer owns the source (edited, recovered or taken over): discard its result."""


@dataclass
class Candidate:
    indicators: dict[str, Parsed] = field(default_factory=dict)
    received: int = 0
    invalid: int = 0
    duplicate: int = 0
    too_broad: int = 0     # included in ``invalid``
    empty_values: int = 0  # records without an indicator value

    def content_hash(self) -> str:
        h = hashlib.sha256()
        for value in sorted(self.indicators):
            h.update(value.encode() + b"\n")
        return h.hexdigest()


def read_candidate(adapter: FeedAdapter, stream: IO[bytes], limit: int | None = None,
                   policy: ValidationPolicy = DEFAULT_POLICY) -> Candidate:
    """Parse, normalise and de-duplicate. Stops early once ``limit`` unique values are exceeded."""
    stats, out = ParseStats(), Candidate()
    for raw in adapter.parse(stream, stats):
        try:
            item = normalise(raw, policy)
        except InvalidIndicator as exc:
            out.invalid += 1
            out.too_broad += isinstance(exc, TooBroad)
            continue
        if item.value in out.indicators:
            out.duplicate += 1
        else:
            out.indicators[item.value] = item
            if limit is not None and len(out.indicators) > limit:
                break
    out.received = stats.candidates + stats.malformed
    out.invalid += stats.malformed
    out.empty_values = stats.empty_values
    return out


def stage(db: Session, *, source_id: int, generation_id: int, candidate: Candidate,
          first_seen: dict[str, datetime], now: datetime) -> None:
    """Insert indicators and memberships in bounded batches, one short transaction each. Nothing reads a
    generation until it is activated. Values are processed in sorted order so that concurrent refreshes
    lock shared indicator rows in the same order."""
    for chunk in _chunks(candidate):
        if db.scalar(select(IntelSourceGeneration.status)
                     .where(IntelSourceGeneration.id == generation_id)) != "staging":
            raise Superseded()
        _write(db, chunk, source_id, generation_id, first_seen, now)
        db.commit()


def write_members(db: Session, *, source_id: int, generation_id: int, candidate: Candidate,
                  first_seen: dict[str, datetime], now: datetime) -> None:
    """As ``stage``, but inside the caller's transaction: nothing is committed here."""
    for chunk in _chunks(candidate):
        _write(db, chunk, source_id, generation_id, first_seen, now)


def _chunks(candidate: Candidate):
    values = sorted(candidate.indicators)
    for start in range(0, len(values), BATCH):
        yield [candidate.indicators[v] for v in values[start:start + BATCH]]


def _write(db, chunk, source_id, generation_id, first_seen, now) -> None:
    write = _batch_postgresql if db.get_bind().dialect.name == "postgresql" else _batch_sqlite
    stale = now - timedelta(hours=1)     # avoid rewriting every shared row on every refresh
    if write(db, chunk, source_id, generation_id, first_seen, now, stale) != len(chunk):
        raise RuntimeError("staging wrote fewer memberships than expected")


# PostgreSQL: one set-based statement per batch (row-by-row executemany is an order of magnitude slower).
_PG_INDICATORS = text("""
    INSERT INTO intel_indicators AS i
        (canonical_value, address_family, indicator_type, sort_key, first_seen_at, last_seen_at, created_at)
    SELECT u.v, u.f, u.t, u.s, :now, :now, :now
    FROM unnest(CAST(:v AS text[]), CAST(:f AS integer[]), CAST(:t AS text[]), CAST(:s AS text[])) AS u(v, f, t, s)
    ON CONFLICT (canonical_value) DO UPDATE SET last_seen_at = excluded.last_seen_at
    WHERE i.last_seen_at < :stale""")
_PG_MEMBERS = text("""
    INSERT INTO intel_source_indicators (generation_id, source_id, indicator_id, first_seen_at, last_seen_at)
    SELECT :generation, :source, i.id, u.seen, :now
    FROM unnest(CAST(:v AS text[]), CAST(:seen AS timestamptz[])) AS u(v, seen)
    JOIN intel_indicators i ON i.canonical_value = u.v""")


def _batch_postgresql(db, chunk, source_id, generation_id, first_seen, now, stale) -> int:
    values = [p.value for p in chunk]
    db.execute(_PG_INDICATORS, {"v": values, "f": [p.family for p in chunk], "t": [p.type for p in chunk],
                                "s": [p.sort_key for p in chunk], "now": now, "stale": stale})
    return db.execute(_PG_MEMBERS, {"v": values, "seen": [first_seen.get(v, now) for v in values],
                                    "generation": generation_id, "source": source_id, "now": now}).rowcount


def _batch_sqlite(db, chunk, source_id, generation_id, first_seen, now, stale) -> int:
    table = IntelIndicator.__table__
    stmt = sqlite.insert(table)
    stmt = stmt.on_conflict_do_update(index_elements=["canonical_value"],
                                      set_={"last_seen_at": stmt.excluded.last_seen_at},
                                      where=table.c.last_seen_at < stale)
    db.execute(stmt, [{"canonical_value": p.value, "address_family": p.family, "indicator_type": p.type,
                       "sort_key": p.sort_key, "first_seen_at": now, "last_seen_at": now, "created_at": now}
                      for p in chunk])
    values = [p.value for p in chunk]
    ids: dict[str, int] = {}
    for k in range(0, len(values), _IN):
        ids.update(db.execute(select(IntelIndicator.canonical_value, IntelIndicator.id)
                              .where(IntelIndicator.canonical_value.in_(values[k:k + _IN]))).all())
    db.execute(insert(IntelSourceIndicator.__table__), [
        {"generation_id": generation_id, "source_id": source_id, "indicator_id": ids[v],
         "first_seen_at": first_seen.get(v, now), "last_seen_at": now} for v in values])
    return len(values)
