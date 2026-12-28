"""DNSBL on real PostgreSQL: upgrade from 2.4.0, concurrency, restart and (opt-in) scale.

    EDL_PG_URL=...  [EDL_INTEL_SCALE=1]  pytest tests/test_dnsbl_postgres.py -v -s
"""
import threading
import time

import pytest
from sqlalchemy import event, inspect, text

from app import config, migrations
from app import db as dbmod
from app.intel import generations, publication
from app.intel.dnsbl import query, scan, service
from app.intel.scheduler import intel_engine
from dnsbl_helpers import bl, cache, expire, feed_source, make_provider, rescan, set_feed  # noqa: F401
from intel_helpers import api, feeds, make_list, refresh, values  # noqa: F401
from test_intel_postgres import SCALE, URL, _rss_mb, database, pg  # noqa: F401

pytestmark = pytest.mark.skipif(not URL, reason="EDL_PG_URL is not set")
A, B = "93.184.216.1", "93.184.216.2"
DNSBL_COLUMNS = ("dnsbl_candidates", "dnsbl_queried", "dnsbl_positive", "dnsbl_negative", "dnsbl_unknown",
                 "dnsbl_baseline", "dnsbl_withdrawn", "dnsbl_withdrawn_absent", "dnsbl_baseline_generation",
                 "dnsbl_config_revision", "dnsbl_withdrawn_hash",
                 "dnsbl_withdrawn_values", "dnsbl_accepted_run")


def test_upgrade_from_2_4_0_is_additive_and_repeatable(database):
    old = [t for t in dbmod.Base.metadata.sorted_tables if not t.name.startswith("intel_dnsbl")]
    dbmod.Base.metadata.create_all(database, tables=old)
    with database.begin() as c:
        for column in DNSBL_COLUMNS:
            c.execute(text(f"ALTER TABLE intel_source_runs DROP COLUMN {column}"))
        c.execute(text("INSERT INTO intel_source_runs (source_id, lease_token, started_at, status, indicators_received,"
                       " indicators_valid, indicators_invalid, indicators_too_broad, indicators_duplicate,"
                       " indicators_added, indicators_removed) SELECT 1, '', now(), 'success', 1,1,0,0,0,1,0 "
                       "WHERE false"))

    def shape():
        insp = inspect(database)
        return {t: {c["name"] for c in insp.get_columns(t)} for t in insp.get_table_names()}
    before = shape()
    applied = [x for x in migrations.run_migrations(database) if x.startswith(("created ", "added "))]
    assert sorted(applied) == sorted(
        ["created table intel_dnsbl_providers", "created table intel_dnsbl_results"]
        + [f"added column intel_source_runs.{c}" for c in DNSBL_COLUMNS])
    after = shape()
    assert all(before[t] <= after[t] for t in before)
    assert not [x for x in migrations.run_migrations(database) if x.startswith(("created ", "added "))]


def _world(pg, feeds, bl, **provider):
    lid = make_list(pg, "bad")
    f = feed_source(pg, feeds, "f", [A, B])
    bl.listed = {A: "127.0.0.2", B: "127.0.0.2"}
    pid = make_provider(pg, lists=[lid], **provider)
    assert intel_engine.run_once() == {pid: "success"}
    return f, pid


def test_results_cache_and_outage(pg, feeds, bl):
    _, pid = _world(pg, feeds, bl)
    bl.broken[A] = __import__("dns.exception").exception.Timeout
    expire(pid)
    assert rescan(pg, pid) == "success" and values(pg, "bad") == [A, B]
    assert cache(pid)[A].state == "positive" and cache(pid)[A].last_error == "timeout"
    bl.mode = "nxdomain"
    expire(pid)
    assert rescan(pg, pid) == "failed" and values(pg, "bad") == [A, B]


def test_two_workers_never_scan_one_provider_twice_and_feeds_run_meanwhile(pg, feeds, bl):
    f, pid = _world(pg, feeds, bl)
    expire(pid)
    started, release = threading.Event(), threading.Event()

    def block(address):
        if address == A:
            started.set()
            assert release.wait(30)
    bl.hook = block
    api(pg, "POST", f"/dnsbl/{pid}/refresh", expect=202)
    (claimed,) = intel_engine.claim_due(10, dnsbl=True)
    result = {}
    worker = threading.Thread(target=lambda: result.update(s=scan.run_scan(dbmod.SessionLocal, *claimed)))
    worker.start()
    try:
        assert started.wait(30)
        api(pg, "POST", f"/dnsbl/{pid}/refresh", expect=202)
        assert intel_engine.claim_due(10, dnsbl=True) == []          # a second worker gets nothing
        assert generations.recover_interrupted(dbmod.SessionLocal) == 0
        feeds.routes["/f"] = f"{B}\n93.184.216.3\n"                  # an HTTP refresh during the scan
        api(pg, "POST", f"/sources/{f}/fetch", expect=202)
        ((sid, token),) = intel_engine.claim_due(10)
        assert sid == f and generations.run_source(dbmod.SessionLocal, sid, token) == "success"
    finally:
        release.set()
        worker.join(60)
    assert result == {"s": "success"}
    publication.publish_dirty(dbmod.SessionLocal)
    assert values(pg, "bad") == [B]                                  # A left the pool while being scanned


def test_restart_recovers_an_abandoned_scan(pg, feeds, bl):
    _, pid = _world(pg, feeds, bl)
    with dbmod.SessionLocal() as db:
        token = generations.claim(db, pid)
        db.add(__import__("app.intel.models").intel.models.IntelSourceRun(source_id=pid, lease_token=token))
        db.commit()
        db.execute(text("UPDATE intel_sources SET lease_expires_at = now() - interval '1 second' WHERE id = :i"),
                   {"i": pid})
        db.commit()
    assert generations.recover_interrupted(dbmod.SessionLocal) == 1
    assert values(pg, "bad") == [A, B] and rescan(pg, pid) == "success"


def test_withdrawal_limit_acceptance_and_retention(pg, feeds, bl):
    f, pid = _world(pg, feeds, bl, max_withdrawal_percent=20)
    etag = pg.get("/edl/ip/bad").headers["etag"]
    set_feed(pg, feeds, f, "f", [B])                                  # A leaves: 50% of what is published
    assert rescan(pg, pid) == "rejected" and pg.get("/edl/ip/bad").headers["etag"] == etag
    with dbmod.SessionLocal() as db:                                  # long past retention
        db.execute(text("UPDATE intel_dnsbl_results SET absent_since = now() - interval '30 days' "
                        "WHERE absent_since IS NOT NULL"))
        db.commit()
    assert rescan(pg, pid) == "rejected" and cache(pid)[A].state == "positive"
    run = api(pg, "GET", f"/dnsbl/{pid}/health")["pending_withdrawal"]["run_id"]
    assert api(pg, "GET", f"/dnsbl/{pid}/runs/{run}/withdrawals")["results"] == [{"address": A, "reason": "left_feeds"}]
    api(pg, "POST", f"/dnsbl/{pid}/runs/{run}/accept", expect=202)
    assert intel_engine.run_once() == {pid: "success"} and values(pg, "bad") == [B]
    assert set(cache(pid)) == {B}                                     # purged only now


def _rejected(pg, feeds, bl):
    f, pid = _world(pg, feeds, bl, max_withdrawal_percent=20)
    bl.listed = {B: "127.0.0.2"}
    expire(pid)
    assert rescan(pg, pid) == "rejected"
    return pid, api(pg, "GET", f"/dnsbl/{pid}/health")["pending_withdrawal"]["run_id"]


def test_concurrent_approvals_succeed_exactly_once(pg, feeds, bl):
    pid, run = _rejected(pg, feeds, bl)
    barrier, results = threading.Barrier(8), []

    def approve(n):
        with dbmod.SessionLocal() as db:
            barrier.wait(30)
            try:
                service.accept_withdrawal(db, pid, run, actor=f"admin{n}", ip=None)
                results.append(n)
            except service.ServiceError as exc:
                results.append(exc.status)

    threads = [threading.Thread(target=approve, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert results.count(409) == 7 and len(results) == 8, results
    with dbmod.SessionLocal() as db:
        assert db.scalar(text("SELECT count(*) FROM audit_log WHERE action = 'intel.dnsbl.accept_withdrawal'")) == 1
    assert intel_engine.run_once() == {pid: "success"} and values(pg, "bad") == [B]


def test_restart_between_rejection_approval_and_activation(pg, feeds, bl, monkeypatch):
    pid, run = _rejected(pg, feeds, bl)

    def restart():
        dbmod.engine.dispose()
        query._limiters.clear()
        generations.recover_interrupted(dbmod.SessionLocal)

    restart()
    api(pg, "POST", f"/dnsbl/{pid}/runs/{run}/accept", expect=202)
    restart()

    class Killed(BaseException):
        pass

    def die(*a, **k):
        raise Killed()
    (claimed,) = intel_engine.claim_due(10, dnsbl=True)
    with monkeypatch.context() as dead:                  # the process dies while activating
        dead.setattr(generations, "_activate", die)
        dead.setattr(generations, "release", lambda *a: None)
        with pytest.raises(Killed):
            scan.run_scan(dbmod.SessionLocal, *claimed)
    assert values(pg, "bad") == [A, B]
    with dbmod.SessionLocal() as db:
        db.execute(text("UPDATE intel_sources SET lease_expires_at = now() - interval '1 second', "
                        "fetch_requested = true WHERE id = :i"), {"i": pid})
        db.commit()
    restart()
    assert intel_engine.run_once() == {pid: "success"} and values(pg, "bad") == [B]


# ------------------------------------------------------------------ scale (mocked resolver: no network latency)
def _public(n):
    return [f"{20 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}.7" for i in range(n)]


@pytest.mark.skipif(not SCALE, reason="EDL_INTEL_SCALE=1 is not set")
@pytest.mark.parametrize("count", [10_000, 100_000])
def test_scale(pg, feeds, bl, database, count):
    statements = [0]
    event.listen(database, "before_cursor_execute", lambda *a, **k: statements.__setitem__(0, statements[0] + 1))
    addresses = _public(count)
    lid = make_list(pg, "bad")
    f = feed_source(pg, feeds, "f", addresses)
    bl.listed = dict.fromkeys(addresses[::10], "127.0.0.2")
    one = make_provider(pg, "one", lists=[lid], max_concurrency=16)
    two = make_provider(pg, "two", lists=[lid], max_concurrency=16)

    def size():
        with database.connect() as c:
            return c.execute(text("SELECT pg_database_size(current_database())")).scalar() / 1e6

    def measure(label, expected):
        bl.queries.clear()
        statements[0] = 0
        before, start = size(), time.monotonic()
        got = intel_engine.run_once()
        took = time.monotonic() - start
        assert got == expected, got
        print(f"\n  SCALE {count} {label}: {took:.1f} s, {len(bl.queries)} DNS queries, {statements[0]} SQL "
              f"statements, database {before:.0f} -> {size():.0f} MB, process peak RSS so far {_rss_mb():.0f} MB")

    def again(*ids):
        for i in ids:
            api(pg, "POST", f"/dnsbl/{i}/refresh", expect=202)

    measure("first scan, 2 providers", {one: "success", two: "success"})
    assert len(values(pg, "bad")) == len(addresses[::10])
    again(one, two)
    measure("fully cached rescan, 2 providers", {one: "success", two: "success"})
    set_feed(pg, feeds, f, "f", addresses[:-count // 100] + _public(count + count // 100)[count:])
    again(one, two)
    measure("1% candidates replaced, 2 providers", {one: "success", two: "success"})
    expire(one), expire(two)
    bl.mode = "timeout"
    etag = pg.get("/edl/ip/bad").headers["etag"]
    again(one, two)
    measure("provider outage, everything expired", {one: "failed", two: "failed"})
    assert pg.get("/edl/ip/bad").headers["etag"] == etag
    bl.mode = None
    again(one)
    measure("full requery, 1 provider", {one: "success"})
    api(pg, "PATCH", f"/dnsbl/{one}", {"max_withdrawal_percent": 20})
    published = pg.get("/edl/ip/bad").headers["etag"]
    bl.listed = {}
    expire(one)
    again(one)
    measure("every listing withdrawn, held by the limit", {one: "rejected"})
    again(one)
    measure("held again from the cache", {one: "rejected"})
    assert pg.get("/edl/ip/bad").headers["etag"] == published
    run = api(pg, "GET", f"/dnsbl/{one}/health")["pending_withdrawal"]["run_id"]
    api(pg, "POST", f"/dnsbl/{one}/runs/{run}/accept", expect=202)
    measure("accepted and applied from the cache", {one: "success"})
