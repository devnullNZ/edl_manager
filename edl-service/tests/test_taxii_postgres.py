"""TAXII on real PostgreSQL: upgrade from 2.5.0, expiry against a running sync, and (opt-in) scale."""
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import inspect, text

from app import migrations
from app.intel import generations, publication
from app.intel.scheduler import intel_engine
from app.intel.taxii import sync as taxii_sync
from intel_helpers import api, feeds, make_list, values  # noqa: F401
from taxii_helpers import Taxii, indicator, make_taxii, stamp, state, sync
from test_intel_postgres import SCALE, URL, database, pg  # noqa: F401

pytestmark = pytest.mark.skipif(not URL, reason="EDL_PG_URL is not set")
NEW = ("intel_taxii_sources", "intel_taxii_objects", "intel_taxii_values", "intel_taxii_pending")


@pytest.fixture
def server(feeds):  # noqa: F811
    return Taxii(feeds)


def test_upgrade_from_2_5_0_is_additive(database):
    migrations.run_migrations(database)
    with database.begin() as c:                                  # back to the 2.5.0 schema
        for table in NEW:
            c.execute(text(f"DROP TABLE {table}"))
        c.execute(text("ALTER TABLE intel_source_runs DROP COLUMN taxii_stats"))
    applied = migrations.run_migrations(database)
    assert sorted(a for a in applied if a.startswith(("created", "added"))) == sorted(
        ["added column intel_source_runs.taxii_stats", *[f"created table {t}" for t in NEW]])
    assert not migrations.run_migrations(database) and "taxii_stats" in {
        c["name"] for c in inspect(database).get_columns("intel_source_runs")}


def test_sync_expiry_and_replay(pg, server, monkeypatch):
    lst = make_list(pg, "v4")
    soon = stamp(datetime.now(timezone.utc) + timedelta(hours=1))
    server.put(indicator(1, "93.184.216.34", valid_until=soon), indicator(2, "93.184.216.35"))
    s = make_taxii(pg, lists=[lst])
    assert sync(pg, s) == "success"
    assert values(pg, "v4") == ["93.184.216.34", "93.184.216.35"]
    real = taxii_sync.utcnow
    monkeypatch.setattr(taxii_sync, "utcnow", lambda: real() + timedelta(hours=2))
    intel_engine.run_once()
    assert values(pg, "v4") == ["93.184.216.35"]
    assert sync(pg, s, full=True) == "success" and values(pg, "v4") == ["93.184.216.35"]


def test_expiry_and_a_sync_never_publish_over_each_other(pg, server, monkeypatch):
    lst = make_list(pg, "v4")
    soon = stamp(datetime.now(timezone.utc) + timedelta(hours=1))
    server.put(*[indicator(i, f"93.184.{i // 250}.{i % 250 + 1}", **({"valid_until": soon} if i % 2 else {}))
                 for i in range(2000)])
    s = make_taxii(pg, lists=[lst])
    sync(pg, s)
    real = taxii_sync.utcnow
    monkeypatch.setattr(taxii_sync, "utcnow", lambda: real() + timedelta(hours=2))
    server.put(indicator(5000, "93.185.0.1"))
    errors = []

    def expiry():
        try:
            taxii_sync.expire(pg.factory)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    api(pg, "POST", f"/taxii/{s}/sync", expect=202)
    token = intel_engine.claim_due(10, "taxii")[0][1]
    threads = [threading.Thread(target=expiry),
               threading.Thread(target=taxii_sync.run_sync, args=(pg.factory, s, token))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    intel_engine.run_once()
    assert not errors and len(values(pg, "v4")) == 1001
    with pg.engine.connect() as c:
        assert c.scalar(text("SELECT count(*) FROM intel_source_generations WHERE status = 'active'")) == 1


def held_review(pg, server):
    server.put(*[indicator(i, f"93.184.{i // 250}.{i % 250 + 1}") for i in range(2000)])
    s = make_taxii(pg, lists=[make_list(pg, "v4")], max_withdrawal_percent=20)
    sync(pg, s)
    server.put(*[indicator(i, f"93.184.{i // 250}.{i % 250 + 1}", revoked=True, modified="2026-03-01T00:00:00Z")
                 for i in range(1000)])
    assert sync(pg, s) == "rejected"
    return s, state(pg, s)["health"]["pending_withdrawal"]["run_id"]


def test_concurrent_acceptances_have_one_winner(pg, server):
    from app.intel.taxii import service
    s, run_id = held_review(pg, server)
    results, gate = [], threading.Barrier(4)

    def accept():
        with pg.factory() as db:
            gate.wait()
            try:
                service.accept_withdrawal(db, s, run_id, actor="t", ip=None)
                results.append("ok")
            except service.ServiceError:
                results.append("conflict")
    threads = [threading.Thread(target=accept) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert sorted(results) == ["conflict"] * 3 + ["ok"]
    with pg.engine.connect() as c:
        assert c.scalar(text("SELECT count(*) FROM audit_log WHERE action = 'intel.taxii.accept_withdrawal'")) == 1


def test_a_failure_while_applying_an_accepted_retrieval_changes_nothing(pg, server, monkeypatch):
    s, run_id = held_review(pg, server)
    api(pg, "POST", f"/taxii/{s}/runs/{run_id}/accept", expect=202)

    def crash(*a, **kw):
        raise RuntimeError("boom")
    real = taxii_sync.generations._activate
    monkeypatch.setattr(taxii_sync.generations, "_activate", crash)
    assert intel_engine.run_once()[s] == "failed"
    assert len(values(pg, "v4")) == 2000 and state(pg, s)["objects"]["revoked"] == 0
    assert state(pg, s)["health"]["pending_withdrawal"]["accepted"]
    monkeypatch.setattr(taxii_sync.generations, "_activate", real)
    api(pg, "POST", f"/taxii/{s}/sync", expect=202)
    assert intel_engine.run_once()[s] == "success" and len(values(pg, "v4")) == 1000


@pytest.mark.parametrize("other", ["sync", "expiry"])
@pytest.mark.parametrize("attempt", range(4))
def test_acceptance_racing_a_sync_or_expiry_never_applies_a_stale_copy(pg, server, monkeypatch, other, attempt):
    from app.intel.taxii import service
    soon = stamp(datetime.now(timezone.utc) + timedelta(hours=1))
    server.put(*[indicator(i, f"93.184.216.{i}", **({"valid_until": soon} if i == 9 else {})) for i in range(10)])
    s = make_taxii(pg, lists=[make_list(pg, "v4")], max_withdrawal_percent=20)
    sync(pg, s)
    server.drop(0, 1, 2)
    assert sync(pg, s, full=True) == "rejected"
    run_id = state(pg, s)["health"]["pending_withdrawal"]["run_id"]
    if other == "sync":
        server.put(indicator(40, "93.184.216.40"))
        api(pg, "POST", f"/taxii/{s}/sync", expect=202)
        token = intel_engine.claim_due(10, "taxii")[0][1]
        work = lambda: taxii_sync.run_sync(pg.factory, s, token)                      # noqa: E731
    else:
        real = taxii_sync.utcnow
        monkeypatch.setattr(taxii_sync, "utcnow", lambda: real() + timedelta(hours=2))
        work = lambda: taxii_sync.expire(pg.factory)                                  # noqa: E731
    results, gate = [], threading.Barrier(2)

    def accept():
        with pg.factory() as db:
            gate.wait()
            try:
                service.accept_withdrawal(db, s, run_id, actor="t", ip=None)
                results.append("ok")
            except service.ServiceError as exc:
                results.append(str(exc))

    def change():
        gate.wait()
        work()
    threads = [threading.Thread(target=accept), threading.Thread(target=change)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    intel_engine.run_once()
    # the sync holds the lease and the expiry is due: either way the acceptance must not take effect
    assert results and results[0] != "ok"
    expected = [f"93.184.216.{i}" for i in range(10)]
    expected = expected + ["93.184.216.40"] if other == "sync" else expected[:9]
    assert sorted(values(pg, "v4")) == sorted(expected)
    assert state(pg, s)["health"]["stale_review"]["run_id"] == run_id


# ---------------------------------------------------------------- forced orderings: approval against other writers
LISTED = [f"93.184.216.{i}" for i in range(10)]


class Paused:
    """Stops the first call of ``module.name`` where it is, inside whatever transaction and locks it holds."""

    def __init__(self, monkeypatch, module, name):
        self.inside, self.go = threading.Event(), threading.Event()
        real = getattr(module, name)

        def wrapper(*a, **kw):
            if not self.inside.is_set():
                self.inside.set()
                assert self.go.wait(30)
            return real(*a, **kw)
        monkeypatch.setattr(module, name, wrapper)


class Background(threading.Thread):
    def __init__(self, fn):
        super().__init__(daemon=True)
        self.fn, self.result, self.error = fn, None, None
        self.start()

    def run(self):
        try:
            self.result = self.fn()
        except Exception as exc:  # noqa: BLE001
            self.error = exc

    def done(self):
        self.join(60)
        assert not self.is_alive() and self.error is None, self.error
        return self.result


def waiting_for_a_lock(pg):
    query = text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                 "AND wait_event_type = 'Lock'")
    end = time.monotonic() + 20
    while time.monotonic() < end:
        with pg.engine.connect() as c:
            if c.scalar(query):
                return
        time.sleep(0.05)
    raise AssertionError("nothing is waiting for a lock")


def held_full_review(pg, server):
    """Three of ten objects disappeared. The tenth expires in an hour."""
    soon = stamp(datetime.now(timezone.utc) + timedelta(hours=1))
    server.put(*[indicator(i, LISTED[i], **({"valid_until": soon} if i == 9 else {})) for i in range(10)])
    s = make_taxii(pg, lists=[make_list(pg, "v4")], max_withdrawal_percent=20)
    sync(pg, s)
    server.drop(0, 1, 2)
    assert sync(pg, s, full=True) == "rejected"
    return s, state(pg, s)["health"]["pending_withdrawal"]["run_id"]


def approve(pg, s, run_id):
    from app.intel.taxii import service
    with pg.factory() as db:
        try:
            service.accept_withdrawal(db, s, run_id, actor="t", ip=None)
            return "ok"
        except service.ServiceError as exc:
            return str(exc)


def expiry_is_due(monkeypatch):
    real = taxii_sync.utcnow
    monkeypatch.setattr(taxii_sync, "utcnow", lambda: real() + timedelta(hours=2))


def claimed(pg, s):
    api(pg, "POST", f"/taxii/{s}/sync", expect=202)
    token = intel_engine.claim_due(10, "taxii")[0][1]
    return lambda: taxii_sync.run_sync(pg.factory, s, token)


def claim_now(pg, s):
    with pg.factory() as db:
        return generations.claim(db, s)


def consistent(pg, s, published):
    """One active generation, the one the source points at, and it is what the feed serves."""
    publication.publish_dirty(pg.factory)                       # expiry alone leaves this to the worker
    assert sorted(values(pg, "v4")) == sorted(published)
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT id FROM intel_source_generations WHERE source_id = :s AND status = 'active'"),
                         {"s": s}).scalars().all() == [c.scalar(text(
                             "SELECT active_generation_id FROM intel_sources WHERE id = :s"), {"s": s})]
        members = c.execute(text(
            "SELECT i.canonical_value FROM intel_sources src "
            "JOIN intel_source_indicators m ON m.generation_id = src.active_generation_id "
            "JOIN intel_indicators i ON i.id = m.indicator_id WHERE src.id = :s"), {"s": s}).scalars().all()
    assert sorted(members) == sorted(published)


def position(pg, s):
    return state(pg, s)["added_after"]


def stale_audit(pg):
    with pg.engine.connect() as c:
        return c.execute(text("SELECT actor || ' ' || detail FROM audit_log "
                              "WHERE action = 'intel.taxii.accept_stale' ORDER BY id")).scalars().all()


def test_order_sync_then_approval(pg, server, monkeypatch):
    s, run_id = held_full_review(pg, server)
    before = position(pg, s)
    server.put(indicator(40, "93.184.216.40"))
    paused = Paused(monkeypatch, taxii_sync, "_apply")          # the sync holds the source row
    run = Background(claimed(pg, s))
    assert paused.inside.wait(30)
    assert "synchronisation is running" in approve(pg, s, run_id)
    paused.go.set()
    assert run.done() == "success"
    assert "stale" in approve(pg, s, run_id)
    intel_engine.run_once()
    consistent(pg, s, LISTED + ["93.184.216.40"])
    assert position(pg, s) > before and state(pg, s)["objects"]["absent"] == 0


def test_order_approval_then_sync(pg, server, monkeypatch, feeds):
    from app.intel.taxii import service
    s, run_id = held_full_review(pg, server)
    server.put(indicator(40, "93.184.216.40"))                  # not in the reviewed copy
    paused = Paused(monkeypatch, service, "_audit_acceptance")  # approval holds the source row, uncommitted
    approval = Background(lambda: approve(pg, s, run_id))
    assert paused.inside.wait(30)
    claim = Background(lambda: claim_now(pg, s))                # a worker that already found the source due
    waiting_for_a_lock(pg)
    paused.go.set()
    assert approval.done() == "ok"
    token = claim.done()
    feeds.requests.clear()
    assert taxii_sync.run_sync(pg.factory, s, token) == "success" and not feeds.requests
    consistent(pg, s, LISTED[3:])
    assert sync(pg, s) == "success"                             # the addition follows, from the reviewed position
    consistent(pg, s, LISTED[3:] + ["93.184.216.40"])
    assert not stale_audit(pg)


def test_order_expiry_then_approval(pg, server, monkeypatch):
    s, run_id = held_full_review(pg, server)
    before = position(pg, s)
    expiry_is_due(monkeypatch)
    paused = Paused(monkeypatch, taxii_sync, "next_transition")  # expiry holds the source row
    expiry = Background(lambda: taxii_sync.expire(pg.factory))
    assert paused.inside.wait(30)
    approval = Background(lambda: approve(pg, s, run_id))
    waiting_for_a_lock(pg)
    paused.go.set()
    assert expiry.done() == 1
    assert "stale" in approval.done() and "validity times" in stale_audit(pg)[-1]
    intel_engine.run_once()
    consistent(pg, s, LISTED[:9])
    assert position(pg, s) == before


def test_order_approval_then_expiry(pg, server, monkeypatch, feeds):
    from app.intel.taxii import service
    s, run_id = held_full_review(pg, server)
    before = position(pg, s)
    paused = Paused(monkeypatch, service, "_audit_acceptance")
    approval = Background(lambda: approve(pg, s, run_id))
    assert paused.inside.wait(30)
    expiry_is_due(monkeypatch)
    expiry = Background(lambda: taxii_sync.expire(pg.factory))
    waiting_for_a_lock(pg)
    paused.go.set()
    assert approval.done() == "ok" and expiry.done() == 1
    assert stale_audit(pg)[-1].startswith(f"system run {run_id}:")
    assert state(pg, s)["health"]["stale_review"]["run_id"] == run_id
    consistent(pg, s, LISTED[:9])
    assert position(pg, s) == before


def test_expiry_between_the_start_of_an_accepted_run_and_its_commit(pg, server, monkeypatch):
    s, run_id = held_full_review(pg, server)
    before = position(pg, s)
    assert approve(pg, s, run_id) == "ok"
    paused = Paused(monkeypatch, taxii_sync, "_unpack")         # accepted copy loaded, nothing locked yet
    (_, token), = intel_engine.claim_due(10, "taxii")
    run = Background(lambda: taxii_sync.run_sync(pg.factory, s, token))
    assert paused.inside.wait(30)
    expiry_is_due(monkeypatch)
    assert taxii_sync.expire(pg.factory) == 1
    paused.go.set()
    assert run.done() == "rejected"
    consistent(pg, s, LISTED[:9])
    assert position(pg, s) == before and state(pg, s)["fetch_requested"]
    assert stale_audit(pg)[-1].startswith(f"system run {run_id}:")


def test_order_full_resync_then_approval(pg, server, monkeypatch):
    from app.intel import sources
    s, run_id = held_full_review(pg, server)
    paused = Paused(monkeypatch, sources, "request_fetch")
    paused_call = sources.request_fetch

    def flushed_then_paused(db, src):                           # both rows written, not committed
        db.flush()
        paused_call(db, src)
    monkeypatch.setattr(sources, "request_fetch", flushed_then_paused)
    resync = Background(lambda: api(pg, "POST", f"/taxii/{s}/resync", expect=202))
    assert paused.inside.wait(30)
    approval = Background(lambda: approve(pg, s, run_id))
    waiting_for_a_lock(pg)
    paused.go.set()
    resync.done()
    assert "settings changed or a full resynchronisation" in approval.done()
    consistent(pg, s, LISTED)


def test_order_approval_then_full_resync(pg, server, monkeypatch, feeds):
    from app.intel.taxii import service
    s, run_id = held_full_review(pg, server)
    paused = Paused(monkeypatch, service, "_audit_acceptance")
    approval = Background(lambda: approve(pg, s, run_id))
    assert paused.inside.wait(30)
    resync = Background(lambda: api(pg, "POST", f"/taxii/{s}/resync", expect=202))
    waiting_for_a_lock(pg)
    paused.go.set()
    assert approval.done() == "ok"
    resync.done()
    feeds.requests.clear()
    assert intel_engine.run_once()[s] == "rejected" and feeds.requests      # retrieved again, held again
    consistent(pg, s, LISTED)
    assert stale_audit(pg)[-1].startswith(f"system run {run_id}:")
    fresh = state(pg, s)["health"]["pending_withdrawal"]
    assert fresh["run_id"] != run_id and not fresh["accepted"]


# every way an operator writes to a source; "enabled" and "source field" write the two source rows separately
REQUESTS = {
    "resync": lambda pg, s: api(pg, "POST", f"/taxii/{s}/resync", expect=202),
    "taxii setting": lambda pg, s: api(pg, "PATCH", f"/taxii/{s}", {"max_withdrawal_percent": 25}),
    "source field": lambda pg, s: api(pg, "PATCH", f"/taxii/{s}", {"max_indicators": 1000}),
    "enabled": lambda pg, s: api(pg, "POST", f"/taxii/{s}/disable"),
}


@pytest.mark.parametrize("writer", ["sync", "expiry"])
@pytest.mark.parametrize("request_", sorted(REQUESTS))
def test_a_request_during_an_apply_waits_instead_of_deadlocking(pg, server, monkeypatch, writer, request_):
    s, _ = held_full_review(pg, server)
    if writer == "sync":
        server.put(indicator(40, "93.184.216.40"))
        paused = Paused(monkeypatch, taxii_sync, "_apply")
        work = Background(claimed(pg, s))
    else:
        expiry_is_due(monkeypatch)
        paused = Paused(monkeypatch, taxii_sync, "next_transition")
        work = Background(lambda: taxii_sync.expire(pg.factory))
    assert paused.inside.wait(30)
    other = Background(lambda: REQUESTS[request_](pg, s))
    waiting_for_a_lock(pg)
    paused.go.set()
    assert work.done() == ("success" if writer == "sync" else 1)
    other.done()


def test_delete_during_expiry_waits_instead_of_deadlocking(pg, server, monkeypatch):
    s, _ = held_full_review(pg, server)
    expiry_is_due(monkeypatch)
    paused = Paused(monkeypatch, taxii_sync, "next_transition")
    work = Background(lambda: taxii_sync.expire(pg.factory))
    assert paused.inside.wait(30)
    delete = Background(lambda: api(pg, "DELETE", f"/taxii/{s}"))
    waiting_for_a_lock(pg)
    paused.go.set()
    assert work.done() == 1
    delete.done()
    publication.publish_dirty(pg.factory)
    assert values(pg, "v4") == []


@pytest.mark.skipif(not SCALE, reason="EDL_INTEL_SCALE=1 is not set")
def test_scale_100k_objects(pg, server, monkeypatch):
    n = 100_000
    soon = stamp(datetime.now(timezone.utc) + timedelta(hours=1))

    def address(i):
        return f"93.{100 + i // 65536}.{(i // 256) % 256}.{i % 256}"
    lst = make_list(pg, "v4")
    server.clock = datetime(1980, 1, 1, tzinfo=timezone.utc)      # an hour per object must stay in the past
    server.put(*[indicator(i, address(i), **({"valid_until": soon} if i % 100 == 0 else {})) for i in range(n)])
    s = make_taxii(pg, lists=[lst], max_withdrawal_percent=20)      # the default
    timings = {}

    def timed(label, fn):
        start = time.monotonic()
        out = fn()
        timings[label] = round(time.monotonic() - start, 1)
        return out

    assert timed("initial full sync and publish", lambda: sync(pg, s)) == "success"
    assert len(values(pg, "v4")) == n and state(pg, s)["objects"]["active"] == n
    assert timed("full resync, unchanged", lambda: sync(pg, s, full=True)) == "success"
    server.put(*[indicator(i, address(i), revoked=True, modified="2026-03-01T00:00:00Z") for i in range(1, 1001)])
    assert timed("incremental, 1000 revocations", lambda: sync(pg, s)) == "success"
    assert len(values(pg, "v4")) == n - 1000
    assert api(pg, "GET", f"/taxii/{s}/runs")["runs"][0]["taxii_stats"]["mode"] == "incremental"
    real = taxii_sync.utcnow
    monkeypatch.setattr(taxii_sync, "utcnow", lambda: real() + timedelta(hours=2))
    timed("expiry of 1000 and publish", intel_engine.run_once)
    assert len(values(pg, "v4")) == n - 1000 - 990          # ten of the expiring ones were revoked above
    timed("idle worker pass", intel_engine.run_once)
    with open("/proc/self/status") as status:
        print("\npeak before the held review:", next(x for x in status if x.startswith("VmHWM")).split()[1], "kB")
    monkeypatch.setattr(taxii_sync, "utcnow", real)
    server.put(*[indicator(i, address(i), revoked=True, modified="2026-04-01T00:00:00Z") for i in range(1001, 41001)])
    assert timed("40,000 revocations held", lambda: sync(pg, s)) == "rejected"
    run_id = state(pg, s)["health"]["pending_withdrawal"]["run_id"]
    api(pg, "POST", f"/taxii/{s}/runs/{run_id}/accept", expect=202)
    assert timed("accepted withdrawal applied", lambda: intel_engine.run_once()[s]) == "success"
    with open("/proc/self/status") as status:
        peak = next(line for line in status if line.startswith("VmHWM")).split()[1]
    print(f"\nTAXII scale, {n} objects: {timings}; peak RSS {int(peak) // 1024} MB")
