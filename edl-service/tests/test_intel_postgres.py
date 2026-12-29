"""Threat intelligence on real PostgreSQL: install, upgrade, concurrency and (opt-in) scale.

    EDL_PG_URL=postgresql://user:pw@host:5432/postgres   required (the role needs CREATEDB)
    EDL_INTEL_SCALE=1                                    also run the large benchmarks (several minutes)

    pytest tests/test_intel_postgres.py -v -s
"""
import os
import resource
import threading
import time
import uuid

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app import config, migrations, service
from app import db as dbmod
from app.intel import generations, publication
from app.intel.scheduler import intel_engine
from intel_helpers import api, feeds, ip_feed, last_run, make_list, make_source, refresh, values  # noqa: F401

URL = os.environ.get("EDL_PG_URL")
SCALE = os.environ.get("EDL_INTEL_SCALE") == "1"
pytestmark = pytest.mark.skipif(not URL, reason="EDL_PG_URL is not set")


@pytest.fixture
def database():
    base = make_url(URL).set(drivername="postgresql+psycopg")
    name = f"intel_{uuid.uuid4().hex[:10]}"
    admin = create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name}"))
    engine = create_engine(base.set(database=name), pool_size=15)
    yield engine
    engine.dispose()
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
    admin.dispose()


@pytest.fixture
def pg(client, database, monkeypatch):
    """The usual test client, moved onto a fresh PostgreSQL database."""
    factory = sessionmaker(database, expire_on_commit=False)
    monkeypatch.setattr(dbmod, "engine", database)
    monkeypatch.setattr(dbmod, "SessionLocal", factory)
    config.set_effective(None)
    client.main.init_app(database, factory)

    def get_db():
        with factory() as s:
            yield s
    client.main.app.dependency_overrides[dbmod.get_db] = get_db
    client.factory, client.engine = factory, database
    publication._cache.clear()
    return client


def test_upgrade_of_an_existing_database_is_additive(database):
    old = [t for t in dbmod.Base.metadata.sorted_tables if not t.name.startswith("intel_")]
    dbmod.Base.metadata.create_all(database, tables=old)
    factory = sessionmaker(database, expire_on_commit=False)
    with factory() as s:
        s.add(dbmod.Entry(list_name="default", value="keep.example.com/", status="active"))
        s.commit()
        service.rebuild_snapshot(s, "default")

    def shape():
        insp = inspect(database)
        return {t.name: sorted(c["name"] for c in insp.get_columns(t.name)) for t in old}
    before = shape()
    applied = migrations.run_migrations(database)
    schema = [line for line in applied if line.startswith(("created ", "added "))]   # others: URL data upgrades
    assert schema and all(line.startswith("created table intel_") for line in schema)
    assert len(schema) == 14 and shape() == before    # 8 from 2.4.0, 2 DNSBL, 4 TAXII
    with database.connect() as c:
        assert c.execute(text("SELECT body FROM edl_snapshots")).scalar() == "keep.example.com/\n"
    assert migrations.run_migrations(database) == []


def test_fresh_install_has_constraints_and_indexes(database):
    migrations.run_migrations(database)
    insp = inspect(database)
    assert "fk_intel_active_generation" in {f["name"] for f in insp.get_foreign_keys("intel_sources")}
    assert {"uq_intel_membership"} <= {u["name"] for u in insp.get_unique_constraints("intel_source_indicators")}
    assert "ix_intel_indicator_family_sort" in {i["name"] for i in insp.get_indexes("intel_indicators")}
    assert migrations.run_migrations(database) == []


def test_end_to_end(pg, feeds):
    v4, v6 = make_list(pg, "v4"), make_list(pg, "v6", "ipv6")
    a, b = make_source(pg, "a", [v4, v6]), make_source(pg, "b", [v4], min_prefix_v4=8)
    feeds.routes.update({"/a": "9.0.0.1\n100.0.0.1\n2606:4700::1\n", "/b": "9.0.0.1\n20.0.0.0/8\n"})
    assert set(refresh(pg, a, b).values()) == {"success"}
    assert values(pg, "v4") == ["9.0.0.1", "20.0.0.0/8", "100.0.0.1"] and values(pg, "v6") == ["2606:4700::1"]
    for _ in range(4):
        refresh(pg, a)
    api(pg, "DELETE", f"/sources/{b}")
    publication.publish_dirty(pg.factory)
    assert values(pg, "v4") == ["9.0.0.1", "100.0.0.1"]
    api(pg, "DELETE", f"/sources/{a}")


def _ips(start, n):
    """n distinct public addresses (from 20.0.0.0 upwards)."""
    import ipaddress
    first = int(ipaddress.ip_address("20.0.0.0")) + start
    return "".join(f"{ipaddress.ip_address(first + i)}\n" for i in range(n))


def _race(n, fn):
    barrier, out = threading.Barrier(n), [None] * n

    def go(i):
        barrier.wait()
        out[i] = fn(i)
    threads = [threading.Thread(target=go, args=(i,)) for i in range(n)]
    [t.start() for t in threads]
    [t.join(300) for t in threads]
    return out


def test_concurrent_claims_give_one_winner(pg, feeds):
    sid = make_source(pg, "s")

    def claim(_):
        with pg.factory() as db:
            return generations.claim(db, sid)
    assert sum(t is not None for t in _race(8, claim)) == 1


def test_concurrent_overlapping_refreshes_and_publishers(pg, feeds, monkeypatch):
    from app.intel import staging
    monkeypatch.setattr(staging, "BATCH", 500)
    lists = [make_list(pg, "x"), make_list(pg, "y")]
    ids = [make_source(pg, f"s{i}", lists) for i in range(5)]
    for i in range(5):                       # heavily overlapping, delivered in different orders
        lines = _ips(i * 500, 5000).splitlines()
        feeds.routes[f"/s{i}"] = "\n".join(lines[::-1] if i % 2 else lines)
    with pg.factory() as db:
        tokens = [generations.claim(db, s) for s in ids]
    assert _race(5, lambda i: generations.run_source(pg.factory, ids[i], tokens[i])) == ["success"] * 5
    monkeypatch.setattr(publication, "_lock", threading.Semaphore(8))   # as if in separate processes
    _race(4, lambda i: publication.publish_list(pg.factory, lists[i % 2]))
    publication.publish_dirty(pg.factory)
    assert len(values(pg, "x")) == 7000 and values(pg, "x") == values(pg, "y")


def test_feed_is_served_while_a_refresh_fails(pg, feeds):
    lid = make_list(pg, "L")
    sid = make_source(pg, "s", [lid])
    feeds.routes["/s"] = "1.1.1.1\n"
    refresh(pg, sid)
    seen = []

    def failing(request):
        seen.append(ip_feed(pg, "L").text)     # fetched while the run is in progress
        raise RuntimeError("boom")
    feeds.routes["/s"] = failing
    assert refresh(pg, sid) == {sid: "failed"} and seen == ["1.1.1.1\n"] and values(pg, "L") == ["1.1.1.1"]


def test_recovery_fences_a_stalled_worker(pg, feeds):
    from datetime import timedelta

    from app.db import utcnow
    from app.intel.models import IntelSource
    lid = make_list(pg, "L")
    sid = make_source(pg, "s", [lid])
    feeds.routes["/s"] = "1.1.1.1\n"
    refresh(pg, sid)

    def stalled(request):
        with pg.factory() as db:
            db.get(IntelSource, sid).lease_expires_at = utcnow() - timedelta(seconds=1)
            db.commit()
        assert sum(_race(4, lambda i: generations.recover_interrupted(pg.factory))) >= 1
        return __import__("httpx").Response(200, content="9.9.9.9\n")
    feeds.routes["/s"] = stalled
    assert refresh(pg, sid) == {sid: "failed"} and values(pg, "L") == ["1.1.1.1"]


# ---------------------------------------------------------------- scale (opt-in)
def _rss_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024


def _timed(label, fn):
    t = time.monotonic()
    out = fn()
    print(f"\n  SCALE {label}: {time.monotonic() - t:.1f} s (process peak RSS so far {_rss_mb()} MB)")
    return out


@pytest.mark.skipif(not SCALE, reason="EDL_INTEL_SCALE=1 is not set")
def test_scale_one_source_of_100k(pg, feeds):
    print(f"\n  SCALE baseline peak RSS {_rss_mb()} MB")
    lists = [make_list(pg, f"l{i}") for i in range(3)]
    sid = make_source(pg, "big", lists)
    body = _ips(0, 100_000)
    feeds.routes["/big"] = body
    assert _timed("100k initial refresh + 3 lists", lambda: refresh(pg, sid)) == {sid: "success"}
    assert _timed("100k identical refresh", lambda: refresh(pg, sid)) == {sid: "success"}
    feeds.routes["/big"] = _ips(50_000, 100_000)
    assert _timed("100k replacement (50k in, 50k out) + 3 lists", lambda: refresh(pg, sid)) == {sid: "success"}
    run = last_run(pg, sid)
    assert (run["indicators_added"], run["indicators_removed"]) == (50_000, 50_000)
    r = _timed("first download of a 100k feed", lambda: ip_feed(pg, "l0"))
    assert r.text.count("\n") == 100_000
    assert _timed("conditional request", lambda: ip_feed(pg, "l0", headers={"If-None-Match": r.headers["etag"]})
                  ).status_code == 304
    feeds.routes["/big"] = "1.1.1.1\n"
    assert _timed("withdraw 100k down to 1", lambda: refresh(pg, sid)) == {sid: "success"}
    assert values(pg, "l2") == ["1.1.1.1"]


@pytest.mark.skipif(not SCALE, reason="EDL_INTEL_SCALE=1 is not set")
def test_scale_one_million_unique_fifty_sources_ten_lists(pg, feeds):
    print(f"\n  SCALE baseline peak RSS {_rss_mb()} MB")
    lists = [make_list(pg, f"l{i}") for i in range(10)]
    # 50 sources of 40k; each shares half of its feed with the next: ~1.02 M unique, 2 M memberships.
    # List i takes five sources; list 0 takes all fifty (a million-line list).
    ids = []
    for n in range(50):
        ids.append(make_source(pg, f"s{n}", sorted({lists[0], lists[1 + n % 9]})))
        feeds.routes[f"/s{n}"] = (lambda n: lambda request: __import__("httpx").Response(
            200, content=_ips(n * 20_000, 40_000)))(n)
    results = _timed("50 sources x 40k, first load + publication",
                     lambda: intel_engine.run_once())
    assert list(results.values()) == ["success"] * 50
    with pg.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM intel_indicators")).scalar() == 1_020_000
    assert ip_feed(pg, "l0").text.count("\n") == 1_020_000
    assert _timed("one 40k refresh with 1M indicators stored (2 lists rebuilt)",
                  lambda: refresh(pg, ids[7])) == {ids[7]: "success"}
    feeds.routes["/s7"] = _ips(2_000_000, 40_000)
    assert _timed("40k replaced entirely (2 lists rebuilt)", lambda: refresh(pg, ids[7])) == {ids[7]: "success"}
    _timed("overview statistics", lambda: __import__("app.intel.health").intel.health.overview(pg.factory()))
