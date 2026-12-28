"""DNSBL scans: membership, union with other sources, caching, outages, recovery, API, pages, security."""
import logging
from datetime import timedelta

import dns.resolver
import pytest
from sqlalchemy import select, update

from app import config, keytool, settings_store
from app import db as dbmod
from app.db import utcnow
from app.intel import generations
from app.intel.dnsbl import scan
from app.intel.models import IntelDnsblResult, IntelSource, IntelSourceGeneration, IntelSourceRun
from app.intel.scheduler import due_sources, intel_engine
from conftest import KEY, login, ui_post
from dnsbl_helpers import (ZONE, bl, cache, expire, feed_source, make_provider, rescan, set_feed)  # noqa: F401
from intel_helpers import api, feeds, ip_feed, make_list, make_source, refresh, values  # noqa: F401

A, B, C = "93.184.216.1", "93.184.216.2", "93.184.216.3"


@pytest.fixture
def world(client, feeds, bl):
    """Feed "f" (in no list) reports A, B, C; the provider lists A and B into list "bad"."""
    bad = make_list(client, "bad")
    f = feed_source(client, feeds, "f", [A, B, C])
    bl.listed = {A: "127.0.0.2", B: "127.0.0.2"}
    pid = make_provider(client, lists=[bad])
    assert intel_engine.run_once() == {pid: "success"}
    return client, pid, f, bad


def published(c, name="bad"):
    return values(c, name)


def runs(c, pid):
    return api(c, "GET", f"/dnsbl/{pid}/runs")["runs"]


# ------------------------------------------------------------------ membership
def test_positive_creates_membership_and_provenance(world, bl):
    c, pid, _, _ = world
    assert published(c) == [A, B] and bl.asked() == [A, B, C]
    reports = {r["source"]: r for r in api(c, "GET", f"/indicators/{A}")["sources"]}
    assert reports["bl"]["dnsbl"]["response_code"] == "127.0.0.2" and set(reports) == {"f", "bl"}
    last = runs(c, pid)[0]
    assert (last["dnsbl_candidates"], last["dnsbl_queried"], last["dnsbl_positive"], last["dnsbl_negative"],
            last["dnsbl_unknown"]) == (3, 3, 2, 1, 0)


def test_txt_explanation_is_recorded(client, feeds, bl):
    feed_source(client, feeds, "f", [A])
    bl.listed, bl.txt = {A: "127.0.0.2"}, {A: "spam source"}
    pid = make_provider(client, query_txt=True)
    intel_engine.run_once()
    assert cache(pid)[A].txt == "spam source"


def test_negative_withdraws_only_this_providers_contribution(client, feeds, bl):
    both = make_list(client, "both")
    only = make_list(client, "only")
    feed_source(client, feeds, "f", [A, B], [both])
    bl.listed = {A: "127.0.0.2", B: "127.0.0.2"}
    pid = make_provider(client, lists=[both, only])
    intel_engine.run_once()
    assert values(client, "only") == [A, B]
    del bl.listed[A]
    expire(pid)
    assert rescan(client, pid) == "success"
    assert values(client, "only") == [B] and values(client, "both") == [A, B]     # the feed still supports A


@pytest.mark.parametrize("failure", ["timeout", "servfail", "refused-code", "malformed", "outside-loopback",
                                     "unexpected-code", "nodata", "exception"])
def test_unknown_preserves_the_previous_positive(world, bl, failure):
    c, pid, _, _ = world
    bl.broken[A] = {"timeout": dns.exception.Timeout, "servfail": dns.resolver.NoNameservers,
                    "refused-code": "127.255.255.254", "malformed": "not-an-address", "outside-loopback": "10.1.1.1",
                    "unexpected-code": "127.0.0.9", "nodata": dns.resolver.NoAnswer, "exception": OSError}[failure]
    expire(pid)
    assert rescan(c, pid) == "success"
    assert published(c) == [A, B]
    row = cache(pid)[A]
    assert row.state == "positive" and row.response_code == "127.0.0.2" and row.last_error
    assert row.expires_at.replace(tzinfo=None) < (utcnow() + timedelta(seconds=901)).replace(tzinfo=None)
    assert runs(c, pid)[0]["dnsbl_unknown"] == 1
    assert api(c, "GET", f"/dnsbl/{pid}/health")["status"] == "degraded"


def test_unknown_is_never_clean_for_a_new_address(world, bl, feeds):
    c, pid, f, _ = world
    new = "93.184.216.9"
    bl.broken[new] = dns.exception.Timeout
    set_feed(c, feeds, f, "f", [A, B, C, new])
    assert rescan(c, pid) == "success"
    assert cache(pid)[new].state == "unknown" and published(c) == [A, B]


@pytest.mark.parametrize("mode", ["timeout", "servfail", "nxdomain"])
def test_outage_changes_nothing(world, bl, mode):
    """A dead zone answering NXDOMAIN is the dangerous case: the RFC 5782 test entry catches it."""
    c, pid, _, _ = world
    etag = ip_feed(c, "bad").headers["etag"]
    bl.mode = mode
    expire(pid)
    bl.asked()
    assert rescan(c, pid) == "failed"
    assert bl.asked() == []                                    # no candidate was even asked about
    assert ip_feed(c, "bad").headers["etag"] == etag and published(c) == [A, B]
    assert {v: r.state for v, r in cache(pid).items()} == {A: "positive", B: "positive", C: "negative"}
    health = api(c, "GET", f"/dnsbl/{pid}/health")
    assert health["status"] == "unavailable" and "health check failed" in health["last_error"]
    assert health["recent_failures"]
    bl.mode = None
    assert rescan(c, pid) == "success" and published(c) == [A, B]


def test_provider_dying_during_a_batch_discards_its_negatives(world, bl):
    c, pid, _, _ = world
    bl.hook = lambda address: setattr(bl, "mode", "nxdomain") if address == A else None
    expire(pid)
    assert rescan(c, pid) == "failed"
    assert published(c) == [A, B] and cache(pid)[A].state == "positive" and cache(pid)[B].state == "positive"


def test_without_a_health_check_a_batch_of_failures_still_aborts(client, feeds, bl):
    addresses = [f"93.184.216.{i}" for i in range(1, 31)]
    feed_source(client, feeds, "f", addresses)
    bl.listed = dict.fromkeys(addresses, "127.0.0.2")
    pid = make_provider(client, test_point_v4=False)
    intel_engine.run_once()
    bl.broken = dict.fromkeys(addresses, dns.exception.Timeout)     # the random-name probe still answers
    expire(pid)
    assert rescan(client, pid) == "failed"
    assert "every query in a batch failed" in api(client, "GET", f"/dnsbl/{pid}/health")["last_error"]
    assert all(r.last_error is None for r in cache(pid).values())


def test_first_scan_that_confirms_nothing_publishes_nothing(client, feeds, bl):
    lid = make_list(client, "bad")
    feed_source(client, feeds, "f", [A])
    bl.broken[A] = dns.exception.Timeout
    pid = make_provider(client, lists=[lid])
    assert intel_engine.run_once() == {pid: "failed"}
    assert ip_feed(client, "bad").status_code == 503


def test_disabled_provider_stops_contributing_and_reenabling_restores(world, bl):
    c, pid, _, _ = world
    api(c, "POST", f"/dnsbl/{pid}/disable")
    bl.asked()
    intel_engine.run_once()
    assert published(c) == [] and bl.asked() == []
    assert len(cache(pid)) == 3                                   # history kept
    bl.mode = "timeout"                                          # restored even while the provider is down
    api(c, "POST", f"/dnsbl/{pid}/enable")
    intel_engine.run_once()
    assert published(c) == [A, B]


def test_new_provider_is_disabled_and_sends_nothing(client, feeds, bl):
    feed_source(client, feeds, "f", [A])
    r = client.post("/v1/intel/dnsbl", json={"name": "x", "zone": ZONE, "positive_codes": ["127.0.0.2"]},
                    headers=KEY)
    assert r.json()["enabled"] is False and r.json()["health"]["status"] == "disabled"
    assert intel_engine.run_once() == {} and bl.queries == []


# ------------------------------------------------------------------ candidates
def test_candidate_selection(client, feeds, bl):
    f = feed_source(client, feeds, "f", [A, "93.184.217.0/24", "2606:4700::1", "2606:4700:10::/48"])
    feed_source(client, feeds, "g", [A, B])                    # A twice: asked once
    off = feed_source(client, feeds, "off", [C])
    api(client, "PATCH", f"/sources/{off}", {"enabled": False})
    pid = make_provider(client)
    intel_engine.run_once()
    assert bl.asked() == [A, B]                                # no CIDRs, no IPv6, no disabled source
    api(client, "PATCH", f"/dnsbl/{pid}", {"ipv6": True, "ipv4": False})
    intel_engine.run_once()
    assert bl.asked() == ["2606:4700::1"] and f


def test_a_dnsbl_result_cannot_keep_itself_as_a_candidate(world, bl, feeds):
    c, pid, f, _ = world
    set_feed(c, feeds, f, "f", [B, C])
    bl.asked()
    expire(pid)
    assert rescan(c, pid) == "success"
    assert bl.asked() == [B, C] and published(c) == [B]
    assert cache(pid)[A].absent_since is not None
    set_feed(c, feeds, f, "f", [C])
    assert rescan(c, pid) == "success" and published(c) == []


def test_returning_candidate_is_asked_again_and_keeps_its_positive_meanwhile(world, bl, feeds):
    c, pid, f, _ = world
    set_feed(c, feeds, f, "f", [B, C])
    rescan(c, pid)
    bl.broken[A] = dns.exception.Timeout                        # not expired, but a new candidate again
    set_feed(c, feeds, f, "f", [A, B, C])
    bl.asked()
    assert rescan(c, pid) == "success"
    assert bl.asked() == [A] and published(c) == [A, B] and cache(pid)[A].absent_since is None


def test_cache_rows_of_departed_candidates_are_purged(world, feeds, monkeypatch):
    c, pid, f, _ = world
    set_feed(c, feeds, f, "f", [B, C])
    rescan(c, pid)
    monkeypatch.setattr(config.get_bootstrap(), "intel_dnsbl_cache_retention_days", 0)
    rescan(c, pid)
    assert sorted(cache(pid)) == [B, C]


# ------------------------------------------------------------------ caching
def test_valid_entries_are_not_asked_again_and_each_ttl_applies(world, bl):
    c, pid, _, _ = world
    bl.asked()
    assert rescan(c, pid) == "success" and bl.asked() == []
    rows = cache(pid)
    assert rows[C].expires_at - rows[C].queried_at == timedelta(seconds=86400)
    assert rows[A].expires_at - rows[A].queried_at == timedelta(seconds=21600)
    with dbmod.SessionLocal() as db:                       # only the positive ones expire
        db.execute(update(IntelDnsblResult).where(IntelDnsblResult.state == "positive").values(expires_at=utcnow()))
        db.commit()
    rescan(c, pid)
    assert bl.asked() == [A, B]


def test_unchanged_results_create_no_new_generation(world):
    c, pid, _, _ = world
    expire(pid)
    rescan(c, pid)
    assert len(api(c, "GET", f"/sources/{pid}/generations")["generations"]) == 1


@pytest.mark.parametrize("change", [{"positive_codes": ["127.0.0.2", "127.0.0.3"]}, {"query_txt": True},
                                    {"negative_ttl": 600}, {"zone": "other.example.org"}])
def test_configuration_change_asks_everything_again(world, bl, change, monkeypatch):
    c, pid, _, _ = world
    bl.asked()
    if "zone" in change:
        import dnsbl_helpers
        monkeypatch.setattr(dnsbl_helpers, "ZONE", change["zone"])
    api(c, "PATCH", f"/dnsbl/{pid}", change)
    intel_engine.run_once()
    assert bl.asked() == [A, B, C]


def test_new_candidate_is_the_only_query(world, bl, feeds):
    c, pid, f, _ = world
    set_feed(c, feeds, f, "f", [A, B, C, "93.184.216.4"])
    bl.asked()
    rescan(c, pid)
    assert bl.asked() == ["93.184.216.4"]


# ------------------------------------------------------------------ reliability
def test_interrupted_scan_publishes_nothing_partial_and_resumes(client, feeds, bl, monkeypatch):
    addresses = [f"93.184.216.{i}" for i in range(1, 26)]
    lid = make_list(client, "bad")
    f = feed_source(client, feeds, "f", addresses[:1])
    bl.listed = dict.fromkeys(addresses, "127.0.0.2")
    pid = make_provider(client, lists=[lid], max_concurrency=1)
    intel_engine.run_once()
    set_feed(client, feeds, f, "f", addresses)
    monkeypatch.setattr(config.get_bootstrap(), "intel_dnsbl_batch_size", 10)

    class Killed(BaseException):
        pass

    def die(address):
        if address == addresses[15]:
            raise Killed()
    bl.hook = die
    with dbmod.SessionLocal() as db:
        token = generations.claim(db, pid)
    with monkeypatch.context() as dead:                   # a dead process releases nothing
        dead.setattr(generations, "release", lambda *a: None)
        with pytest.raises(Killed):
            scan.run_scan(dbmod.SessionLocal, pid, token)
    assert values(client, "bad") == addresses[:1]                        # nothing partial
    assert len(cache(pid)) == 11                                          # first scan + the finished batch
    assert generations.recover_interrupted(dbmod.SessionLocal) == 0       # lease still live
    with dbmod.SessionLocal() as db:
        assert generations.claim(db, pid) is None and pid not in due_sources(db, 10, True)
        db.execute(update(IntelSource).where(IntelSource.id == pid)
                   .values(lease_expires_at=utcnow() - timedelta(seconds=1), fetch_requested=True))
        db.commit()
    assert generations.recover_interrupted(dbmod.SessionLocal) == 1       # as after a restart
    bl.hook = None
    bl.asked()
    assert intel_engine.run_once() == {pid: "success"}
    assert bl.asked() == sorted(addresses[11:]) and len(values(client, "bad")) == 25
    assert [r["status"] for r in runs(client, pid)][:2] == ["success", "failed"]


def test_scan_that_loses_its_lease_cannot_publish(world, bl, feeds):
    c, pid, f, _ = world

    def steal(address):
        with dbmod.SessionLocal() as db:
            db.execute(update(IntelSource).where(IntelSource.id == pid).values(lease_owner="someone-else"))
            db.commit()
    bl.hook = steal
    del bl.listed[A]
    expire(pid)
    with dbmod.SessionLocal() as db:
        token = generations.claim(db, pid)
    assert scan.run_scan(dbmod.SessionLocal, pid, token) == "failed"
    assert published(c) == [A, B]


def test_editing_the_provider_during_a_scan_discards_it(world, bl):
    c, pid, _, _ = world

    def edit(address):
        if address == A:
            api(c, "PATCH", f"/dnsbl/{pid}", {"positive_codes": ["127.0.0.5"]})
    bl.hook = edit
    expire(pid)
    assert rescan(c, pid) == "failed" and published(c) == [A, B]


def test_stop_and_time_limit_publish_nothing(world, bl, monkeypatch):
    c, pid, _, _ = world
    expire(pid)
    bl.hook = lambda address: intel_engine._stop.set() if address == A else None
    del bl.listed[B]
    assert rescan(c, pid) == "failed" and published(c) == [A, B]
    intel_engine._stop.clear()


def test_too_many_candidates_is_rejected_without_queries(world, bl, monkeypatch):
    c, pid, _, _ = world
    monkeypatch.setattr(config.get_bootstrap(), "intel_dnsbl_max_candidates", 2)
    bl.queries.clear()
    expire(pid)
    assert rescan(c, pid) == "rejected" and bl.queries == [] and published(c) == [A, B]


def test_one_provider_failing_blocks_neither_others_nor_feeds(client, feeds, bl):
    lid = make_list(client, "bad")
    f = feed_source(client, feeds, "f", [A], [lid])
    bl.listed = {A: "127.0.0.2"}
    broken = make_provider(client, "broken", positive_codes=["127.0.0.2"])
    good = make_provider(client, "good", lists=[lid])
    with dbmod.SessionLocal() as db:
        db.execute(update(IntelSource).where(IntelSource.id == broken).values(feed_url="gAAAA-unreadable"))
        db.commit()
    feeds.routes["/f"] = f"{A}\n{B}\n"
    api(client, "POST", f"/sources/{f}/fetch", expect=202)
    assert intel_engine.run_once() == {f: "success", broken: "failed", good: "success"}
    assert values(client, "bad") == [A, B]


# ------------------------------------------------------------------ API, pages, security
def test_api_crud_cache_health_and_test_query(world, bl):
    c, pid, _, lid = world
    got = api(c, "GET", f"/dnsbl/{pid}")
    assert got["zone"] == ZONE and got["health"]["status"] == "healthy" and got["cache"]["positive"] == 2
    assert got["health"]["last_successful_query"] and got["lists"][0]["id"] == lid
    assert api(c, "GET", f"/dnsbl/{pid}/cache?state=negative")["results"][0]["address"] == C
    before = len(cache(pid))
    assert api(c, "POST", f"/dnsbl/{pid}/test", {"address": "127.0.0.2"})["state"] == "positive"
    assert api(c, "POST", f"/dnsbl/{pid}/test", {"address": "8.8.8.8"})["state"] == "negative"
    assert len(cache(pid)) == before
    for bad in ("10.0.0.1", "fe80::1", "93.184.216.0/24", "evil.example.com", "127.0.0.3"):
        api(c, "POST", f"/dnsbl/{pid}/test", {"address": bad}, expect=422)
    api(c, "GET", "/dnsbl/999", expect=404)
    api(c, "DELETE", f"/dnsbl/{pid}")
    intel_engine.run_once()
    assert published(c) == []
    with dbmod.SessionLocal() as db:
        assert not db.scalars(select(IntelDnsblResult)).all()


def test_api_needs_the_key(client):
    assert client.get("/v1/intel/dnsbl").status_code == 401
    assert client.post("/v1/intel/dnsbl", json={}).status_code == 401


@pytest.mark.parametrize("bad", [{"zone": "10.in-addr.arpa"}, {"positive_codes": []}, {"positive_codes": ["1.1.1.1"]},
                                 {"negative_codes": ["127.0.0.2"]}, {"ipv4": False}, {"queries_per_second": 0},
                                 {"max_concurrency": 1000}, {"query_timeout": 600}, {"list_ids": [99]},
                                 {"refresh_interval_seconds": 1}, {"surprise": 1}])
def test_invalid_configuration_is_refused(client, bad):
    body = {"name": "x", "zone": ZONE, "positive_codes": ["127.0.0.2"], **bad}
    assert client.post("/v1/intel/dnsbl", json=body, headers=KEY).status_code == 422


def test_http_source_endpoints_do_not_handle_providers(world):
    c, pid, _, _ = world
    assert [s["name"] for s in api(c, "GET", "/sources")["sources"]] == ["f"]
    for method, path, body in (("GET", "", None), ("PATCH", "", {"enabled": False}), ("DELETE", "", None),
                               ("POST", "/fetch", None)):
        api(c, method, f"/sources/{pid}{path}", body, expect=404)
    login(c)
    assert c.get(f"/admin/intel/sources/{pid}").status_code == 404
    assert f"/admin/intel/sources/{pid}" not in c.get("/admin/intel/sources").text


def test_admin_pages(client, feeds, bl):
    lid = make_list(client, "bad")
    feed_source(client, feeds, "f", [A])
    bl.listed = {A: "127.0.0.2"}
    login(client)
    assert client.get("/admin/intel/dnsbl/new").status_code == 200
    form = {"name": "bl", "zone": ZONE, "positive_codes": "127.0.0.2, 127.0.0.3", "negative_codes": "",
            "refresh_interval_seconds": "3600", "query_timeout": "5", "max_concurrency": "5",
            "queries_per_second": "1000", "positive_ttl": "600", "negative_ttl": "600", "error_retry": "60",
            "ipv4": "on", "test_point_v4": "on", "list_ids": str(lid)}
    assert client.post("/admin/intel/dnsbl", data=form).status_code == 403        # no CSRF token
    bad = ui_post(client, "/admin/intel/dnsbl", **{**form, "zone": "nope"})
    assert bad.status_code == 422 and "not a valid DNSBL zone" in bad.text
    ui_post(client, "/admin/intel/dnsbl", **form)
    pid = api(client, "GET", "/dnsbl")["providers"][0]["id"]
    test = ui_post(client, f"/admin/intel/dnsbl/{pid}/test", address="127.0.0.2")
    assert "positive" in test.text
    assert ui_post(client, f"/admin/intel/dnsbl/{pid}/test", address="10.0.0.1").status_code == 422
    ui_post(client, f"/admin/intel/dnsbl/{pid}/toggle")
    ui_post(client, f"/admin/intel/dnsbl/{pid}/refresh")
    intel_engine.run_once()
    for page in ("/admin/intel/dnsbl", f"/admin/intel/dnsbl/{pid}", "/admin/intel/history", "/admin/intel",
                 "/admin/intel/lists"):
        assert client.get(page).status_code == 200
    html = client.get("/admin/intel/dnsbl").text
    assert "healthy" in html and "1 candidates, 1 queried" in html and "bad" in html
    ui_post(client, f"/admin/intel/dnsbl/{pid}/delete")
    assert api(client, "GET", "/dnsbl")["providers"] == []


def test_zone_keys_are_encrypted_masked_and_never_logged(client, feeds, bl, monkeypatch, caplog):
    import dnsbl_helpers
    key = "abcdefghij0123456789abcd"
    zone = f"{key}.zen.dq.example.net"
    monkeypatch.setattr(dnsbl_helpers, "ZONE", zone)
    feed_source(client, feeds, "f", [A])
    with caplog.at_level(logging.DEBUG):
        pid = make_provider(client, zone=zone)
        intel_engine.run_once()
        api(client, "PATCH", f"/dnsbl/{pid}", {"zone": "***.zen.dq.example.net", "description": "d"})
        bl.mode = "timeout"
        rescan(client, pid)
    login(client)
    pages = "".join(client.get(p).text for p in ("/admin/intel/dnsbl", f"/admin/intel/dnsbl/{pid}", "/admin/audit"))
    for text in (pages, str(api(client, "GET", "/dnsbl")), caplog.text):
        assert key not in text
    with dbmod.SessionLocal() as db:
        src = db.get(IntelSource, pid)
        assert key not in src.feed_url and settings_store.decrypt(src.feed_url)[0] == zone
    assert keytool.main(["status"]) == 0


def test_hostile_txt_is_escaped(client, feeds, bl):
    feed_source(client, feeds, "f", [A])
    bl.listed, bl.txt = {A: "127.0.0.2"}, {A: "<script>alert(1)</script>"}
    pid = make_provider(client, query_txt=True)
    intel_engine.run_once()
    login(client)
    bl.txt["127.0.0.2"] = "<script>alert(2)</script>"
    html = ui_post(client, f"/admin/intel/dnsbl/{pid}/test", address="127.0.0.2").text
    assert "<script>alert" not in html and "&lt;script&gt;" in html


def test_a_disabled_provider_is_never_sent_candidates(world, bl):
    c, pid, _, _ = world
    api(c, "POST", f"/dnsbl/{pid}/disable")
    expire(pid)
    bl.queries.clear()
    api(c, "POST", f"/dnsbl/{pid}/refresh", expect=409)
    with dbmod.SessionLocal() as db:                       # even with a stale request flag
        db.execute(update(IntelSource).where(IntelSource.id == pid).values(fetch_requested=True))
        db.commit()
    assert intel_engine.run_once() == {} and bl.queries == []
    login(c)
    ui_post(c, f"/admin/intel/dnsbl/{pid}/refresh")
    assert "enable the provider first" in c.get("/admin/intel/dnsbl").text and bl.queries == []


def test_disabling_during_a_scan_stops_the_queries(world, bl, monkeypatch):
    c, pid, _, _ = world
    monkeypatch.setattr(config.get_bootstrap(), "intel_dnsbl_batch_size", 1)
    bl.hook = lambda address: api(c, "POST", f"/dnsbl/{pid}/disable") if address == A else None
    expire(pid)
    bl.asked()
    assert rescan(c, pid) == "failed" and bl.asked() == [A]
    assert "disabled" in api(c, "GET", f"/dnsbl/{pid}/health")["last_error"]
