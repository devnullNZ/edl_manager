"""Correctness regressions (cache retention, health checks, first scan, rate limit) and the withdrawal limit."""
import logging
from datetime import timedelta

import dns.exception
import dns.resolver
import pytest
from sqlalchemy import select, update

from app import audit
from app import db as dbmod
from app.db import AuditLog, utcnow
from app.intel import generations
from app.intel.dnsbl import query, scan
from app.intel.models import IntelDnsblProvider, IntelDnsblResult, IntelSourceRun
from app.intel.scheduler import intel_engine
from conftest import login, ui_post
from dnsbl_helpers import (ZONE, bl, cache, expire, feed_source, make_provider, rescan, set_feed)  # noqa: F401
from intel_helpers import api, feeds, ip_feed, make_list, values  # noqa: F401

A, B, C = "93.184.216.1", "93.184.216.2", "93.184.216.3"
MANY = [f"93.184.216.{i}" for i in range(1, 11)]


def health(c, pid):
    return api(c, "GET", f"/dnsbl/{pid}/health")


def runs(c, pid):
    return api(c, "GET", f"/dnsbl/{pid}/runs")["runs"]


def contributed(c, pid):
    return api(c, "GET", f"/dnsbl/{pid}")["indicator_count"]


def age_departed(days=8):
    with dbmod.SessionLocal() as db:
        db.execute(update(IntelDnsblResult).where(IntelDnsblResult.absent_since.is_not(None))
                   .values(absent_since=utcnow() - timedelta(days=days)))
        db.commit()


@pytest.fixture
def one(client, feeds, bl):
    """Feed "f" (A, B); the provider lists A into list "bad"."""
    lid = make_list(client, "bad")
    f = feed_source(client, feeds, "f", [A, B])
    bl.listed = {A: "127.0.0.2"}
    pid = make_provider(client, lists=[lid])
    assert intel_engine.run_once() == {pid: "success"}
    return client, pid, f


# ------------------------------------------------------------------ cache retention
def test_returned_candidate_keeps_its_positive_through_a_long_outage(one, bl, feeds):
    c, pid, f = one
    bl.mode = "timeout"
    set_feed(c, feeds, f, "f", [B])
    assert rescan(c, pid) == "failed"
    set_feed(c, feeds, f, "f", [A, B])
    age_departed()
    assert rescan(c, pid) == "failed"
    assert cache(pid)[A].state == "positive" and cache(pid)[A].absent_since is None    # cleared without an answer
    bl.mode, bl.broken = None, {A: dns.exception.Timeout}
    assert rescan(c, pid) == "success" and values(c, "bad") == [A]


def test_failed_and_withheld_scans_never_purge(one, bl, feeds):
    c, pid, f = one
    api(c, "PATCH", f"/dnsbl/{pid}", {"max_withdrawal_percent": 20})
    set_feed(c, feeds, f, "f", [B])
    for mode, status in (("timeout", "failed"), (None, "rejected")):
        bl.mode = mode
        rescan(c, pid)
        age_departed(365)
        assert rescan(c, pid) == status and cache(pid)[A].state == "positive"


def test_feed_disable_and_reenable_during_an_outage(one, bl, feeds):
    c, pid, f = one
    bl.mode = "timeout"
    api(c, "PATCH", f"/sources/{f}", {"enabled": False})
    assert rescan(c, pid) == "failed"
    age_departed()
    api(c, "PATCH", f"/sources/{f}", {"enabled": True})
    assert rescan(c, pid) == "failed"
    assert cache(pid)[A].state == "positive" and contributed(c, pid) == 1


def test_retention_still_purges_departed_addresses_after_a_successful_scan(one, bl, feeds):
    c, pid, f = one
    set_feed(c, feeds, f, "f", [A])
    assert rescan(c, pid) == "success" and B in cache(pid)
    age_departed()
    assert rescan(c, pid) == "success" and set(cache(pid)) == {A}


# ------------------------------------------------------------------ health checks
def test_cached_test_entry_cannot_hide_a_dead_zone(one, bl):
    c, pid, _ = one
    bl.cached = {"127.0.0.2": "127.0.0.2"}
    bl.mode = "nxdomain"                                # zone lapsed: the resolver still has the test entry
    expire(pid)
    assert rescan(c, pid) == "failed" and values(c, "bad") == [A]
    assert "zone's own servers" in health(c, pid)["last_error"]


@pytest.mark.parametrize("mode", ["timeout", "servfail"])
def test_random_name_probe_exposes_dead_servers_in_resolver_mode(client, feeds, bl, mode):
    feed_source(client, feeds, "f", [A])
    pid = make_provider(client, health_check="resolver")
    bl.cached = {"127.0.0.2": "127.0.0.2"}
    bl.mode = mode
    assert intel_engine.run_once() == {pid: "failed"}


def test_wildcard_answer_to_the_random_name_fails(client, feeds, bl, monkeypatch):
    feed_source(client, feeds, "f", [A])
    pid = make_provider(client)
    real = bl.resolve

    def wildcard(name, rdtype, **kw):
        if name.startswith("hc-"):
            return [type("R", (), {"to_text": lambda s: "127.0.0.2"})()]
        return real(name, rdtype, **kw)
    monkeypatch.setattr(bl, "resolve", wildcard)
    assert intel_engine.run_once() == {pid: "failed"} and "a random name" in health(client, pid)["last_error"]


def test_every_probe_name_is_new(client, bl):
    seen = []

    class Spy:
        def resolve(self, name, rdtype, search=False):
            seen.append(name)
            raise dns.resolver.NXDOMAIN()
    for _ in range(3):
        query.probe(Spy(), ZONE, query.Rules(()))
    assert len(set(seen)) == 3 and all(n.endswith(f".{ZONE}.") for n in seen)


def test_configured_negative_code_is_respected(client, feeds, bl):
    feed_source(client, feeds, "f", [A])
    bl.broken = {"127.0.0.1": "127.0.0.9"}
    pid = make_provider(client, negative_codes=["127.0.0.9"])
    assert intel_engine.run_once() == {pid: "success"}


def test_listed_test_entry_needs_an_expected_code(client, feeds, bl):
    feed_source(client, feeds, "f", [A])
    pid = make_provider(client, positive_codes=["127.0.0.4"])     # 127.0.0.2 is not "any 127.x is fine"
    assert intel_engine.run_once() == {pid: "failed"}
    assert "answered 127.0.0.2" in health(client, pid)["last_error"]
    api(client, "PATCH", f"/dnsbl/{pid}", {"test_codes": ["127.0.0.2"]})
    assert rescan(client, pid) == "success"


@pytest.mark.parametrize("v4,v6", [(True, False), (False, True), (True, True)])
def test_families_are_checked_independently_and_gaps_reported(client, feeds, bl, caplog, v4, v6):
    feed_source(client, feeds, "f", [A])
    pid = make_provider(client, ipv6=True, test_point_v4=v4, test_point_v6=v6)
    with caplog.at_level(logging.WARNING):
        intel_engine.run_once()
    checked = {a for a in bl.queries if a and (a.startswith("127.") or a.startswith("::ffff:127."))}
    assert checked == ({"127.0.0.1", "127.0.0.2"} if v4 else set()) | \
        ({"::ffff:127.0.0.1", "::ffff:127.0.0.2"} if v6 else set())
    gaps = [f for f, on in ((4, v4), (6, v6)) if not on]
    assert health(client, pid)["warnings"] == [
        f"IPv{f} addresses are queried but there is no IPv{f} health check" for f in gaps]
    assert all(f"without an IPv{f} health check" in caplog.text for f in gaps)
    login(client)
    assert all(f"no IPv{f} health check" in client.get(f"/admin/intel/dnsbl/{pid}").text for f in gaps)


# ------------------------------------------------------------------ first scan
@pytest.mark.parametrize("listed,broken,status", [
    ({A: "127.0.0.2"}, {C: dns.exception.Timeout}, "success"),       # positive, negative, unknown
    ({}, {C: dns.exception.Timeout}, "success"),                    # negative, unknown
    ({}, {A: dns.exception.Timeout, B: dns.exception.Timeout}, "success"),
    ({}, {A: dns.exception.Timeout, B: dns.exception.Timeout, C: dns.exception.Timeout}, "failed")])
def test_first_scan(client, feeds, bl, listed, broken, status):
    feed_source(client, feeds, "f", [A, B, C])
    bl.listed, bl.broken = listed, broken
    pid = make_provider(client)
    assert intel_engine.run_once() == {pid: status}
    if status == "failed":
        assert "no usable responses" in health(client, pid)["last_error"]
    else:
        assert contributed(client, pid) == len(listed) and health(client, pid)["status"] == "degraded"


# ------------------------------------------------------------------ rate limit
def test_every_dns_request_takes_a_rate_limit_slot(client, feeds, bl, monkeypatch):
    feed_source(client, feeds, "f", [A, B, C])
    bl.listed = {A: "127.0.0.2", B: "127.0.0.2"}
    bl.txt = {A: "x", B: "y"}
    slots, sent = [], []
    wait, resolve = query.RateLimiter.wait, bl.resolve
    monkeypatch.setattr(query.RateLimiter, "wait", lambda self, stop: slots.append(1) or wait(self, stop))
    monkeypatch.setattr(bl, "resolve", lambda *a, **k: sent.append(a[:2]) or resolve(*a, **k))
    pid = make_provider(client, query_txt=True, ipv6=True, test_point_v6=True)
    assert intel_engine.run_once() == {pid: "success"}
    assert [t for _, t in sent].count("TXT") >= 2 and len(slots) == len(sent)
    api(client, "POST", f"/dnsbl/{pid}/test", {"address": "127.0.0.2"})
    assert len(slots) == len(sent)


def test_scans_and_test_queries_share_one_limiter():
    assert query.limiter_for(901, 5) is query.limiter_for(901, 5)
    assert query.limiter_for(901, 6) is not query.limiter_for(902, 6)


# ------------------------------------------------------------------ withdrawal protection
@pytest.fixture
def held(client, feeds, bl):
    """Ten listed addresses, limit 20%. List "bad" has the provider only, "both" also the feed."""
    bad, both = make_list(client, "bad"), make_list(client, "both")
    f = feed_source(client, feeds, "f", MANY, [both])
    bl.listed = dict.fromkeys(MANY, "127.0.0.2")
    pid = make_provider(client, lists=[bad, both], max_withdrawal_percent=20)
    assert intel_engine.run_once() == {pid: "success"} and values(client, "bad") == MANY
    return client, pid, f


def delist(bl, pid, n):
    for address in MANY[:n]:
        bl.listed.pop(address, None)
    expire(pid)


def test_the_default_limit_and_its_range(client, bl):
    body = {"name": "x", "zone": ZONE, "positive_codes": ["127.0.0.2"]}
    got = client.post("/v1/intel/dnsbl", json=body, headers={"X-API-Key": "k"}).json()
    assert got["max_withdrawal_percent"] == 20
    for bad in (-1, 101):
        api(client, "PATCH", f"/dnsbl/{got['id']}", {"max_withdrawal_percent": bad}, expect=422)
    assert api(client, "PATCH", f"/dnsbl/{got['id']}",
               {"max_withdrawal_percent": None})["max_withdrawal_percent"] is None


def test_a_withdrawal_at_the_limit_is_applied(held, bl):
    c, pid, _ = held
    delist(bl, pid, 2)
    assert rescan(c, pid) == "success" and contributed(c, pid) == 8
    assert runs(c, pid)[0]["dnsbl_withdrawn"] == 2


def test_excessive_withdrawal_is_rejected_and_stays_rejected(held, bl):
    c, pid, _ = held
    etag = ip_feed(c, "bad").headers["etag"]
    delist(bl, pid, 6)
    assert rescan(c, pid) == "rejected"
    bl.asked()
    for _ in range(3):                                   # the negatives are cached now
        assert rescan(c, pid) == "rejected"
    assert bl.asked() == []
    assert ip_feed(c, "bad").headers["etag"] == etag and contributed(c, pid) == 10
    last = runs(c, pid)[0]
    assert (last["dnsbl_baseline"], last["dnsbl_withdrawn"], last["dnsbl_withdrawn_absent"]) == (10, 6, 0)
    assert "60.0%" in last["error_message"] and health(c, pid)["status"] == "rejected"
    pending = health(c, pid)["pending_withdrawal"]
    assert pending["run_id"] == last["id"] and pending["percent"] == 60.0 and not pending["accepted"]
    got = api(c, "GET", f"/dnsbl/{pid}/runs/{last['id']}/withdrawals")
    assert sorted(r["address"] for r in got["results"]) == sorted(MANY[:6])
    assert {v.state for k, v in cache(pid).items() if k in MANY[:6]} == {"negative"}     # kept, not cleared
    # only the latest rejected run keeps its address list
    api(c, "GET", f"/dnsbl/{pid}/runs/{runs(c, pid)[1]['id']}/withdrawals", expect=404)


def test_operator_acceptance_applies_without_requerying_and_is_audited(held, bl):
    c, pid, _ = held
    delist(bl, pid, 6)
    rescan(c, pid)
    run = health(c, pid)["pending_withdrawal"]["run_id"]
    bl.asked()
    api(c, "POST", f"/dnsbl/{pid}/runs/{run}/accept", expect=202)
    assert intel_engine.run_once() == {pid: "success"}
    assert bl.asked() == [] and contributed(c, pid) == 4 and values(c, "bad") == MANY[6:]
    assert values(c, "both") == MANY                       # the feed still supports all of them
    assert runs(c, pid)[0]["dnsbl_accepted_run"] == run and health(c, pid)["pending_withdrawal"] is None
    login(c)
    page = c.get("/admin/audit").text
    assert "intel.dnsbl.accept_withdrawal" in page and f"run {run}: 6 of 10" in page
    api(c, "POST", f"/dnsbl/{pid}/runs/{run}/accept", expect=409)        # used once
    delist(bl, pid, 10)
    assert rescan(c, pid) == "rejected"                                  # it does not cover the next one


def reject(c, pid, bl, n=6):
    delist(bl, pid, n)
    assert rescan(c, pid) == "rejected"
    return health(c, pid)["pending_withdrawal"]["run_id"]


def accept(c, pid, run, expect=202):
    return api(c, "POST", f"/dnsbl/{pid}/runs/{run}/accept", expect=expect)


def row(model, pid, run=None):
    with dbmod.SessionLocal() as db:
        return db.get(model, run if run is not None else pid)


def test_acceptance_applies_exactly_the_reviewed_set_without_any_dns(held, bl):
    c, pid, _ = held
    run = reject(c, pid, bl)
    stored = row(IntelSourceRun, pid, run)
    assert stored.dnsbl_withdrawn_hash == scan.set_hash(MANY[:6])
    accept(c, pid, run)
    expire(pid)                                              # even with every answer out of date
    bl.queries.clear()
    bl.mode = "timeout"                                      # and the provider gone
    assert intel_engine.run_once() == {pid: "success"}
    assert bl.queries == [] and values(c, "bad") == MANY[6:]
    after = row(IntelSourceRun, pid, run)
    assert after.dnsbl_withdrawn_hash == stored.dnsbl_withdrawn_hash and after.status == "rejected"


def test_new_negatives_after_rejection_are_not_swept_in(held, bl):
    c, pid, _ = held
    run = reject(c, pid, bl, 4)
    accept(c, pid, run)
    delist(bl, pid, 10)                                      # things got worse before the run started
    bl.queries.clear()
    assert intel_engine.run_once() == {pid: "success"} and bl.queries == []
    assert contributed(c, pid) == 6                          # the four reviewed, nothing more
    assert rescan(c, pid) == "rejected" and contributed(c, pid) == 6


def test_a_different_set_at_apply_time_discards_the_acceptance(held, bl, feeds):
    c, pid, f = held
    run = reject(c, pid, bl, 4)
    accept(c, pid, run)
    etag = ip_feed(c, "bad").headers["etag"]
    feeds.routes["/f"] = "".join(a + "\n" for a in MANY[:9])   # one more would now leave: within 20%, not reviewed
    api(c, "POST", f"/sources/{f}/fetch", expect=202)
    assert intel_engine.run_once() == {f: "success", pid: "rejected"}
    assert ip_feed(c, "bad").headers["etag"] == etag and contributed(c, pid) == 10
    assert "no longer the one accepted" in health(c, pid)["last_error"]
    assert health(c, pid)["pending_withdrawal"] is None and row(IntelDnsblProvider, pid).approved_run_id is None
    accept(c, pid, run, expect=409)                          # the old run cannot be used again
    assert intel_engine.run_once() == {pid: "rejected"}      # the queued normal scan asks for a new review
    newer = health(c, pid)["pending_withdrawal"]
    assert newer["run_id"] != run and newer["withdrawn"] == 5
    accept(c, pid, newer["run_id"])
    assert intel_engine.run_once() == {pid: "success"} and contributed(c, pid) == 5


@pytest.mark.parametrize("change", [{"max_withdrawal_percent": 30}, {"queries_per_second": 500},
                                    {"positive_codes": ["127.0.0.2", "127.0.0.3"]}, {"list_ids": []},
                                    {"health_check": "resolver"}])
def test_a_setting_change_voids_the_rejected_run(held, bl, change):
    c, pid, _ = held
    run = reject(c, pid, bl)
    api(c, "PATCH", f"/dnsbl/{pid}", change)
    accept(c, pid, run, expect=409)
    assert health(c, pid)["pending_withdrawal"] is None


@pytest.mark.parametrize("change", [{"max_withdrawal_percent": 90}, {"enabled": False}])
def test_a_setting_change_voids_an_acceptance_already_given(held, bl, change):
    c, pid, _ = held
    run = reject(c, pid, bl)
    accept(c, pid, run)
    api(c, "PATCH", f"/dnsbl/{pid}", change)
    assert row(IntelDnsblProvider, pid).approved_run_id is None
    bl.queries.clear()
    intel_engine.run_once()
    assert row(IntelDnsblProvider, pid).approved_run_id is None
    assert [r for r in runs(c, pid) if r["dnsbl_accepted_run"]] == []


def test_renaming_does_not_void_an_acceptance(held, bl):
    c, pid, _ = held
    run = reject(c, pid, bl)
    accept(c, pid, run)
    api(c, "PATCH", f"/dnsbl/{pid}", {"name": "renamed", "description": "d"})
    assert intel_engine.run_once() == {pid: "success"} and contributed(c, pid) == 4


def test_duplicate_and_superseded_approvals_are_refused(held, bl):
    c, pid, _ = held
    old = reject(c, pid, bl)
    assert rescan(c, pid) == "rejected"
    new = health(c, pid)["pending_withdrawal"]["run_id"]
    accept(c, pid, old, expect=409)                          # only the scan that was last judged
    accept(c, pid, new)
    accept(c, pid, new, expect=409)
    accept(c, pid, 999999, expect=409)
    assert row(IntelSourceRun, pid, old).dnsbl_withdrawn_hash   # every rejected scan keeps its hash
    login(c)
    assert c.get("/admin/audit").text.count("intel.dnsbl.accept_withdrawal_set") == 1


def test_no_approval_while_a_scan_holds_the_provider(held, bl):
    c, pid, _ = held
    run = reject(c, pid, bl)
    with dbmod.SessionLocal() as db:
        assert generations.claim(db, pid)
    accept(c, pid, run, expect=409)


def test_audit_holds_administrator_time_scan_and_every_address(client, feeds, bl):
    many = [f"93.184.{i // 250}.{i % 250 + 1}" for i in range(600)]
    feed_source(client, feeds, "f", many)
    bl.listed = dict.fromkeys(many, "127.0.0.2")
    pid = make_provider(client, max_withdrawal_percent=20)
    intel_engine.run_once()
    bl.listed = {}
    expire(pid)
    assert rescan(client, pid) == "rejected"
    run = health(client, pid)["pending_withdrawal"]["run_id"]
    login(client)
    ui_post(client, f"/admin/intel/dnsbl/{pid}/accept/{run}")
    with dbmod.SessionLocal() as db:
        entries = db.scalars(select(AuditLog).where(AuditLog.action.like("intel.dnsbl.accept%"))
                             .order_by(AuditLog.id)).all()
    summary, parts = entries[0], entries[1:]
    assert len(parts) > 1 and all(e.actor and e.actor != "api-key" and e.target == "bl" and e.ts and
                                  len(e.detail) <= 4000 for e in entries), [e.actor for e in entries]
    assert f"run {run}: 600 of 600" in summary.detail and scan.set_hash(many) in summary.detail
    recorded = [a for p in parts for a in p.detail.split(": ", 1)[1].split(", ")]
    assert sorted(recorded) == sorted(many)


def test_acceptance_is_audited_even_with_general_audit_logging_off(held, bl, monkeypatch):
    c, pid, _ = held
    run = reject(c, pid, bl)
    monkeypatch.setattr(audit, "record", lambda *a, **k: False)
    accept(c, pid, run)
    with dbmod.SessionLocal() as db:
        assert db.scalar(select(AuditLog.actor).where(AuditLog.action == "intel.dnsbl.accept_withdrawal")) == "api-key"


def test_api_acceptance_is_attributed_to_the_shared_key_whatever_the_request_claims(held, bl):
    c, pid, _ = held
    run = reject(c, pid, bl)
    r = c.post(f"/v1/intel/dnsbl/{pid}/runs/{run}/accept?actor=mallory", json={"actor": "mallory"},
               headers={"X-API-Key": "k", "X-Actor": "mallory", "X-Forwarded-User": "mallory",
                        "Authorization": "Basic bWFsbG9yeTp4"})
    assert r.status_code == 202
    with dbmod.SessionLocal() as db:
        entries = db.scalars(select(AuditLog).where(AuditLog.action.like("intel.dnsbl.accept%"))).all()
    assert entries and all((e.actor, e.kind) == ("api-key", "admin") and e.ip and e.ts for e in entries)
    assert not any("mallory" in f"{e.actor}{e.target}{e.detail}" for e in entries)


def test_existing_providers_keep_their_limit(held, bl):
    c, pid, _ = held
    for limit in (None, 55):
        api(c, "PATCH", f"/dnsbl/{pid}", {"max_withdrawal_percent": limit})
        api(c, "PATCH", f"/dnsbl/{pid}", {"description": str(limit)})
        api(c, "POST", f"/dnsbl/{pid}/disable")
        api(c, "POST", f"/dnsbl/{pid}/enable")
        assert api(c, "GET", f"/dnsbl/{pid}")["max_withdrawal_percent"] == limit


def test_a_blank_field_on_the_page_disables_the_limit(held, bl):
    c, pid, _ = held
    login(c)
    form = {"name": "bl", "zone": ZONE, "positive_codes": "127.0.0.2", "enabled": "on", "ipv4": "on",
            "test_point_v4": "on", "queries_per_second": "10000", "refresh_interval_seconds": "3600",
            "query_timeout": "5", "max_concurrency": "5", "positive_ttl": "600", "negative_ttl": "600",
            "error_retry": "60", "health_check": "authoritative", "max_withdrawal_percent": ""}
    assert ui_post(c, f"/admin/intel/dnsbl/{pid}", **form).status_code == 303
    assert api(c, "GET", f"/dnsbl/{pid}")["max_withdrawal_percent"] is None
    delist(bl, pid, 10)
    assert rescan(c, pid) == "success" and contributed(c, pid) == 0


def test_a_recovered_provider_clears_the_pending_withdrawal(held, bl):
    c, pid, _ = held
    delist(bl, pid, 6)
    rescan(c, pid)
    run = health(c, pid)["pending_withdrawal"]["run_id"]
    bl.listed = dict.fromkeys(MANY, "127.0.0.2")
    expire(pid)
    assert rescan(c, pid) == "success" and health(c, pid)["pending_withdrawal"] is None
    api(c, "POST", f"/dnsbl/{pid}/runs/{run}/accept", expect=409)


def test_addresses_leaving_the_feeds_count_too(held, bl, feeds):
    c, pid, f = held
    set_feed(c, feeds, f, "f", MANY[:5])
    assert rescan(c, pid) == "rejected" and values(c, "bad") == MANY
    assert values(c, "both") == MANY
    pending = health(c, pid)["pending_withdrawal"]
    assert (pending["left_feeds"], pending["not_listed"]) == (5, 0)


def test_other_providers_are_unaffected(held, bl):
    c, pid, _ = held
    other = make_provider(c, "other", max_withdrawal_percent=None)
    intel_engine.run_once()
    delist(bl, pid, 6)
    expire(other)
    api(c, "POST", f"/dnsbl/{other}/refresh", expect=202)
    api(c, "POST", f"/dnsbl/{pid}/refresh", expect=202)
    assert intel_engine.run_once() == {pid: "rejected", other: "success"}
    assert contributed(c, pid) == 10 and contributed(c, other) == 4


def test_failed_activation_preserves_publication_and_the_acceptance(held, bl, monkeypatch):
    c, pid, _ = held
    etag = ip_feed(c, "bad").headers["etag"]
    delist(bl, pid, 6)
    rescan(c, pid)
    run = health(c, pid)["pending_withdrawal"]["run_id"]
    api(c, "POST", f"/dnsbl/{pid}/runs/{run}/accept", expect=202)

    def boom(*a, **k):
        raise RuntimeError("database went away")
    with monkeypatch.context() as broken:
        broken.setattr(generations, "_activate", boom)
        assert intel_engine.run_once() == {pid: "failed"}
    assert ip_feed(c, "bad").headers["etag"] == etag and contributed(c, pid) == 10
    assert rescan(c, pid) == "success" and contributed(c, pid) == 4


def test_admin_acceptance(held, bl):
    c, pid, _ = held
    delist(bl, pid, 6)
    rescan(c, pid)
    run = health(c, pid)["pending_withdrawal"]["run_id"]
    login(c)
    assert "withdrawal needs review" in c.get("/admin/intel/dnsbl").text
    assert "Accept withdrawing 6 addresses" in c.get(f"/admin/intel/dnsbl/{pid}").text
    assert MANY[0] in c.get(f"/admin/intel/dnsbl/{pid}/withdrawals/{run}").text
    assert c.post(f"/admin/intel/dnsbl/{pid}/accept/{run}").status_code == 403           # CSRF
    ui_post(c, f"/admin/intel/dnsbl/{pid}/accept/{run}")
    assert intel_engine.run_once() == {pid: "success"} and contributed(c, pid) == 4
