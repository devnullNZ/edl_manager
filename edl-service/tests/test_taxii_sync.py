"""Synchronisation: discovery, pagination, incremental and full retrieval, versions, revocation, expiry,
failures, and union with other sources."""
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import db as dbmod
from app.intel import fetch, generations
from app.intel.models import IntelSource, IntelTaxiiSource, IntelTaxiiValue
from app.intel.scheduler import intel_engine
from app.intel.taxii import sync as taxii_sync
from intel_helpers import api, feeds, make_list, make_source, refresh, values  # noqa: F401
from taxii_helpers import COLLECTION, ROOT, Taxii, ago, indicator, make_taxii, stamp, state, sync

A, B, C, D = "93.184.216.34", "93.184.216.35", "93.184.216.36", "93.184.216.37"


@pytest.fixture
def server(feeds):  # noqa: F811
    return Taxii(feeds)


@pytest.fixture
def lists(client):
    return make_list(client, "v4"), make_list(client, "v6", "ipv6")


def run(c, source_id):
    return api(c, "GET", f"/taxii/{source_id}/runs")["runs"][0]


def later(monkeypatch, **kw):
    """Move the clock of expiry and eligibility forward."""
    real = taxii_sync.utcnow
    monkeypatch.setattr(taxii_sync, "utcnow", lambda: real() + timedelta(**kw))


def test_sync_publishes_both_families_with_provenance(client, server, lists):
    server.put(indicator(1, A, confidence=80, labels=["malicious-activity"]), indicator(2, "93.184.216.0/28"),
               indicator(3, "2606:4700::1111"), indicator(4, "2606:4700:abcd::/48"),
               indicator(5, A),                                   # the same address in another object
               indicator(6, pattern="[domain-name:value = 'x.example.com']"), indicator(7, "10.0.0.1"),
               {"type": "malware", "id": "malware--x"})
    s = make_taxii(client, lists=lists)
    assert sync(client, s) == "success"
    assert values(client, "v4") == ["93.184.216.0/28", A]
    assert values(client, "v6") == ["2606:4700::1111", "2606:4700:abcd::/48"]
    stats = run(client, s)["taxii_stats"]
    assert (stats["mode"], stats["retrieved"], stats["processed"], stats["accepted"]) == ("full", 8, 7, 5)
    assert (stats["unsupported"], stats["invalid"], stats["ignored"]) == (1, 1, 1)
    got = api(client, "GET", f"/indicators/{A}")["sources"][0]["stix_objects"]
    assert [o["id"][-1] for o in got] == ["1", "5"] and got[0]["confidence"] == 80
    assert got[0]["labels"] == ["malicious-activity"]
    assert state(client, s)["objects"]["active"] == 5 and state(client, s)["health"]["status"] == "healthy"
    rejected = api(client, "GET", f"/taxii/{s}/objects?status=unsupported")["objects"]
    assert rejected[0]["reason"] == "domain indicator"


def test_pagination_with_and_without_next(client, server, lists):
    server.put(*[indicator(i, f"93.184.217.{i}") for i in range(1, 8)])
    s = make_taxii(client, lists=lists, page_size=3)
    assert sync(client, s) == "success"
    assert len(values(client, "v4")) == 7 and run(client, s)["taxii_stats"]["pages"] == 3
    assert [q.get("next") for q in server.queries] == [None, "3", "6"]
    server.use_next = False            # without next, completeness cannot be shown
    before = state(client, s)
    assert sync(client, s, full=True) == "failed"
    assert "cannot be shown to be complete" in state(client, s)["last_error"]
    assert state(client, s)["active_generation_id"] == before["active_generation_id"]


@pytest.mark.parametrize("document", [{"more": True, "next": "same", "objects": [{}]}, {"more": True, "objects": [{}]}])
def test_pagination_that_does_not_advance_fails(client, server, feeds, lists, document):
    server.headers = False
    feeds.routes[f"/api1/collections/{COLLECTION}/objects/"] = lambda r: server._json(document)
    s = make_taxii(client, lists=lists)
    assert sync(client, s) == "failed"
    assert state(client, s)["active_generation_id"] is None


def test_incremental_retrieval_applies_additions_changes_and_revocations(client, server, lists):
    server.put(indicator(1, A), indicator(2, B))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    first = state(client, s)["added_after"]
    server.queries.clear()
    server.put(indicator(3, C), indicator(2, D, modified="2026-02-01T00:00:00Z"))
    assert sync(client, s) == "success"
    assert values(client, "v4") == [A, C, D]                      # B was replaced by D
    assert server.queries[0]["added_after"] < first              # with the safety overlap
    stats = run(client, s)["taxii_stats"]
    assert stats["mode"] == "incremental" and stats["retrieved"] == 2
    server.put(indicator(1, A, revoked=True, modified="2026-03-01T00:00:00Z"))
    sync(client, s)
    assert values(client, "v4") == [C, D]
    assert state(client, s)["added_after"] > first
    # nothing new: no new generation
    before = state(client, s)["active_generation_id"]
    assert sync(client, s) == "success" and state(client, s)["active_generation_id"] == before


def test_revocation_is_final_and_old_versions_never_return(client, server, lists):
    server.put(indicator(1, A), indicator(2, B, modified="2026-02-01T00:00:00Z"))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    server.put(indicator(1, A, revoked=True, modified="2026-03-01T00:00:00Z"))
    sync(client, s)
    server.put(indicator(1, A), indicator(1, A, modified="2026-09-01T00:00:00Z"),   # replayed, then "newer"
               indicator(2, C))                                                     # older than stored
    sync(client, s)
    assert values(client, "v4") == [B]
    sync(client, s, full=True)
    assert values(client, "v4") == [B]


def test_within_one_retrieval_revocation_wins_whatever_the_order(client, server, lists):
    s = make_taxii(client, lists=lists)
    server.feeds.routes[f"/api1/collections/{COLLECTION}/objects/"] = lambda r: server._json({"objects": [
        indicator(1, A, revoked=True), indicator(1, A, modified="2026-09-01T00:00:00Z"),
        indicator(2, B, modified="2026-05-01T00:00:00Z"), indicator(2, C)]})
    sync(client, s)
    assert values(client, "v4") == [B]


def test_full_resync_withdraws_removed_objects_but_an_incremental_cannot(client, server, lists):
    server.put(indicator(1, A), indicator(2, B))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    server.drop(2)
    sync(client, s)
    assert values(client, "v4") == [A, B]
    assert sync(client, s, full=True) == "success"
    assert values(client, "v4") == [A] and state(client, s)["objects"]["absent"] == 1


def test_periodic_full_resync(client, server, lists, monkeypatch):
    server.put(indicator(1, A))
    s = make_taxii(client, lists=lists, full_resync_hours=24)
    sync(client, s)
    later(monkeypatch, hours=25)
    sync(client, s)
    assert run(client, s)["taxii_stats"]["mode"] == "full"


def test_without_date_added_headers_every_retrieval_is_full(client, server, lists):
    server.headers = False
    server.put(indicator(1, A))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    sync(client, s)
    assert run(client, s)["taxii_stats"]["mode"] == "full" and state(client, s)["added_after"] is None


def test_an_empty_or_shrunken_collection_does_not_silently_withdraw(client, server, lists):
    server.put(indicator(1, A), indicator(2, B))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    server.drop(1, 2)
    assert sync(client, s, full=True) == "rejected"
    assert values(client, "v4") == [A, B]
    api(client, "PATCH", f"/taxii/{s}", {"allow_empty": True})
    assert sync(client, s, full=True) == "success"
    assert values(client, "v4") == []


def test_change_protection_judges_unexplained_removals_only(client, server, lists):
    server.put(indicator(1, A), indicator(2, B))
    s = make_taxii(client, lists=lists, max_change_percent=10)
    sync(client, s)
    server.put(indicator(1, A, revoked=True, modified="2026-03-01T00:00:00Z"))
    assert sync(client, s, full=True) == "success"               # stated by the server: applied
    server.put(indicator(3, C))
    sync(client, s)                                               # incremental: nothing is unexplained
    server.drop(3)
    assert sync(client, s, full=True) == "rejected"
    assert values(client, "v4") == [B, C]


@pytest.mark.parametrize("failure", ["second page", "not json", "wrong type", "timeout", "too many",
                                     "too large", "unreadable"])
def test_a_failed_retrieval_changes_nothing(client, server, feeds, lists, failure):
    server.put(indicator(1, A), indicator(2, B))
    s = make_taxii(client, lists=lists, page_size=1)
    sync(client, s)
    before = state(client, s)
    server.put(indicator(1, A, revoked=True, modified="2026-03-01T00:00:00Z"), indicator(3, C))
    path = f"/api1/collections/{COLLECTION}/objects/"
    if failure == "second page":
        server.fail_after_pages = 1
    elif failure == "not json":
        feeds.routes[path] = httpx.Response(200, content="<html>", headers={"content-type": "application/taxii+json"})
    elif failure == "wrong type":
        feeds.routes[path] = httpx.Response(200, content="{}", headers={"content-type": "text/html"})
    elif failure == "timeout":
        feeds.routes[path] = httpx.ReadTimeout("x")
    elif failure == "too many":
        api(client, "PATCH", f"/taxii/{s}", {"max_objects": 1})
    elif failure == "too large":
        feeds.routes[path] = lambda r: server._json({"objects": [], "pad": "x" * 5000})
        api(client, "PATCH", f"/taxii/{s}", {"max_response_bytes": 2000})
    else:
        server.can_read = False
    assert sync(client, s) == "failed"
    after = state(client, s)
    assert values(client, "v4") == [A, B]
    assert after["active_generation_id"] == before["active_generation_id"]
    assert after["added_after"] == before["added_after"] and after["objects"] == before["objects"]


def test_a_failure_while_publishing_rolls_everything_back(client, server, lists, monkeypatch):
    server.put(indicator(1, A))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    before = state(client, s)
    server.put(indicator(2, B))

    def boom(*a, **kw):
        raise RuntimeError("disk full")
    monkeypatch.setattr(generations, "_activate", boom)
    assert sync(client, s) == "failed"
    after = state(client, s)
    assert (after["objects"], after["added_after"]) == (before["objects"], before["added_after"])
    with dbmod.SessionLocal() as db:
        assert db.query(IntelTaxiiValue).count() == 1
    monkeypatch.undo()


def test_restart_during_retrieval_resumes_from_the_old_position(client, server, lists):
    server.put(indicator(1, A))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    position = state(client, s)["added_after"]
    server.put(indicator(2, B))
    with dbmod.SessionLocal() as db:                       # a worker died mid-run: lease expired, run "running"
        from app.intel.models import IntelSourceRun
        token = generations.claim(db, s)
        db.add(IntelSourceRun(source_id=s, lease_token=token))
        db.get(IntelSource, s).lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    assert generations.recover_interrupted(dbmod.SessionLocal) == 1
    assert state(client, s)["added_after"] == position
    assert sync(client, s) == "success" and values(client, "v4") == [A, B]


def test_an_edit_during_retrieval_discards_the_run(client, server, feeds, lists):
    server.put(indicator(1, A))
    s = make_taxii(client, lists=lists)
    original = feeds.routes[f"/api1/collections/{COLLECTION}/objects/"]

    def edit_then_answer(request):
        api(client, "PATCH", f"/taxii/{s}", {"pattern_handling": "or_list"})
        return original(request)
    feeds.routes[f"/api1/collections/{COLLECTION}/objects/"] = edit_then_answer
    assert sync(client, s) == "failed"
    assert state(client, s)["objects"]["total"] == 0 and state(client, s)["full_resync_pending"]


# ---------------------------------------------------------------- validity times
def test_expired_and_future_indicators_are_not_published(client, server, lists):
    server.put(indicator(1, A, valid_until=ago(hours=1)), indicator(2, B, valid_from=ago(days=-1)),
               indicator(3, C, valid_until=ago(days=-30)))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    assert values(client, "v4") == [C]
    objects = state(client, s)["objects"]
    assert (objects["expired"], objects["not_yet_valid"], objects["active"]) == (1, 1, 1)


def test_expiry_and_valid_from_apply_without_any_retrieval(client, server, feeds, lists, monkeypatch):
    server.put(indicator(1, A, valid_until=stamp(datetime.now(timezone.utc) + timedelta(hours=1))),
               indicator(2, B, valid_from=stamp(datetime.now(timezone.utc) + timedelta(hours=2))),
               indicator(3, C))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    assert values(client, "v4") == [A, C]
    synced = state(client, s)["health"]["last_successful_sync"]
    requests = len(feeds.requests)
    later(monkeypatch, hours=1, minutes=2)
    intel_engine.run_once()
    assert values(client, "v4") == [C]
    later(monkeypatch, hours=2)
    intel_engine.run_once()
    assert values(client, "v4") == [B, C]
    assert len(feeds.requests) == requests
    assert run(client, s)["taxii_stats"] == {"mode": "expiry"} and run(client, s)["indicators_added"] == 1
    assert state(client, s)["health"]["last_successful_sync"] == synced
    assert state(client, s)["health"]["last_run"]["mode"] == "full"


def test_expiry_applies_while_the_server_is_down_and_a_replay_cannot_undo_it(client, server, feeds, lists,
                                                                             monkeypatch):
    old = indicator(1, A, valid_until=stamp(datetime.now(timezone.utc) + timedelta(hours=1)))
    server.put(old, indicator(2, B))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    server.fail_after_pages = 0
    later(monkeypatch, hours=2)
    assert sync(client, s) == "failed"
    assert values(client, "v4") == [B]
    server.fail_after_pages = None
    server.put(old)
    sync(client, s)
    sync(client, s, full=True)
    assert values(client, "v4") == [B]


def test_expiry_of_a_disabled_source_is_applied_before_it_is_enabled(client, server, lists, monkeypatch):
    server.put(indicator(1, A, valid_until=stamp(datetime.now(timezone.utc) + timedelta(hours=1))))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    api(client, "POST", f"/taxii/{s}/disable")
    later(monkeypatch, hours=2)
    intel_engine.run_once()
    api(client, "POST", f"/taxii/{s}/enable")
    intel_engine.run_once()
    assert values(client, "v4") == []


# ---------------------------------------------------------------- union with other sources
def test_other_sources_keep_supporting_shared_addresses(client, server, feeds, lists, monkeypatch):
    other = Taxii(feeds, collection="second")
    feeds.routes[f"/api1/collections/{COLLECTION}/"] = server._json(server._collection())
    server.put(indicator(1, A), indicator(2, B, valid_until=stamp(datetime.now(timezone.utc) + timedelta(hours=1))))
    other.put(indicator(9, A))
    feeds.routes["/http"] = f"{B}\n{C}\n"
    one = make_taxii(client, lists=lists)
    two = make_taxii(client, "taxii2", lists=lists, collection_id="second")
    http = make_source(client, "http", lists[:1])
    sync(client, one)
    sync(client, two)
    refresh(client, http)
    assert values(client, "v4") == [A, B, C]
    server.put(indicator(1, A, revoked=True, modified="2026-03-01T00:00:00Z"))
    sync(client, one)
    later(monkeypatch, hours=2)
    intel_engine.run_once()
    assert values(client, "v4") == [A, B, C]           # A from the second collection, B from the HTTP feed
    assert [r["source"] for r in api(client, "GET", f"/indicators/{A}")["sources"]] == ["taxii2"]
    api(client, "DELETE", f"/taxii/{two}")
    intel_engine.run_once()
    assert values(client, "v4") == [B, C]
    with dbmod.SessionLocal() as db:
        assert db.get(IntelTaxiiSource, two) is None
        assert db.query(IntelTaxiiValue).filter_by(source_id=two).count() == 0


def test_changed_rules_reclassify_objects_that_did_not_change(client, server, lists):
    server.put(indicator(1, pattern=f"[ipv4-addr:value = '{A}' OR ipv4-addr:value = '{B}']"),
               indicator(2, "93.184.0.0/20"))
    s = make_taxii(client, lists=lists)
    sync(client, s)
    assert values(client, "v4") == ["93.184.0.0/20"]
    api(client, "PATCH", f"/taxii/{s}", {"pattern_handling": "or_list"})
    assert state(client, s)["full_resync_pending"]
    sync(client, s)
    assert values(client, "v4") == ["93.184.0.0/20", A, B]
    api(client, "PATCH", f"/taxii/{s}", {"min_prefix_v4": 24})
    assert state(client, s)["full_resync_pending"]
    sync(client, s)
    assert values(client, "v4") == [A, B]
    api(client, "PATCH", f"/taxii/{s}", {"pattern_handling": "single"})
    sync(client, s)
    assert values(client, "v4") == []
