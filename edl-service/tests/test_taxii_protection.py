"""Withdrawal protection and approval, credential isolation, extreme times and positions, pagination,
versions and the limits on what a retrieval may cost."""
import json
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import db as dbmod
from app.db import AuditLog
from app.intel.models import IntelTaxiiObject, IntelTaxiiPending, IntelTaxiiSource
from app.intel.scheduler import intel_engine
from app.intel.taxii import stix, sync as taxii_sync
from app.intel.validation import ValidationPolicy
from conftest import CSRF
from intel_helpers import api, feeds, make_list, values  # noqa: F401
from taxii_helpers import COLLECTION, ROOT, TYPE, Taxii, ago, indicator, make_taxii, stamp, state, sync

IPS = [f"93.184.216.{i}" for i in range(1, 101)]
NEWER = "2026-03-01T00:00:00Z"
OBJECTS = f"/api1/collections/{COLLECTION}/objects/"


@pytest.fixture
def server(feeds):  # noqa: F811
    return Taxii(feeds)


def setup(c, server, n=10, **kw):
    """A synchronised source with ``n`` addresses and the default 20% limit."""
    server.put(*[indicator(i, IPS[i]) for i in range(n)])
    body = {"max_withdrawal_percent": 20, **kw}
    s = make_taxii(c, lists=[make_list(c, "v4")], **body)
    assert sync(c, s) == "success"
    return s


def pending(c, s):
    return state(c, s)["health"]["pending_withdrawal"]


def accept(c, s, run_id, expect=202):
    return api(c, "POST", f"/taxii/{s}/runs/{run_id}/accept", expect=expect)


def later(monkeypatch, **kw):
    real = taxii_sync.utcnow
    monkeypatch.setattr(taxii_sync, "utcnow", lambda: real() + timedelta(**kw))


def revoke(server, *numbers):
    server.put(*[indicator(i, IPS[i], revoked=True, modified=NEWER) for i in numbers])


def soon(**kw):
    return stamp(datetime.now(timezone.utc) + timedelta(**kw))


# ---------------------------------------------------------------- withdrawal protection
def test_the_default_limit_is_20_percent_and_can_be_switched_off(client, server):
    a = api(client, "POST", "/taxii", {"name": "a", "feed_url": "https://taxii.example.net/taxii2/"})
    b = api(client, "POST", "/taxii", {"name": "b", "feed_url": "https://taxii.example.net/taxii2/",
                                        "max_withdrawal_percent": None})
    assert (a["max_withdrawal_percent"], b["max_withdrawal_percent"]) == (20, None)


@pytest.mark.parametrize("change, reason", [
    (dict(revoked=True), "revoked"),
    (dict(valid_until=ago(days=1)), "expiry_changed"),
    (dict(valid_until=soon(minutes=5)), "expiry_changed"),            # announced only now, about to happen
    (dict(valid_from=soon(days=30)), "replaced"),
    (dict(pattern="[domain-name:value = 'a.example.com']"), "unreadable"),
    (dict(pattern="[ipv4-addr:value = '10.0.0.1']"), "unreadable"),
    (dict(spec_version="2.0"), "unreadable"),
    (None, "missing"),
])
def test_every_way_of_withdrawing_is_held_and_nothing_is_applied(client, server, change, reason):
    s = setup(client, server)
    position = state(client, s)["added_after"]
    server.put(indicator(50, IPS[50]))
    if change is None:
        server.drop(0, 1, 2)
    else:
        server.put(*[indicator(i, IPS[i], modified=NEWER, **change) for i in range(3)])
    assert sync(client, s, full=change is None) == "rejected"
    assert values(client, "v4") == IPS[:10]                           # the addition is held too
    held = pending(client, s)
    assert (held["withdrawn"], held["baseline"], held["percent"], held["reasons"]) == (3, 10, 30.0, {reason: 3})
    assert state(client, s)["added_after"] == position and state(client, s)["objects"]["total"] == 10
    rows = api(client, "GET", f"/taxii/{s}/runs/{held['run_id']}/withdrawals")
    assert [r["address"] for r in rows["results"]] == IPS[:3] and {r["reason"] for r in rows["results"]} == {reason}


def test_under_the_limit_applies(client, server):
    s = setup(client, server)
    revoke(server, 0, 1)
    assert sync(client, s) == "success" and values(client, "v4") == IPS[2:10] and pending(client, s) is None


def test_a_later_expiry_that_is_far_off_is_not_a_withdrawal(client, server):
    s = setup(client, server)
    server.put(*[indicator(i, IPS[i], modified=NEWER, valid_until=soon(days=30)) for i in range(10)])
    assert sync(client, s) == "success" and len(values(client, "v4")) == 10


def test_announced_expiry_is_never_held(client, server, monkeypatch):
    server.put(*[indicator(i, IPS[i], valid_until=soon(hours=30)) for i in range(9)], indicator(9, IPS[9]))
    s = make_taxii(client, lists=[make_list(client, "v4")], max_withdrawal_percent=20)
    sync(client, s)
    later(monkeypatch, hours=31)
    server.put(indicator(20, IPS[20]))
    assert sync(client, s, full=True) == "success"
    assert values(client, "v4") == [IPS[9], IPS[20]] and pending(client, s) is None


def test_acceptance_applies_the_kept_retrieval_without_asking_the_server(client, server, feeds):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    server.put(indicator(50, IPS[50]))
    assert sync(client, s) == "rejected"
    held = pending(client, s)
    server.put(indicator(51, IPS[51]))                                # the server has moved on since the review
    feeds.requests.clear()
    feeds.routes[OBJECTS] = httpx.Response(500)
    accepted = accept(client, s, held["run_id"])["accepted"]
    assert accepted["sha256"] == taxii_sync.set_hash(IPS[:3]) == held["sha256"]
    accept(client, s, held["run_id"], expect=409)                     # once only
    assert intel_engine.run_once()[s] == "success" and not feeds.requests
    assert values(client, "v4") == IPS[3:10] + [IPS[50]] and pending(client, s) is None
    run = api(client, "GET", f"/taxii/{s}/runs")["runs"][0]
    assert run["taxii_stats"]["accepted_run"] == held["run_id"]
    accept(client, s, held["run_id"], expect=409)
    with dbmod.SessionLocal() as db:
        rows = {a.action: a for a in db.query(AuditLog) if a.action.startswith("intel.taxii.accept")}
    assert rows["intel.taxii.accept_withdrawal"].actor == "api-key"
    assert held["sha256"] in rows["intel.taxii.accept_withdrawal"].detail
    assert all(a in rows["intel.taxii.accept_withdrawal_set"].detail for a in IPS[:3])


def test_audit_entries_hold_every_address_even_with_auditing_off(client, server, monkeypatch):
    server.put(*[indicator(i, f"93.184.{i // 250}.{i % 250 + 1}") for i in range(1000)])
    s = make_taxii(client, lists=[make_list(client, "v4")], max_withdrawal_percent=20)
    sync(client, s)
    server.put(*[indicator(i, f"93.184.{i // 250}.{i % 250 + 1}", revoked=True, modified=NEWER) for i in range(600)])
    assert sync(client, s) == "rejected"
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "audit_logging_enabled", False)
    accept(client, s, pending(client, s)["run_id"])
    with dbmod.SessionLocal() as db:
        parts = [a.detail for a in db.query(AuditLog) if a.action == "intel.taxii.accept_withdrawal_set"]
    logged = [x for p in parts for x in p.split(": ", 1)[1].split(", ")]
    assert len(parts) > 1 and len(logged) == len(set(logged)) == 600 and all(len(p) < 4000 for p in parts)


@pytest.mark.parametrize("change", ["settings", "enabled", "lists", "credentials", "resync", "generation"])
def test_an_acceptance_belongs_to_what_was_reviewed(client, server, change):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    sync(client, s)
    run_id = pending(client, s)["run_id"]
    if change == "settings":
        api(client, "PATCH", f"/taxii/{s}", {"max_withdrawal_percent": 25})
    elif change == "enabled":
        api(client, "POST", f"/taxii/{s}/disable")
        api(client, "POST", f"/taxii/{s}/enable")
    elif change == "lists":
        api(client, "PATCH", f"/taxii/{s}", {"list_ids": []})
    elif change == "credentials":
        api(client, "PATCH", f"/taxii/{s}", {"auth_type": "bearer", "auth_secret": "t"})
    elif change == "resync":
        api(client, "POST", f"/taxii/{s}/resync", expect=202)
    else:
        with dbmod.SessionLocal() as db:
            db.get(IntelTaxiiPending, s).baseline_generation += 100
            db.commit()
    accept(client, s, run_id, expect=409)
    assert values(client, "v4") in (IPS[:10], []) and pending(client, s) is None


def test_a_name_change_keeps_the_review(client, server):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    sync(client, s)
    api(client, "PATCH", f"/taxii/{s}", {"name": "renamed", "description": "x"})
    accept(client, s, pending(client, s)["run_id"])


def test_a_repeat_of_the_same_retrieval_does_not_outdate_the_review(client, server):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    assert sync(client, s) == "rejected"
    first = pending(client, s)["run_id"]
    assert sync(client, s) == "rejected" and pending(client, s)["run_id"] == first
    accept(client, s, first)


def test_only_the_latest_held_retrieval_can_be_accepted(client, server):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    sync(client, s)
    first = pending(client, s)["run_id"]
    revoke(server, 3)
    assert sync(client, s) == "rejected"
    accept(client, s, first, expect=409)
    assert pending(client, s)["withdrawn"] == 4


def test_a_tampered_review_is_discarded(client, server, feeds):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    sync(client, s)
    accept(client, s, pending(client, s)["run_id"])
    with dbmod.SessionLocal() as db:
        db.get(IntelTaxiiPending, s).withdrawn = json.dumps([[IPS[0], "revoked"]])
        db.commit()
    assert intel_engine.run_once()[s] == "rejected"
    assert values(client, "v4") == IPS[:10] and pending(client, s) is None
    assert state(client, s)["fetch_requested"] and "discarded" in state(client, s)["last_error"]


def test_an_accepted_copy_that_hits_a_hard_limit_is_not_retried_for_ever(client, server):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    sync(client, s)
    accept(client, s, pending(client, s)["run_id"])
    with dbmod.SessionLocal() as db:
        from app.intel.models import IntelSource
        db.get(IntelSource, s).max_indicators = 1
        db.commit()
    assert intel_engine.run_once()[s] == "rejected"
    assert pending(client, s) is None and values(client, "v4") == IPS[:10]


# ---------------------------------------------------------------- stale reviews
def stale(c, s):
    return state(c, s)["health"]["stale_review"]


def stale_audit():
    with dbmod.SessionLocal() as db:
        return [(a.actor, a.detail) for a in db.query(AuditLog).order_by(AuditLog.id)
                if a.action == "intel.taxii.accept_stale"]


def refused(c, s, run_id, reason):
    """The review is visibly stale, cannot be accepted, and the refusal is audited."""
    assert pending(c, s) is None
    assert stale(c, s)["run_id"] == run_id and reason in stale(c, s)["reason"]
    before = values(c, "v4")
    detail = str(accept(c, s, run_id, expect=409))
    assert "stale" in detail and reason in detail
    assert stale_audit()[-1][0] == "api-key" and reason in stale_audit()[-1][1]
    intel_engine.run_once()
    assert values(c, "v4") == before


def held_full(c, server, **kw):
    """A full retrieval held because three objects disappeared. Returns (source, run)."""
    s = setup(c, server, **kw)
    server.drop(0, 1, 2)
    assert sync(c, s, full=True) == "rejected"
    return s, pending(c, s)["run_id"]


@pytest.mark.parametrize("what", ["addition", "revocation", "not yet valid", "extended expiry"])
def test_an_incremental_sync_that_stores_something_makes_a_held_full_retrieval_stale(client, server, what):
    s, run_id = held_full(client, server)
    generation = state(client, s)["objects"]["total"]
    server.put({"addition": indicator(40, IPS[40]),
                "revocation": indicator(3, IPS[3], revoked=True, modified=NEWER),
                "not yet valid": indicator(41, IPS[41], valid_from=soon(days=3)),     # nothing published changes
                "extended expiry": indicator(4, IPS[4], modified=NEWER, valid_until=soon(days=30))}[what])
    assert sync(client, s) == "success" and generation == 10
    refused(client, s, run_id, "a later synchronisation changed the source")
    assert api(client, "GET", f"/taxii/{s}/runs/{run_id}/withdrawals")["stale"]


def test_an_incremental_sync_that_finds_nothing_new_keeps_the_review(client, server, feeds):
    s, run_id = held_full(client, server)
    assert sync(client, s) == "success" and stale(client, s) is None
    feeds.requests.clear()
    feeds.routes[OBJECTS] = httpx.Response(500)
    accept(client, s, run_id)
    assert intel_engine.run_once()[s] == "success" and not feeds.requests
    assert values(client, "v4") == IPS[3:10] and stale(client, s) is None and not stale_audit()


def test_a_revocation_after_the_hold_cannot_be_undone(client, server):
    s = setup(client, server)
    server.drop(0, 1, 2)
    server.put(indicator(50, IPS[50]))                       # only the held copy knows this one as valid
    assert sync(client, s, full=True) == "rejected"
    run_id = pending(client, s)["run_id"]
    server.put(indicator(50, IPS[50], revoked=True, modified=NEWER))
    assert sync(client, s) == "success"
    refused(client, s, run_id, "changed the source")
    assert IPS[50] not in values(client, "v4")


def test_a_later_retrieval_refused_by_a_hard_limit_makes_the_review_stale(client, server):
    s, run_id = held_full(client, server, max_addresses=10)
    server.put(indicator(40, IPS[40]))
    assert sync(client, s) == "rejected"
    refused(client, s, run_id, "could not be applied")


@pytest.mark.parametrize("processed", [True, False])
@pytest.mark.parametrize("full", [True, False])
def test_expiry_after_the_hold_makes_the_review_stale(client, server, monkeypatch, processed, full):
    server.put(*[indicator(i, IPS[i]) for i in range(9)], indicator(9, IPS[9], valid_until=soon(hours=30)))
    s = make_taxii(client, lists=[make_list(client, "v4")], max_withdrawal_percent=20)
    sync(client, s)
    revoke(server, 0, 1, 2)
    assert sync(client, s, full=full) == "rejected"
    run_id = pending(client, s)["run_id"]
    later(monkeypatch, hours=31)
    if processed:
        intel_engine.run_once()
        assert values(client, "v4") == IPS[:9]                        # not blocked by the hold
        refused(client, s, run_id, "validity times were applied")
    else:                                                             # accepted before the worker's pass
        assert "validity time passed" in str(accept(client, s, run_id, expect=409))
        intel_engine.run_once()
        assert values(client, "v4") == IPS[:9]
    # a fresh retrieval is reviewed and accepted as usual
    assert sync(client, s, full=full) == "rejected"
    fresh = pending(client, s)["run_id"]
    assert fresh != run_id and stale(client, s) is None
    accept(client, s, fresh)
    assert intel_engine.run_once()[s] == "success" and values(client, "v4") == IPS[3:9]


@pytest.mark.parametrize("change", ["expiry", "settings", "generation", "position"])
def test_an_acceptance_that_goes_stale_before_it_is_applied_is_not_applied(client, server, monkeypatch, change):
    server.put(*[indicator(i, IPS[i]) for i in range(9)], indicator(9, IPS[9], valid_until=soon(hours=30)))
    s = make_taxii(client, lists=[make_list(client, "v4")], max_withdrawal_percent=20)
    sync(client, s)
    revoke(server, 0, 1, 2)
    server.put(indicator(50, IPS[50]))
    sync(client, s)
    run_id = pending(client, s)["run_id"]
    accept(client, s, run_id)
    if change == "expiry":
        later(monkeypatch, hours=31)
    elif change == "settings":
        api(client, "PATCH", f"/taxii/{s}", {"max_withdrawal_percent": 25})
    else:
        with dbmod.SessionLocal() as db:
            if change == "generation":
                db.get(IntelTaxiiPending, s).baseline_generation += 100
            else:
                db.get(IntelTaxiiSource, s).added_after = ago(days=400)
            db.commit()
    intel_engine.run_once()
    assert IPS[50] not in values(client, "v4") and IPS[0] in values(client, "v4")
    assert any(actor == "system" and f"run {run_id}:" in detail for actor, detail in stale_audit())
    now = pending(client, s)
    assert now is None or (now["run_id"] != run_id and not now["accepted"])


def test_a_source_generation_change_before_approval_is_refused(client, server):
    s, run_id = held_full(client, server)
    with dbmod.SessionLocal() as db:
        db.get(IntelTaxiiPending, s).baseline_generation += 100
        db.commit()
    refused(client, s, run_id, "published generation changed")


def test_a_settings_change_is_reported_as_stale(client, server):
    s, run_id = held_full(client, server)
    api(client, "PATCH", f"/taxii/{s}", {"max_withdrawal_percent": 50})
    refused(client, s, run_id, "settings changed")
    client.post("/admin/login", data={"password": "pw", "username": "admin",
                                      "csrf_token": CSRF.search(client.get("/admin/login").text)[1]})
    assert "stale review" in client.get("/admin/intel/taxii").text
    page = client.get(f"/admin/intel/taxii/{s}")
    assert "Stale review" in page.text and "Accept this withdrawal" not in page.text
    done = client.post(f"/admin/intel/taxii/{s}/accept/{run_id}", data={"csrf_token": CSRF.search(page.text)[1]})
    assert "is stale" in done.text and stale_audit()[-1][0] == "admin:admin"


def test_repeated_approval_is_refused_before_and_after_applying(client, server):
    s, run_id = held_full(client, server)
    accept(client, s, run_id)
    assert "already been accepted" in str(accept(client, s, run_id, expect=409)) and not stale_audit()
    intel_engine.run_once()
    assert "not the current held retrieval" in str(accept(client, s, run_id, expect=409))
    assert values(client, "v4") == IPS[3:10]


@pytest.mark.parametrize("why", ["withdrawal", "failure"])
def test_a_periodic_full_retrieval_that_cannot_apply_does_not_block_the_source(client, server, monkeypatch, why):
    s = setup(client, server)
    server.drop(5, 6, 7)
    later(monkeypatch, hours=25)
    if why == "failure":
        server.fail_after_pages = 0
    assert sync(client, s) == ("rejected" if why == "withdrawal" else "failed")
    server.fail_after_pages = None
    revoke(server, 0)
    server.put(indicator(20, IPS[20]))
    assert sync(client, s) == "success"
    assert values(client, "v4") == IPS[1:10] + [IPS[20]]
    assert api(client, "GET", f"/taxii/{s}/runs")["runs"][0]["taxii_stats"]["mode"] == "incremental"
    if why == "withdrawal":                                           # still visible, no longer acceptable
        assert pending(client, s) is None and state(client, s)["health"]["held_full_resync"]["run_id"]
    later(monkeypatch, hours=2)                                       # the full retrieval is tried again
    assert sync(client, s) == "rejected"                              # and can be reviewed again
    accept(client, s, pending(client, s)["run_id"])
    assert intel_engine.run_once()[s] == "success" and values(client, "v4") == IPS[1:5] + IPS[8:10] + [IPS[20]]
    assert state(client, s)["health"]["held_full_resync"] is None


def test_other_safety_thresholds_can_be_accepted_too(client, server):
    s = setup(client, server, max_withdrawal_percent=None, max_change_percent=10)
    server.drop(*range(5, 10))
    assert sync(client, s, full=True) == "rejected"
    accept(client, s, pending(client, s)["run_id"])
    assert intel_engine.run_once()[s] == "success" and values(client, "v4") == IPS[:5]


def test_admin_review_and_accept(client, server):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    sync(client, s)
    run_id = pending(client, s)["run_id"]
    client.post("/admin/login", data={"password": "pw", "username": "admin",
                                      "csrf_token": CSRF.search(client.get("/admin/login").text)[1]})
    assert "held for review" in client.get("/admin/intel/taxii").text
    page = client.get(f"/admin/intel/taxii/{s}")
    assert "Accept this withdrawal" in page.text
    assert IPS[2] in client.get(f"/admin/intel/taxii/{s}/withdrawals/{run_id}").text
    assert client.post(f"/admin/intel/taxii/{s}/accept/{run_id}", data={"csrf_token": "no"}).status_code == 403
    done = client.post(f"/admin/intel/taxii/{s}/accept/{run_id}", data={"csrf_token": CSRF.search(page.text)[1]})
    assert "Withdrawal accepted" in done.text
    intel_engine.run_once()
    assert values(client, "v4") == IPS[3:10]
    with dbmod.SessionLocal() as db:
        assert [a.actor for a in db.query(AuditLog) if a.action == "intel.taxii.accept_withdrawal"] == ["admin:admin"]


def test_deleting_a_source_removes_its_held_retrieval(client, server):
    s = setup(client, server)
    revoke(server, 0, 1, 2)
    sync(client, s)
    api(client, "DELETE", f"/taxii/{s}")
    with dbmod.SessionLocal() as db:
        assert db.query(IntelTaxiiPending).count() == 0


# ---------------------------------------------------------------- credentials
def secrets_sent(feeds):  # noqa: F811
    return [v for r in feeds.requests if r.headers["host"] != "taxii.example.net" for v in r.headers.values()
            if "OLD-" in v]


@pytest.mark.parametrize("body", [
    {}, {"headers": {}}, {"auth_secret": "new"}, {"auth_type": "none"}, {"headers": {"X-Key": "new"}},
    {"auth_secret": "", "headers": {}}, {"auth_type": "none", "auth_secret": "x"},
])
def test_no_old_secret_follows_the_api_root_to_another_server(client, server, feeds, body):
    s = make_taxii(client, auth_type="bearer", auth_secret="OLD-BEARER", headers={"X-Key": "OLD-HEADER"})
    moved = {"api_root": "https://other.example.net/r/", **body}
    api(client, "PATCH", f"/taxii/{s}", moved, expect=422)
    sync(client, s)
    assert not secrets_sent(feeds)


@pytest.mark.parametrize("body", [
    {"auth_secret": "new", "headers": {}}, {"auth_type": "none", "headers": {}},
    {"auth_secret": "new", "headers": {"X-Key": "new-header"}},
])
def test_moving_with_every_secret_replaced_or_cleared(client, server, feeds, body):
    s = make_taxii(client, auth_type="bearer", auth_secret="OLD-BEARER", headers={"X-Key": "OLD-HEADER"})
    api(client, "PATCH", f"/taxii/{s}", {"api_root": "https://other.example.net/r/", **body})
    sync(client, s)
    assert [r for r in feeds.requests if r.headers["host"] == "other.example.net"] and not secrets_sent(feeds)


def test_returning_to_the_first_server_needs_the_secrets_again(client, server):
    s = make_taxii(client, auth_type="bearer", auth_secret="one")
    api(client, "PATCH", f"/taxii/{s}", {"api_root": "https://other.example.net/r/", "auth_secret": "two"})
    api(client, "PATCH", f"/taxii/{s}", {"api_root": ROOT}, expect=422)
    api(client, "PATCH", f"/taxii/{s}", {"api_root": ""}, expect=422)


def test_secrets_for_a_new_discovery_server_are_not_sent_to_the_old_api_root(client, server, feeds):
    s = make_taxii(client, auth_type="bearer", auth_secret="one")
    moved = {"feed_url": "https://other.example.net/taxii2/", "auth_secret": "OLD-never"}
    api(client, "PATCH", f"/taxii/{s}", moved, expect=422)
    api(client, "PATCH", f"/taxii/{s}", {**moved, "api_root": ""}, expect=422)     # enabled: needs an API Root
    api(client, "PATCH", f"/taxii/{s}", {**moved, "api_root": "", "enabled": False})
    intel_engine.run_once()
    assert not [r for r in feeds.requests if "OLD-" in r.headers.get("authorization", "")]


# ---------------------------------------------------------------- times and positions
@pytest.mark.parametrize("until", ["9999-12-31T23:59:59Z", "9999-12-31T23:59:59.999999999Z", "9000-01-02T00:00:00Z"])
def test_extreme_times_neither_crash_nor_hold_back_expiry(client, server, monkeypatch, until):
    server.put(indicator(1, IPS[1], valid_until=soon(hours=30)), indicator(2, IPS[2], valid_until=until),
               indicator(3, IPS[3], valid_from="0001-01-01T00:00:00Z"),
               indicator(4, IPS[4], valid_from="9999-12-31T23:59:59Z"))
    s = make_taxii(client, lists=[make_list(client, "v4")])
    assert sync(client, s) == "success" and values(client, "v4") == IPS[1:4]
    later(monkeypatch, hours=31)
    intel_engine.run_once()
    assert values(client, "v4") == IPS[2:4]
    assert sync(client, s) == "success" and sync(client, s, full=True) == "success"


def test_next_transition_cannot_overflow(client, server):
    with dbmod.SessionLocal() as db:
        last = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
        db.add(IntelTaxiiObject(source_id=1, stix_id="x", status="ok", valid_from=datetime(2000, 1, 1, tzinfo=timezone.utc),
                                valid_until=last))
        db.commit()
        assert taxii_sync.next_transition(db, 1, datetime.now(timezone.utc)) == last


def test_an_implausible_modified_is_not_published():
    got = stix.read_object(indicator(1, IPS[1], modified="9999-01-01T00:00:00Z"), "single", ValidationPolicy())
    assert (got.status, got.modified) == ("invalid", None)


@pytest.mark.parametrize("header", ["0001-01-01T00:00:00Z", "1969-12-31T00:00:00Z", "9999-01-01T00:00:00Z",
                                    "9999-12-31T23:59:59Z", "garbage"])
def test_an_implausible_position_is_not_kept_and_cannot_block_incremental_sync(client, server, feeds, header):
    s = setup(client, server, 2, full_resync_hours=0)
    good = feeds.routes[OBJECTS]

    def odd(request):
        response = good(request)
        response.headers["X-TAXII-Date-Added-Last"] = header
        return response
    feeds.routes[OBJECTS] = odd
    assert sync(client, s, full=True) == "success" and state(client, s)["added_after"] is None
    feeds.routes[OBJECTS] = good
    assert sync(client, s) == "success" and state(client, s)["added_after"]
    server.put(indicator(5, IPS[5]))
    assert sync(client, s) == "success" and IPS[5] in values(client, "v4")
    assert api(client, "GET", f"/taxii/{s}/runs")["runs"][0]["taxii_stats"]["mode"] == "incremental"


@pytest.mark.parametrize("stored", ["0001-01-01T00:00:00Z", "9999-01-01T00:00:00Z"])
def test_a_bad_position_already_stored_is_ignored(client, server, stored):
    s = setup(client, server, 2, full_resync_hours=0)
    with dbmod.SessionLocal() as db:
        db.get(IntelTaxiiSource, s).added_after = stored
        db.commit()
    assert sync(client, s) == "success" and state(client, s)["added_after"] != stored


def test_a_position_slightly_ahead_is_held_at_now():
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    assert taxii_sync.plausible_position("2026-06-01T01:00:00Z", now) == "2026-06-01T00:00:00.000000Z"


# ---------------------------------------------------------------- pagination and versions
@pytest.mark.parametrize("next_value", [None, "", 5, "x" * 3000, "a\ud800"])
def test_more_without_a_usable_next_fails(client, server, feeds, next_value):
    document = {"more": True, "objects": [indicator(1, IPS[1])], **({} if next_value is None else {"next": next_value})}
    feeds.routes[OBJECTS] = lambda r: httpx.Response(200, content=json.dumps(document), headers={"content-type": TYPE})
    s = make_taxii(client)
    assert sync(client, s) == "failed" and state(client, s)["objects"]["total"] == 0


def test_a_date_added_tie_across_pages_cannot_silently_lose_objects(client, server):
    server.put(*[indicator(i, IPS[i]) for i in range(5)])
    server.log = [(server.clock, o) for _, o in server.log]
    server.use_next = False
    s = make_taxii(client, lists=[make_list(client, "v4")], page_size=2)
    assert sync(client, s) == "failed"
    server.use_next = True
    assert sync(client, s) == "success" and values(client, "v4") == IPS[:5]


@pytest.mark.parametrize("change", [dict(pattern="junk"), dict(spec_version="2.0"),
                                    dict(pattern="[ipv4-addr:value = '10.0.0.1']"), dict(valid_from=None)])
def test_the_same_version_made_unreadable_changes_nothing(client, server, change):
    s = setup(client, server, max_withdrawal_percent=None)
    server.put(*[indicator(i, IPS[i], **change) for i in range(10)])
    assert sync(client, s) == "success" and len(values(client, "v4")) == 10
    assert sync(client, s, full=True) == "success" and len(values(client, "v4")) == 10


def test_within_one_retrieval_the_readable_copy_of_a_version_wins(client, server, feeds):
    s = make_taxii(client, lists=[make_list(client, "v4")])
    for objects in ([indicator(1, IPS[1], pattern="junk"), indicator(1, IPS[1])],
                    [indicator(1, IPS[1]), indicator(1, IPS[1], pattern="junk")]):
        document = json.dumps({"objects": objects})
        feeds.routes[OBJECTS] = lambda r: httpx.Response(200, content=document, headers={"content-type": TYPE})
        assert sync(client, s, full=True) == "success" and values(client, "v4") == [IPS[1]]


def test_tightening_a_setting_is_held_like_any_withdrawal(client, server):
    server.put(indicator(1, pattern=f"[ipv4-addr:value = '{IPS[0]}' OR ipv4-addr:value = '{IPS[1]}']"))
    s = make_taxii(client, lists=[make_list(client, "v4")], pattern_handling="or_list", max_withdrawal_percent=20)
    sync(client, s)
    api(client, "PATCH", f"/taxii/{s}", {"pattern_handling": "single"})
    assert sync(client, s) == "rejected" and len(values(client, "v4")) == 2


# ---------------------------------------------------------------- limits
def or_pattern(n, third=1):
    return "[" + " OR ".join(f"ipv4-addr:value = '93.{third}.{i // 250}.{i % 250 + 1}'" for i in range(n)) + "]"


def test_addresses_per_object_are_limited_while_parsing(monkeypatch):
    seen = []
    real = stix.normalise
    monkeypatch.setattr(stix, "normalise", lambda *a: seen.append(1) or real(*a))
    got = stix.read_object(indicator(1, pattern=or_pattern(101)), "or_list", ValidationPolicy())
    assert (got.status, got.reason, seen) == ("unsupported", "more than 100 addresses in one object", [])
    assert len(stix.read_object(indicator(1, pattern=or_pattern(100)), "or_list", ValidationPolicy()).values) == 100


def test_per_object_limit_is_a_setting(client, server):
    server.put(indicator(1, pattern=or_pattern(3)))
    s = make_taxii(client, lists=[make_list(client, "v4")], pattern_handling="or_list", max_addresses_per_object=2)
    sync(client, s)
    assert values(client, "v4") == [] and state(client, s)["objects"]["unsupported"] == 1
    api(client, "PATCH", f"/taxii/{s}", {"max_addresses_per_object": 3})
    sync(client, s)
    assert len(values(client, "v4")) == 3


def test_addresses_per_retrieval_are_limited(client, server, feeds):
    server.put(*[indicator(i, pattern=or_pattern(10, i)) for i in range(1, 6)])
    s = make_taxii(client, pattern_handling="or_list", max_addresses=25, page_size=1)
    assert sync(client, s) == "failed" and "more than 25 addresses" in state(client, s)["last_error"]
    assert len([r for r in feeds.requests if r.url.path == OBJECTS]) == 3          # stopped at once
    assert state(client, s)["objects"]["total"] == 0


def test_addresses_published_are_limited_across_increments(client, server):
    server.put(*[indicator(i, IPS[i]) for i in range(3)])
    s = make_taxii(client, max_addresses=4)
    assert sync(client, s) == "success"
    server.put(*[indicator(i, IPS[i]) for i in range(3, 6)])
    assert sync(client, s) == "rejected" and pending(client, s) is None


@pytest.mark.parametrize("field, value", [("max_addresses_per_object", 0), ("max_addresses_per_object", 100000),
                                          ("max_addresses", 0), ("max_total_bytes", 10), ("max_total_bytes", 2**40),
                                          ("max_withdrawal_percent", 101), ("max_withdrawal_percent", -1)])
def test_limits_are_validated(client, field, value):
    api(client, "POST", "/taxii", {"name": "a", "feed_url": "https://taxii.example.net/taxii2/", field: value},
        expect=422)


def test_response_size_is_limited_over_the_whole_retrieval(client, server):
    server.put(*[indicator(i, IPS[i], name="n" * 200) for i in range(10)])
    s = make_taxii(client, page_size=1, max_total_bytes=2048, max_response_bytes=1024 * 1024)
    assert sync(client, s) == "failed" and "all its responses together" in state(client, s)["last_error"]
    assert state(client, s)["objects"]["total"] == 0


@pytest.fixture
def one_second(monkeypatch):
    from app.config import get_bootstrap
    monkeypatch.setattr(get_bootstrap(), "intel_taxii_max_retrieval_seconds", 1)


def test_time_is_limited_over_all_pages(client, server, feeds, one_second):
    server.put(*[indicator(i, IPS[i]) for i in range(20)])
    good = feeds.routes[OBJECTS]
    feeds.routes[OBJECTS] = lambda r: (time.sleep(0.4), good(r))[1]
    s = make_taxii(client, page_size=1)
    start = time.monotonic()
    assert sync(client, s) == "failed" and time.monotonic() - start < 2
    assert "MAX_RETRIEVAL_SECONDS" in state(client, s)["last_error"]


@pytest.mark.parametrize("stall", ["no answer", "trickle"])
def test_one_slow_page_cannot_outlast_the_limit(client, server, feeds, one_second, stall):
    class Trickle(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(100):
                time.sleep(0.2)
                yield b" "

    def slow(request):
        if stall == "no answer":
            time.sleep(5)
        return httpx.Response(200, stream=Trickle(), headers={"content-type": TYPE})
    feeds.routes[OBJECTS] = slow
    s = make_taxii(client, read_timeout=600)
    start = time.monotonic()
    assert sync(client, s) == "failed" and time.monotonic() - start < 2.5
    assert "MAX_RETRIEVAL_SECONDS" in state(client, s)["last_error"]
