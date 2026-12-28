"""Post-implementation hardening: change protection, breadth limits, key rotation, schema upgrade,
lease recovery and publication safety."""
import ipaddress
import logging
import time
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.pool import StaticPool

from app import config, keytool, migrations, security_checks, settings_store
from app.db import utcnow
from app.intel import generations, rekey, staging
from app.intel.models import IntelSource, IntelSourceGeneration, IntelSourceIndicator
from app.intel.normalise import TooBroad, normalise
from app.intel.validation import ValidationPolicy
from conftest import KEY, login, put_settings, ui_post
from intel_helpers import (api, feeds, ip_feed, last_run, make_list, make_source, publish,  # noqa: F401
                           refresh, values)

FOUR = "1.1.1.1\n2.2.2.2\n3.3.3.3\n4.4.4.4\n"
OTHERS = "5.5.5.5\n6.6.6.6\n7.7.7.7\n8.8.8.8\n"


# ------------------------------------------------------------------ 1. change protection
def test_change_protection_is_explicit_and_per_source(client, feeds):
    off = make_source(client, "off")
    strict = make_source(client, "strict", max_change_percent=10)
    loose = make_source(client, "loose", max_change_percent=200)
    state = lambda i: (lambda s: (s["change_protection"], s["max_change_percent"]))(api(client, "GET", f"/sources/{i}"))  # noqa: E731
    assert [state(i) for i in (off, strict, loose)] == [("disabled", None), ("enabled", 10), ("enabled", 200)]
    for name in ("off", "strict", "loose"):
        feeds.routes[f"/{name}"] = FOUR
    refresh(client, off, strict, loose)
    for name in ("off", "strict", "loose"):
        feeds.routes[f"/{name}"] = OTHERS                               # 200 % change
    assert refresh(client, off, strict, loose) == {off: "success", strict: "rejected", loose: "success"}
    api(client, "PATCH", f"/sources/{strict}", {"max_change_percent": None})
    assert state(strict) == ("disabled", None) and refresh(client, strict) == {strict: "success"}


def test_change_protection_in_the_admin_form(client, feeds):
    login(client)
    page = "/admin/intel/sources"
    form = dict(name="f", feed_url="https://feeds.example.net/f", feed_format="txt", auth_type="none",
                refresh_interval_seconds="3600", connect_timeout="10", read_timeout="60",
                max_response_bytes="100000", verify_tls="on", enabled="on")
    for bad in ({"change_protection": "on"}, {"max_change_percent": "40"}):   # never a silent guess
        assert ui_post(client, page, page, **form, **bad).status_code == 422
    assert ui_post(client, page, page, **form).status_code == 303
    assert api(client, "GET", "/sources/1")["change_protection"] == "disabled"
    assert "Change protection is <strong>off</strong>" in client.get(f"{page}/1").text
    assert "Change protection: <span" in client.get(page).text
    assert ui_post(client, f"{page}/1", page, **form, change_protection="on",
                   max_change_percent="40").status_code == 303
    assert api(client, "GET", "/sources/1")["max_change_percent"] == 40
    assert "Change protection: 40" in client.get(page).text


# ------------------------------------------------------------------ 2. breadth limits
@pytest.mark.parametrize("value,accepted", [
    ("20.0.0.0/8", False), ("20.0.0.0/15", False), ("20.1.0.0/16", True), ("20.1.1.0/24", True),
    ("20.1.1.1", True), ("20.1.1.1/32", True), ("2600::/12", False), ("2606::/31", False),
    ("2606:4700::/32", True), ("2606:4700::1", True), ("2606:4700::1/128", True),
])
def test_minimum_prefix(value, accepted):
    policy = ValidationPolicy(min_prefix_v4=16, min_prefix_v6=32)
    if accepted:
        assert ipaddress.ip_network(normalise(value, policy).value) == ipaddress.ip_network(value)  # unmodified
    else:
        with pytest.raises(TooBroad):
            normalise(value, policy)


def test_hosts_pass_even_at_the_strictest_setting():
    policy = ValidationPolicy(min_prefix_v4=32, min_prefix_v6=128)
    assert normalise("20.1.1.1", policy).type == normalise("2606:4700::1", policy).type == "host"


def test_broad_prefixes_are_counted_and_need_an_explicit_override(client, feeds):
    v4, v6 = make_list(client, "v4"), make_list(client, "v6", "ipv6")
    sid = make_source(client, "s", [v4, v6])
    other = make_source(client, "other", [v4])
    src = api(client, "GET", f"/sources/{sid}")
    assert (src["min_prefix_v4"], src["min_prefix_v6"]) == (16, 32)
    feeds.routes["/s"] = "20.0.0.0/8\n2600::/12\n1.1.1.1\nnonsense\n2606:4700::1\n"
    feeds.routes["/other"] = "30.0.0.0/8\n9.9.9.9\n"
    refresh(client, sid, other)
    run = last_run(client, sid)
    assert (run["status"], run["indicators_valid"], run["indicators_invalid"],
            run["indicators_too_broad"]) == ("success", 2, 3, 2)
    assert values(client, "v4") == ["1.1.1.1", "9.9.9.9"]
    api(client, "PATCH", f"/sources/{sid}", {"min_prefix_v4": 8, "min_prefix_v6": 0})
    refresh(client, sid, other)
    assert values(client, "v4") == ["1.1.1.1", "9.9.9.9", "20.0.0.0/8"]      # only the overridden source
    assert values(client, "v6") == ["2600::/12", "2606:4700::1"]
    assert last_run(client, other)["indicators_too_broad"] == 1
    login(client)
    assert "min_prefix_v4=8" in client.get("/admin/audit").text
    # an override never opens special-purpose space
    api(client, "PATCH", f"/sources/{sid}", {"min_prefix_v4": 0})
    feeds.routes["/s"] = "0.0.0.0/0\n8.0.0.0/6\n1.1.1.1\n"
    refresh(client, sid)
    assert last_run(client, sid)["indicators_valid"] == 1


@pytest.mark.parametrize("body", ["20.0.0.0/8\n", "<html>error</html>\n"])
def test_refused_content_is_not_an_empty_feed(client, feeds, body):
    lid = make_list(client, "L")
    sid = make_source(client, "s", [lid], allow_empty=True)
    feeds.routes["/s"] = FOUR
    refresh(client, sid)
    feeds.routes["/s"] = body
    assert refresh(client, sid) == {sid: "rejected"} and len(values(client, "L")) == 4


# ------------------------------------------------------------------ 3. key rotation
OLD, NEW = "test-encryption-key", "rotated-encryption-key-0001"
SECRET = "rotate-me-TOPSECRET"


def keys(monkeypatch, current, previous=""):
    b = config.get_bootstrap()
    monkeypatch.setattr(b, "encryption_key", current)
    monkeypatch.setattr(b, "encryption_key_previous", previous)


def stored(client, sid):
    with client.factory() as db:
        s = db.get(IntelSource, sid)
        return s.feed_url, s.auth_secret, s.headers


def secret_source(client, name="s"):
    return make_source(client, name, feed_url=f"https://feeds.example.net/{name}?k={SECRET}", auth_type="bearer",
                       auth_secret=SECRET, headers={"X-Key": SECRET})


def test_rotation_reencrypts_reports_and_repeats(client, feeds, monkeypatch, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    sid = secret_source(client)
    before = stored(client, sid)
    monkeypatch.setattr(keytool.dbmod, "SessionLocal", client.factory)
    keys(monkeypatch, NEW, OLD)
    assert any("older key" in m for _, m in security_checks.system_warnings())
    assert keytool.main(["status"]) == 1 and stored(client, sid) == before      # status changes nothing
    assert keytool.main(["reencrypt"]) == 0
    out = capsys.readouterr().out
    assert "3 re-encrypted, 0 failed" in out and SECRET not in out + caplog.text
    after = stored(client, sid)
    assert all(a != b for a, b in zip(after, before))
    assert keytool.main(["reencrypt"]) == 0 and "0 re-encrypted, 0 failed" in capsys.readouterr().out
    assert stored(client, sid) == after
    keys(monkeypatch, NEW)                                                     # previous key removed
    with client.factory() as db:
        assert set(rekey.examine(db).states.values()) == {"current-key"}
    assert not any("feed secret" in m for _, m in security_checks.system_warnings())
    feeds.routes["/s"] = "1.1.1.1\n"
    assert refresh(client, sid) == {sid: "success"}
    assert feeds.requests[-1].url.params["k"] == SECRET and feeds.requests[-1].headers["x-key"] == SECRET


def test_a_source_that_cannot_be_decrypted_is_left_alone(client, feeds, monkeypatch, capsys):
    good, bad = secret_source(client, "good"), secret_source(client, "bad")
    with client.factory() as db:
        db.get(IntelSource, bad).headers = "enc:garbage"
        db.commit()
    before = stored(client, bad)
    monkeypatch.setattr(keytool.dbmod, "SessionLocal", client.factory)
    keys(monkeypatch, NEW, OLD)
    assert keytool.main(["reencrypt"]) == 1
    out = capsys.readouterr().out
    assert "3 re-encrypted, 1 failed, 2 left" in out and "intel source 'bad' headers: unreadable" in out
    assert stored(client, bad) == before
    assert any("cannot be decrypted" in m for _, m in security_checks.system_warnings())


def test_startup_reencrypts_like_the_settings_do(client, monkeypatch):
    sid = secret_source(client)
    before = stored(client, sid)
    keys(monkeypatch, NEW, OLD)
    client.main.init_app(client.engine, client.factory)
    assert stored(client, sid) != before
    keys(monkeypatch, NEW)
    assert settings_store.decrypt(stored(client, sid)[1]) == (SECRET, 0)


def test_concurrent_edit_wins_over_reencryption(client, monkeypatch):
    sid = secret_source(client)
    keys(monkeypatch, NEW, OLD)
    real = settings_store.encrypt

    def edit_meanwhile(value):
        with client.factory() as db:
            db.get(IntelSource, sid).auth_secret = real("typed-by-admin")
            db.commit()
        monkeypatch.setattr(settings_store, "encrypt", real)
        return real(value)
    monkeypatch.setattr(settings_store, "encrypt", edit_meanwhile)
    with client.factory() as db:
        assert rekey.reencrypt(db).failed == 3
    assert settings_store.decrypt(stored(client, sid)[1])[0] == "typed-by-admin"


# ------------------------------------------------------------------ 4. schema
def test_columns_are_added_to_tables_from_an_earlier_build_of_this_branch():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    migrations.run_migrations(eng)
    with eng.begin() as c:
        for column in ("min_prefix_v4", "min_prefix_v6"):
            c.execute(text(f"ALTER TABLE intel_sources DROP COLUMN {column}"))
        c.execute(text("ALTER TABLE intel_source_runs DROP COLUMN indicators_too_broad"))
        c.execute(text("INSERT INTO intel_source_runs (source_id, lease_token, started_at, status, "
                       "indicators_received, indicators_valid, indicators_invalid, indicators_duplicate, "
                       "indicators_added, indicators_removed) VALUES (1,'t','2026-01-01','success',0,0,0,0,0,0)"))
    applied = migrations.run_migrations(eng)
    assert "added column intel_sources.min_prefix_v4" in applied
    assert "backfilled intel_source_runs.indicators_too_broad for 1 row(s)" in applied
    assert "min_prefix_v6" in {c["name"] for c in inspect(eng).get_columns("intel_sources")}
    assert migrations.run_migrations(eng) == []


# ------------------------------------------------------------------ 5. recovery
class Killed(BaseException):
    pass


def prepared(client, feeds):
    lid = make_list(client, "L")
    sid = make_source(client, "s", [lid])
    feeds.routes["/s"] = FOUR
    refresh(client, sid)
    return sid, api(client, "GET", f"/sources/{sid}")["active_generation_id"]


def expire(client, sid):
    with client.factory() as db:
        db.get(IntelSource, sid).lease_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()


def test_dead_worker_lease_expires_and_another_worker_takes_over(client, feeds, monkeypatch):
    sid, gen = prepared(client, feeds)
    def die(request):
        raise Killed()
    feeds.routes["/s"] = die                                  # the worker dies while downloading
    release = generations.release
    monkeypatch.setattr(generations, "release", lambda *a: None)
    with client.factory() as db:
        token = generations.claim(db, sid)
    with pytest.raises(Killed):
        generations.run_source(client.factory, sid, token)
    monkeypatch.setattr(generations, "release", release)
    with client.factory() as db:
        lease = db.get(IntelSource, sid).lease_expires_at.replace(tzinfo=utcnow().tzinfo)
        assert generations.claim(db, sid) is None
    assert lease - utcnow() <= timedelta(seconds=120)          # short, not the fetch deadline
    queued = api(client, "POST", f"/sources/{sid}/fetch", expect=202)
    assert queued["running"] and ip_feed(client, "L").text.count("\n") == 4
    expire(client, sid)
    assert not api(client, "GET", f"/sources/{sid}")["running"]
    feeds.routes["/s"] = "1.1.1.1\n"
    assert generations.recover_interrupted(client.factory) == 1
    assert api(client, "GET", f"/sources/{sid}")["active_generation_id"] == gen
    from app.intel.scheduler import intel_engine
    assert intel_engine.run_once() == {sid: "success"} and values(client, "L") == ["1.1.1.1"]


@pytest.mark.parametrize("when", ["downloading", "staging"])
def test_a_stalled_worker_that_wakes_after_recovery_changes_nothing(client, feeds, monkeypatch, when):
    sid, gen = prepared(client, feeds)

    def recover():
        expire(client, sid)
        assert generations.recover_interrupted(client.factory) == 1

    def serve(request):
        if when == "downloading":
            recover()
        return httpx.Response(200, content="9.9.9.9\n8.8.8.8\n")
    feeds.routes["/s"] = serve
    if when == "staging":
        monkeypatch.setattr(staging, "BATCH", 1)
        real, calls = staging.insert, []

        def stall(table):
            out = real(table)
            calls.append(1)
            if len(calls) == 1:
                original = staging.Session.commit

                def commit_then_recover(session):
                    monkeypatch.setattr(staging.Session, "commit", original)
                    original(session)
                    recover()
                monkeypatch.setattr(staging.Session, "commit", commit_then_recover)
            return out
        monkeypatch.setattr(staging, "insert", stall)
    assert refresh(client, sid) == {sid: "failed"}
    assert api(client, "GET", f"/sources/{sid}")["active_generation_id"] == gen
    publish()
    assert len(values(client, "L")) == 4
    with client.factory() as db:
        assert db.scalar(select(func.count()).select_from(IntelSourceGeneration)) == 1
        assert db.scalar(select(func.count()).select_from(IntelSourceIndicator)) == 4


def test_heartbeat_keeps_a_live_run_and_eventually_gives_up(client, monkeypatch):
    sid = make_source(client, "s")
    b = config.get_bootstrap()
    monkeypatch.setattr(b, "intel_lease_seconds", 0.2)
    with client.factory() as db:
        token = generations.claim(db, sid)
    beats = []
    monkeypatch.setattr(generations, "renew", lambda *a: beats.append(a))
    with generations.heartbeat(client.factory, sid, token):
        time.sleep(0.4)
    assert len(beats) >= 3
    n = len(beats)
    time.sleep(0.2)
    assert len(beats) == n                                                    # stops with the run
    monkeypatch.setattr(b, "intel_fetch_deadline_seconds", -900)              # "ran far too long"
    with generations.heartbeat(client.factory, sid, token):
        time.sleep(0.3)
    assert len(beats) == n


def test_renew_extends_only_the_owners_lease(client):
    sid = make_source(client, "s")
    with client.factory() as db:
        token = generations.claim(db, sid)
    expire(client, sid)
    assert not generations.renew(client.factory, sid, "someone-else")
    assert generations.renew(client.factory, sid, token)
    with client.factory() as db:
        assert generations.claim(db, sid) is None


# ------------------------------------------------------------------ 6. publication
def test_format_is_one_canonical_entry_per_line(client, feeds):
    v4, v6 = make_list(client, "v4"), make_list(client, "v6", "ipv6")
    sid = make_source(client, "s", [v4, v6])
    feeds.routes["/s"] = "1.1.1.1/32\n20.1.0.0/16\n2606:4700:0000::0001\n2606:4700::/48 # c\n"
    refresh(client, sid)
    assert ip_feed(client, "v4").content == b"1.1.1.1\n20.1.0.0/16\n"
    assert ip_feed(client, "v6").content == b"2606:4700::/48\n2606:4700::1\n"


def test_over_capacity_lists_are_complete_and_warned_about(client, feeds, monkeypatch, caplog):
    monkeypatch.setattr(config.get_bootstrap(), "intel_firewall_ip_capacity", 3)
    a, b = make_list(client, "Big"), make_list(client, "Also")
    sid = make_source(client, "s", [a, b])
    feeds.routes["/s"] = FOUR
    refresh(client, sid)
    assert len(values(client, "Big")) == 4 and "above the firewall capacity" in caplog.text
    assert api(client, "GET", f"/lists/{a}")["exceeds_firewall_capacity"]
    login(client)
    for page in ("/admin/intel", "/admin/intel/lists"):
        html = client.get(page).text
        assert "Firewall capacity exceeded" in html and "not enforced" in html
    monkeypatch.setattr(config.get_bootstrap(), "intel_firewall_ip_capacity", 6)   # only the sum exceeds
    html = client.get("/admin/intel/lists").text
    assert "8 entries together" in html and "Firewall capacity exceeded" not in html


def test_empty_list_is_warned_about(client, feeds):
    lid = make_list(client, "L")
    sid = make_source(client, "s", [lid])
    feeds.routes["/s"] = FOUR
    refresh(client, sid)
    api(client, "PATCH", f"/sources/{sid}", {"enabled": False})
    publish()
    r = ip_feed(client, "L")
    assert (r.status_code, r.content) == (200, b"") and api(client, "GET", f"/lists/{lid}")["published_empty"]
    assert ip_feed(client, "L", headers={"If-None-Match": r.headers["etag"]}).status_code == 304
    login(client)
    assert "keeps enforcing the entries it last retrieved" in client.get("/admin/intel/lists").text


# ------------------------------------------------------------------ 7. empty-feed safety
CSV = "ip,note\n1.1.1.1,a\n2.2.2.2,b\n"


@pytest.mark.parametrize("fmt,config,first,then", [
    ("csv", {"column": "ip"}, CSV, "ip,note\n,quota exceeded\n,retry later\n"),
    ("json", {}, '["1.1.1.1","2.2.2.2"]', '["", " "]'),
    ("json", {"field": "ip"}, '[{"ip":"1.1.1.1"},{"ip":"2.2.2.2"}]', '[{"ip":""}]'),
])
def test_records_without_a_value_are_not_an_empty_feed(client, feeds, fmt, config, first, then):
    lid = make_list(client, "L")
    sid = make_source(client, "s", [lid], feed_format=fmt, format_config=config, allow_empty=True)
    feeds.routes["/s"] = first
    refresh(client, sid)
    feeds.routes["/s"] = then
    assert refresh(client, sid) == {sid: "rejected"} and len(values(client, "L")) == 2
    assert "records without a value" in last_run(client, sid)["error_message"]


@pytest.mark.parametrize("fmt,config,first,then", [
    ("txt", {}, "1.1.1.1\n", ""),
    ("txt", {}, "1.1.1.1\n", "# nothing today\n\n"),
    ("csv", {"column": "ip"}, CSV, "ip,note\n"),
    ("json", {}, '["1.1.1.1"]', "[]"),
])
def test_a_feed_with_nothing_in_it_is_accepted_only_when_permitted(client, feeds, fmt, config, first, then):
    lid = make_list(client, "L")
    sid = make_source(client, "s", [lid], feed_format=fmt, format_config=config)
    feeds.routes["/s"] = first
    refresh(client, sid)
    etag = ip_feed(client, "L").headers["etag"]
    feeds.routes["/s"] = then
    assert refresh(client, sid) == {sid: "rejected"} and ip_feed(client, "L").headers["etag"] == etag
    api(client, "PATCH", f"/sources/{sid}", {"allow_empty": True})
    assert refresh(client, sid) == {sid: "success"} and values(client, "L") == []


def test_blank_values_among_real_ones_do_not_matter(client, feeds):
    lid = make_list(client, "L")
    sid = make_source(client, "s", [lid], feed_format="csv", format_config={"column": "ip"})
    feeds.routes["/s"] = "ip,note\n1.1.1.1,a\n,b\n"
    assert refresh(client, sid) == {sid: "success"} and values(client, "L") == ["1.1.1.1"]


def test_retained_and_never_published_lists_are_identified(client, feeds):
    lid = make_list(client, "L")
    make_list(client, "Fresh")
    sid = make_source(client, "s", [lid])
    feeds.routes["/s"] = FOUR
    refresh(client, sid)
    put_settings(client, {"edl_empty_behaviour": "keep-previous"}, confirm=True)
    api(client, "PATCH", f"/sources/{sid}", {"enabled": False})
    publish()
    assert api(client, "GET", f"/lists/{lid}")["note"].startswith("Retained:")
    login(client)
    for page in ("/admin/intel", "/admin/intel/lists"):
        assert "still published and enforced" in client.get(page).text
    html = client.get("/admin/intel/lists").text
    assert "keep-previous" in html and "nothing published yet" in html


def test_url_list_pages_do_not_claim_an_empty_list_withdraws_entries(client):
    publish()
    login(client)
    html = client.get("/admin/settings/edl").text
    assert "keep the entries they last downloaded" in html and "keep their old entries" in html
    old = config.get_settings()
    reasons = settings_store.disruptive_reasons(old.model_copy(update={"edl_empty_behaviour": "return-error"}), old)
    assert any("keep the entries they last downloaded" in r for r in reasons)
    assert not any("removes all blocked" in r for r in reasons)
