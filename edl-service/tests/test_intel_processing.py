"""Source lifecycle: generations, safety thresholds, conditional requests, leases, recovery."""
import ssl
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import func, select

from app.db import utcnow
from app.intel import generations, staging
from app.intel.models import (IntelSource, IntelSourceGeneration, IntelSourceIndicator, IntelSourceRun)
from app.intel.scheduler import intel_engine
from intel_helpers import api, feeds, ip_feed, last_run, make_list, make_source, refresh, values  # noqa: F401


def setup(client, feeds, body="1.1.1.1\n2.2.2.2\n3.3.3.3\n4.4.4.4\n", **kw):
    lid = make_list(client, "L")
    sid = make_source(client, "s", [lid], **kw)
    feeds.routes["/s"] = body
    return lid, sid


def active(client, sid):
    return api(client, "GET", f"/sources/{sid}")["active_generation_id"]


def test_initial_then_replacement_generation(client, feeds):
    _, sid = setup(client, feeds)
    assert refresh(client, sid) == {sid: "success"}
    first = active(client, sid)
    feeds.routes["/s"] = "2.2.2.2\n9.9.9.9\njunk\n9.9.9.9\n"
    assert refresh(client, sid) == {sid: "success"}
    run = last_run(client, sid)
    assert (run["indicators_received"], run["indicators_valid"], run["indicators_invalid"],
            run["indicators_duplicate"], run["indicators_added"], run["indicators_removed"]) == (4, 2, 1, 1, 1, 3)
    gens = api(client, "GET", f"/sources/{sid}/generations")["generations"]
    assert [(g["generation_number"], g["status"], g["active"]) for g in gens] == [(2, "active", True),
                                                                                  (1, "superseded", False)]
    assert gens[1]["id"] == first and values(client, "L") == ["2.2.2.2", "9.9.9.9"]


def test_unchanged_content_still_makes_a_generation_and_first_seen_is_kept(client, feeds):
    _, sid = setup(client, feeds)
    refresh(client, sid)
    first = api(client, "GET", "/indicators/1.1.1.1")["sources"][0]["first_seen_at"]
    refresh(client, sid)
    info = api(client, "GET", "/indicators/1.1.1.1")["sources"][0]
    assert info["first_seen_at"] == first and info["last_seen_at"] > first
    assert len(api(client, "GET", f"/sources/{sid}/generations")["generations"]) == 2


def test_retention_keeps_the_newest_and_the_active(client, feeds):
    _, sid = setup(client, feeds)
    for _ in range(6):
        refresh(client, sid)
    gens = api(client, "GET", f"/sources/{sid}/generations")["generations"]
    assert [g["generation_number"] for g in gens] == [6, 5, 4] and gens[0]["active"]
    with client.factory() as db:
        assert db.scalar(select(func.count()).select_from(IntelSourceIndicator)) == 12


def test_http_304_changes_nothing(client, feeds):
    feeds_body = httpx.Response(200, content="1.1.1.1\n", headers={"ETag": '"v1"', "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT"})

    def serve(request):
        if request.headers.get("if-none-match") == '"v1"':
            assert request.headers["if-modified-since"].startswith("Mon")
            return httpx.Response(304)
        return feeds_body
    _, sid = setup(client, feeds, serve)
    refresh(client, sid)
    before = api(client, "GET", f"/sources/{sid}")
    assert refresh(client, sid) == {sid: "not_modified"}
    after = api(client, "GET", f"/sources/{sid}")
    assert after["active_generation_id"] == before["active_generation_id"]
    assert after["last_success_at"] > before["last_success_at"] and after["last_http_status"] == 304
    assert len(api(client, "GET", f"/sources/{sid}/generations")["generations"]) == 1
    # a change of rules forces a full fetch again
    api(client, "PATCH", f"/sources/{sid}", {"min_indicators": 1})
    assert refresh(client, sid) == {sid: "success"}


def test_304_without_conditional_headers_is_a_failure(client, feeds):
    _, sid = setup(client, feeds, httpx.Response(304))
    assert refresh(client, sid) == {sid: "failed"}


@pytest.mark.parametrize("bad,status,message", [
    (httpx.Response(500), "failed", "HTTP 500"),
    (httpx.ReadTimeout("secret-url"), "failed", "timed out"),
    (httpx.ConnectTimeout("x"), "failed", "timed out"),
    (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]"), "failed", "TLS failure"),
    (httpx.RemoteProtocolError("peer closed connection"), "failed", "transfer failed"),
    ("<html>\n<body>Maintenance</body>\n</html>\n", "rejected", "empty feed"),
    ("", "rejected", "empty feed"),
    ("1.1.1.1\n", "rejected", "below the minimum"),
    ("".join(f"1.1.1.{i}\n" for i in range(20)), "rejected", "maximum"),
    ("5.5.5.5\n6.6.6.6\n7.7.7.7\n8.8.8.8\n", "rejected", "change of 200.0%"),
])
def test_bad_refresh_keeps_previous_generation_and_feed(client, feeds, bad, status, message):
    _, sid = setup(client, feeds, min_indicators=2, max_indicators=10, max_change_percent=60)
    refresh(client, sid)
    gen, etag = active(client, sid), ip_feed(client, "L").headers["etag"]
    feeds.routes["/s"] = bad
    assert refresh(client, sid) == {sid: status}
    run = last_run(client, sid)
    assert run["status"] == status and message in run["error_message"] and "secret-url" not in run["error_message"]
    src = api(client, "GET", f"/sources/{sid}")
    assert src["last_status"] == status and src["active_generation_id"] == gen and not src["running"]
    assert ip_feed(client, "L").headers["etag"] == etag and len(values(client, "L")) == 4


def test_tls_error_wrapped_in_the_cause_chain(client, feeds):
    def fail(request):
        raise httpx.ConnectError("x") from ssl.SSLCertVerificationError("self signed")
    _, sid = setup(client, feeds, fail)
    refresh(client, sid)
    assert "TLS failure" in last_run(client, sid)["error_message"]


def test_rejected_etag_is_not_remembered(client, feeds):
    _, sid = setup(client, feeds)
    refresh(client, sid)
    feeds.routes["/s"] = httpx.Response(200, content="", headers={"ETag": '"empty"'})
    refresh(client, sid)
    refresh(client, sid)
    assert "if-none-match" not in feeds.requests[-1].headers


def test_empty_feed_can_be_permitted(client, feeds):
    _, sid = setup(client, feeds, min_indicators=2, max_change_percent=10)
    refresh(client, sid)
    feeds.routes["/s"] = "# nothing today\n"
    api(client, "PATCH", f"/sources/{sid}", {"allow_empty": True})
    assert refresh(client, sid) == {sid: "success"}
    assert values(client, "L") == []


def test_source_with_no_valid_data_at_all_is_rejected_and_nothing_published(client, feeds):
    _, sid = setup(client, feeds, "hello\n")
    assert refresh(client, sid) == {sid: "rejected"}
    assert ip_feed(client, "L").status_code == 503


def test_change_threshold_boundary(client, feeds):
    _, sid = setup(client, feeds, max_change_percent=50)
    refresh(client, sid)
    feeds.routes["/s"] = "1.1.1.1\n2.2.2.2\n"          # -2 of 4 = 50%: allowed
    assert refresh(client, sid) == {sid: "success"}


def test_only_one_worker_can_hold_a_source(client, feeds):
    _, sid = setup(client, feeds)
    with client.factory() as db:
        token = generations.claim(db, sid)
        assert token and generations.claim(db, sid) is None
    assert intel_engine.run_once() == {}
    api(client, "DELETE", f"/sources/{sid}", expect=409)
    generations.release(client.factory, sid, token)
    assert refresh(client, sid) == {sid: "success"}


def test_refetch_requested_during_a_run_is_not_lost(client, feeds):
    lid, sid = setup(client, feeds)

    def serve(request):
        api(client, "POST", f"/sources/{sid}/fetch", expect=202)
        return httpx.Response(200, content="1.1.1.1\n")
    feeds.routes["/s"] = serve
    refresh(client, sid)
    assert api(client, "GET", f"/sources/{sid}")["fetch_requested"]


def test_edit_during_a_run_discards_the_stale_result(client, feeds):
    _, sid = setup(client, feeds)
    refresh(client, sid)
    gen = active(client, sid)

    def serve(request):
        api(client, "PATCH", f"/sources/{sid}", {"max_indicators": 100})
        return httpx.Response(200, content="9.9.9.9\n")
    feeds.routes["/s"] = serve
    assert refresh(client, sid) == {sid: "failed"}
    assert "edited" in last_run(client, sid)["error_message"] and active(client, sid) == gen
    with client.factory() as db:
        assert db.scalar(select(func.count()).select_from(IntelSourceGeneration)) == 1


def test_failure_in_the_middle_of_staging(client, feeds, monkeypatch):
    _, sid = setup(client, feeds)
    refresh(client, sid)
    gen = active(client, sid)
    monkeypatch.setattr(staging, "BATCH", 2)
    real, calls = staging.insert, []

    def breaking(table):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("disk full")
        return real(table)
    monkeypatch.setattr(staging, "insert", breaking)
    feeds.routes["/s"] = "1.1.1.1\n2.2.2.2\n3.3.3.3\n4.4.4.4\n5.5.5.5\n"
    assert refresh(client, sid) == {sid: "failed"}
    assert active(client, sid) == gen and len(values(client, "L")) == 4
    with client.factory() as db:
        assert db.scalar(select(func.count()).select_from(IntelSourceIndicator)) == 4
        assert db.scalar(select(func.count()).select_from(IntelSourceGeneration)) == 1


class Killed(BaseException):
    pass


def test_restart_during_staging_is_recovered(client, feeds, monkeypatch):
    _, sid = setup(client, feeds)
    refresh(client, sid)
    gen = active(client, sid)
    monkeypatch.setattr(staging, "BATCH", 2)
    real, calls = staging.insert, []

    def dies(table):
        calls.append(1)
        if len(calls) == 2:
            raise Killed()
        return real(table)
    monkeypatch.setattr(staging, "insert", dies)
    # the process "dies": no handler runs, and the lease is left behind
    monkeypatch.setattr(generations, "release", lambda *a: None)
    with client.factory() as db:
        token = generations.claim(db, sid)
    with pytest.raises(Killed):
        generations.run_source(client.factory, sid, token)
    assert generations.recover_interrupted(client.factory) == 0      # lease still valid: leave it alone
    with client.factory() as db:
        db.get(IntelSource, sid).lease_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert generations.recover_interrupted(client.factory) == 1
    run = last_run(client, sid)
    assert run["status"] == "failed" and "interrupted" in run["error_message"]
    with client.factory() as db:
        assert db.scalar(select(func.count()).select_from(IntelSourceGeneration)) == 1
        assert db.scalar(select(func.count()).select_from(IntelSourceRun)
                         .where(IntelSourceRun.status == "running")) == 0
    assert active(client, sid) == gen and len(values(client, "L")) == 4


def test_one_failing_source_does_not_block_others(client, feeds, monkeypatch):
    lid = make_list(client, "L")
    a, b = make_source(client, "a", [lid]), make_source(client, "b", [lid])
    feeds.routes.update({"/a": RuntimeError("unexpected"), "/b": "1.1.1.1\n"})
    assert intel_engine.run_once() == {a: "failed", b: "success"}
    assert "internal error (RuntimeError)" in last_run(client, a)["error_message"]
    assert "unexpected" not in last_run(client, a)["error_message"]


def test_next_run_is_scheduled_with_jitter(client, feeds):
    _, sid = setup(client, feeds, refresh_interval_seconds=1000)
    before = utcnow()
    assert intel_engine.run_once() == {sid: "success"} and intel_engine.run_once() == {}
    with client.factory() as db:
        nxt = db.get(IntelSource, sid).next_run_at.replace(tzinfo=before.tzinfo)
    assert timedelta(seconds=999) < nxt - before < timedelta(seconds=1110)
