"""Provenance, union aggregation and the published IP EDLs."""
from sqlalchemy import func, select

from app.intel import publication
from app.intel.models import IntelIndicator, IntelList, IntelSnapshot
from conftest import put_settings
from intel_helpers import (api, feeds, ip_feed, make_list, make_source, publish, refresh,  # noqa: F401
                           values)


def two_sources(client, feeds):
    lid = make_list(client, "Mal4")
    a, b = make_source(client, "a", [lid]), make_source(client, "b", [lid])
    feeds.routes.update({"/a": "1.1.1.1\n2.2.2.2\n", "/b": "2.2.2.2\n3.3.3.3\n"})
    refresh(client, a, b)
    return lid, a, b


def test_union_deduplicates_and_keeps_provenance(client, feeds):
    _, a, b = two_sources(client, feeds)
    assert values(client, "Mal4") == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
    info = api(client, "GET", "/indicators/2.2.2.2")
    assert [s["source"] for s in info["sources"]] == ["a", "b"] and info["lists"] == ["Mal4"]
    with client.factory() as db:
        assert db.scalar(select(func.count()).select_from(IntelIndicator)) == 3


def test_withdrawn_only_when_every_source_drops_it(client, feeds):
    _, a, b = two_sources(client, feeds)
    feeds.routes["/a"] = "1.1.1.1\n"
    refresh(client, a)
    assert "2.2.2.2" in values(client, "Mal4")
    feeds.routes["/b"] = "3.3.3.3\n"
    refresh(client, b)
    assert values(client, "Mal4") == ["1.1.1.1", "3.3.3.3"]


def test_disable_and_reenable_keeps_history(client, feeds):
    _, a, b = two_sources(client, feeds)
    api(client, "PATCH", f"/sources/{b}", {"enabled": False})
    publish()
    assert values(client, "Mal4") == ["1.1.1.1", "2.2.2.2"]
    assert len(api(client, "GET", f"/sources/{b}/generations")["generations"]) == 1
    assert api(client, "GET", "/indicators/3.3.3.3")["sources"][0]["enabled"] is False
    n = len(feeds.requests)
    api(client, "PATCH", f"/sources/{b}", {"enabled": True})
    publish()                                                      # from the stored generation, no fetch
    assert values(client, "Mal4") == ["1.1.1.1", "2.2.2.2", "3.3.3.3"] and len(feeds.requests) == n


def test_many_to_many_and_family_separation(client, feeds):
    v4, v6, other = make_list(client, "v4"), make_list(client, "v6", "ipv6"), make_list(client, "other")
    sid = make_source(client, "mix", [v4, v6, other])
    feeds.routes["/mix"] = "2606:4700::2\n8.8.8.8\n2606:4700::/48\n1.1.1.0/24\n"
    refresh(client, sid)
    assert values(client, "v4") == values(client, "other") == ["1.1.1.0/24", "8.8.8.8"]
    assert values(client, "v6") == ["2606:4700::/48", "2606:4700::2"]


def test_only_affected_lists_are_recalculated(client, feeds):
    la, lb = make_list(client, "la"), make_list(client, "lb")
    a, b = make_source(client, "a", [la]), make_source(client, "b", [lb])
    feeds.routes.update({"/a": "1.1.1.1\n", "/b": "2.2.2.2\n"})
    refresh(client, a, b)

    def revisions():
        with client.factory() as db:
            return {x.id: (x.revision, x.published_revision) for x in db.query(IntelList)}
    before = revisions()
    feeds.routes["/a"] = "1.1.1.1\n9.9.9.9\n"
    refresh(client, a)
    after = revisions()
    assert after[lb] == before[lb] and after[la][0] == before[la][0] + 1


def test_edl_format_headers_and_conditional_requests(client, feeds):
    two_sources(client, feeds)
    r = ip_feed(client, "Mal4")
    assert r.headers["content-type"].startswith("text/plain") and r.text == "1.1.1.1\n2.2.2.2\n3.3.3.3\n"
    etag = r.headers["etag"]
    assert r.headers["cache-control"] == "no-cache" and r.headers["last-modified"].endswith("GMT")
    for header in (etag, f"W/{etag}", f'"zzz", {etag}'):
        assert ip_feed(client, "Mal4", headers={"If-None-Match": header}).status_code == 304
    assert ip_feed(client, "Mal4", headers={"If-None-Match": '"zzz"'}).status_code == 200


def test_unchanged_content_writes_no_snapshot(client, feeds):
    _, a, b = two_sources(client, feeds)
    etag = ip_feed(client, "Mal4").headers["etag"]
    with client.factory() as db:
        before = db.scalar(select(func.max(IntelSnapshot.id)))
    refresh(client, a, b)
    api(client, "PATCH", f"/sources/{b}", {"list_ids": []})
    api(client, "PATCH", f"/sources/{b}", {"list_ids": [1]})
    publish()
    with client.factory() as db:
        assert db.scalar(select(func.max(IntelSnapshot.id))) == before
    assert ip_feed(client, "Mal4").headers["etag"] == etag


def test_failed_aggregation_serves_the_previous_snapshot_and_retries(client, feeds, monkeypatch):
    lid, a, _ = two_sources(client, feeds)
    real = publication.build_body

    def boom(*args):
        raise RuntimeError("out of memory")
    monkeypatch.setattr(publication, "build_body", boom)
    feeds.routes["/a"] = "7.7.7.7\n"
    refresh(client, a)
    assert values(client, "Mal4") == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
    state = api(client, "GET", f"/lists/{lid}")
    assert state["rebuild_pending"] and "previous content" in state["last_error"]
    monkeypatch.setattr(publication, "build_body", real)
    publish()
    assert values(client, "Mal4") == ["2.2.2.2", "3.3.3.3", "7.7.7.7"]
    assert api(client, "GET", f"/lists/{lid}")["last_error"] is None


def test_snapshot_history_is_bounded(client, feeds):
    lid, a, _ = two_sources(client, feeds)
    for i in range(8):
        feeds.routes["/a"] = f"1.1.1.{i}\n"
        refresh(client, a)
    with client.factory() as db:
        assert db.scalar(select(func.count()).select_from(IntelSnapshot)) == 5


def test_empty_list_behaviour(client, feeds):
    lid, a, b = two_sources(client, feeds)
    for s in (a, b):
        api(client, "PATCH", f"/sources/{s}", {"enabled": False})
    publish()
    assert ip_feed(client, "Mal4").status_code == 200 and ip_feed(client, "Mal4").text == ""
    put_settings(client, {"edl_empty_behaviour": "return-error"}, confirm=True)
    assert ip_feed(client, "Mal4").status_code == 503


def test_empty_list_keep_previous(client, feeds):
    lid, a, b = two_sources(client, feeds)
    put_settings(client, {"edl_empty_behaviour": "keep-previous"}, confirm=True)
    for s in (a, b):
        api(client, "PATCH", f"/sources/{s}", {"enabled": False})
    publish()
    assert len(values(client, "Mal4")) == 3 and api(client, "GET", f"/lists/{lid}")["retained"]
    api(client, "PATCH", f"/sources/{a}", {"enabled": True})
    publish()
    assert len(values(client, "Mal4")) == 2 and not api(client, "GET", f"/lists/{lid}")["retained"]


def test_unpublished_unknown_and_disabled_lists(client, feeds):
    lid = make_list(client, "New")
    publish()
    assert ip_feed(client, "New").status_code == 503 and ip_feed(client, "nope").status_code == 404
    _, a, _ = two_sources(client, feeds)
    api(client, "PATCH", "/lists/2", {"enabled": False})
    assert ip_feed(client, "Mal4").status_code == 503
    api(client, "PATCH", "/lists/2", {"enabled": True})
    publish()
    assert len(values(client, "Mal4")) == 3


def test_feed_follows_the_existing_authentication_and_publishing_switch(client, feeds):
    two_sources(client, feeds)
    put_settings(client, {"edl_user": "fw", "edl_password": "s3cret"}, confirm=True)
    assert ip_feed(client, "Mal4").status_code == 401
    assert ip_feed(client, "Mal4", auth=("fw", "s3cret")).status_code == 200
    put_settings(client, {"edl_publishing_enabled": False}, confirm=True)
    assert ip_feed(client, "Mal4", auth=("fw", "s3cret")).status_code == 503


def test_delete_source_withdraws_its_contribution(client, feeds):
    _, a, b = two_sources(client, feeds)
    api(client, "DELETE", f"/sources/{a}")
    publish()
    assert values(client, "Mal4") == ["2.2.2.2", "3.3.3.3"]
    api(client, "GET", f"/sources/{a}", expect=404)


def test_url_feeds_and_tables_are_independent(client, feeds):
    from conftest import feed, post
    make_list(client, "default")
    post(client, ["a.example.com"])
    sid = make_source(client, "x", [1])
    feeds.routes["/x"] = "1.1.1.1\n"
    refresh(client, sid)
    assert feed(client).text == "a.example.com/\n" and values(client, "default") == ["1.1.1.1"]


def test_indicator_queries(client, feeds):
    lid, a, b = two_sources(client, feeds)
    assert api(client, "GET", "/indicators")["total"] == 3
    assert api(client, "GET", f"/indicators?source_id={a}")["total"] == 2
    assert api(client, "GET", f"/indicators?list_id={lid}&q=3.&family=ipv4")["indicators"][0]["value"] == "3.3.3.3"
    assert api(client, "GET", "/indicators?q=%25")["total"] == 0
    api(client, "GET", "/indicators/8.8.8.8", expect=404)
    api(client, "GET", "/indicators/nonsense", expect=422)
    feeds.routes["/a"] = "9.9.9.0/24\n"
    refresh(client, a)
    assert api(client, "GET", "/indicators/9.9.9.0/24")["type"] == "network"
