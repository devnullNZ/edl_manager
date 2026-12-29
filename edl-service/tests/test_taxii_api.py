"""API, admin pages, authentication, secrets and SSRF."""
import base64
import logging

import httpx
import pytest

from app import db as dbmod
from app.db import AuditLog
from app.intel.models import IntelSource
from intel_helpers import api, feeds, make_list, values  # noqa: F401
from taxii_helpers import BASE, COLLECTION, ROOT, Taxii, indicator, make_taxii, state, sync
from conftest import CSRF

A = "93.184.216.34"
SECRET = "s3cret-token-value"


@pytest.fixture
def server(feeds):  # noqa: F811
    return Taxii(feeds)


def test_discovery_collections_and_test_retrieval(client, server, feeds):
    server.put(indicator(1, A), indicator(2, pattern="[url:value = 'http://x/']"))
    s = make_taxii(client, auth_type="bearer", auth_secret=SECRET, api_root="", collection_id="", enabled=False)
    found = api(client, "POST", f"/taxii/{s}/discover")
    assert found["default"] == ROOT and found["api_roots"][0]["collections"][0]["id"] == COLLECTION
    # a root on a server the administrator did not configure gets no request, so no credentials
    assert "another server" in found["api_roots"][1]["error"]
    assert not [r for r in feeds.requests if r.headers["host"] == "other.example.net"]
    assert api(client, "POST", f"/taxii/{s}/test")["discovery"]["title"] == "Mock"
    api(client, "PATCH", f"/taxii/{s}", {"api_root": ROOT, "collection_id": COLLECTION})
    assert api(client, "POST", f"/taxii/{s}/test")["collection"]["title"] == "Bad addresses"
    got = api(client, "POST", f"/taxii/{s}/test-retrieval")
    assert got["counts"] == {"ok": 1, "unsupported": 1}
    assert state(client, s)["objects"]["total"] == 0 and state(client, s)["active_generation_id"] is None


@pytest.mark.parametrize("auth, header, expected", [
    ({"auth_type": "bearer", "auth_secret": SECRET}, "authorization", f"Bearer {SECRET}"),
    ({"auth_type": "basic", "auth_username": "u", "auth_secret": SECRET}, "authorization",
     "Basic " + base64.b64encode(f"u:{SECRET}".encode()).decode()),
    ({"auth_type": "header", "auth_header_name": "X-Key", "auth_secret": SECRET}, "x-key", SECRET),
    ({"headers": {"X-Extra": SECRET}}, "x-extra", SECRET),
])
def test_authentication_is_sent_and_never_shown(client, server, feeds, caplog, auth, header, expected):
    caplog.set_level(logging.DEBUG)
    server.put(indicator(1, A))
    s = make_taxii(client, lists=[make_list(client, "v4")], **auth)
    assert sync(client, s) == "success"
    assert all(r.headers[header] == expected and r.headers["accept"].startswith("application/taxii+json")
               for r in feeds.requests)
    with dbmod.SessionLocal() as db:
        stored = db.get(IntelSource, s)
        assert SECRET not in stored.auth_secret + stored.headers + stored.feed_url
        audit = " ".join(f"{a.detail}" for a in db.query(AuditLog))
    shown = [client.get(f"/v1/intel/taxii/{s}", headers={"X-API-Key": "k"}).text, audit, caplog.text,
             client.get(f"/v1/intel/taxii/{s}/runs", headers={"X-API-Key": "k"}).text]
    client.post("/admin/login", data={"password": "pw", "username": "admin",
                                      "csrf_token": CSRF.search(client.get("/admin/login").text)[1]})
    shown += [client.get("/admin/intel/taxii").text, client.get(f"/admin/intel/taxii/{s}").text]
    assert not any(SECRET in text or expected in text for text in shown)


def test_a_401_fails_cleanly(client, server, feeds):
    feeds.routes[f"/api1/collections/{COLLECTION}/"] = httpx.Response(401, content=SECRET)
    s = make_taxii(client, auth_type="bearer", auth_secret=SECRET)
    assert sync(client, s) == "failed"
    assert state(client, s)["last_error"] == "the feed server answered HTTP 401"


def test_moving_to_another_server_needs_the_credentials_again(client, server):
    s = make_taxii(client, auth_type="bearer", auth_secret=SECRET)
    api(client, "PATCH", f"/taxii/{s}", {"api_root": "https://other.example.net/r/"}, expect=422)
    api(client, "PATCH", f"/taxii/{s}", {"feed_url": "https://other.example.net/taxii2/"}, expect=422)
    api(client, "PATCH", f"/taxii/{s}", {"api_root": "https://other.example.net/r/", "auth_secret": "new-one"})
    assert state(client, s)["full_resync_pending"]


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "10.1.2.3", "::1"])
def test_ssrf_protection(client, server, feeds, address):
    feeds.dns["taxii.example.net"] = [address]
    s = make_taxii(client)
    assert sync(client, s) == "failed"
    assert "destination refused" in state(client, s)["last_error"] and not feeds.requests


def test_redirects_are_checked_and_drop_credentials(client, server, feeds):
    path = f"/api1/collections/{COLLECTION}/"
    feeds.dns["evil.example.net"] = ["127.0.0.1"]
    feeds.routes[path] = httpx.Response(302, headers={"location": "https://evil.example.net/x"})
    s = make_taxii(client, auth_type="bearer", auth_secret=SECRET)
    assert sync(client, s) == "failed" and "loopback" in state(client, s)["last_error"]
    feeds.routes[path] = httpx.Response(302, headers={"location": "https://elsewhere.example.net/x"})
    feeds.routes["/x"] = server._json(server._collection())
    sync(client, s)
    moved = [r for r in feeds.requests if r.headers["host"] == "elsewhere.example.net"]
    assert moved and "authorization" not in moved[0].headers


@pytest.mark.parametrize("body", [
    {"feed_url": "http://taxii.example.net/taxii2/"}, {"feed_url": BASE + "/taxii2/?key=abc"},
    {"feed_url": "https://u:p@taxii.example.net/"}, {"api_root": "ftp://x/"}, {"api_root": ROOT + "?k=1"},
    {"collection_id": "a/b"}, {"collection_id": ".."}, {"page_size": 0}, {"pattern_handling": "all"},
    {"collection_id": ""}, {"feed_format": "csv", "format_config": {"column": "a"}, "source_type": "dnsbl",
                            "nonsense": 1},
])
def test_invalid_configuration_is_refused(client, server, body):
    full = {"name": "t", "feed_url": BASE + "/taxii2/", "api_root": ROOT, "collection_id": COLLECTION,
            "enabled": True, **body}
    api(client, "POST", "/taxii", full, expect=422)
    assert api(client, "GET", "/taxii")["sources"] == []


def test_types_keep_to_their_own_endpoints(client, server):
    s = make_taxii(client)
    api(client, "GET", f"/sources/{s}", expect=404)
    api(client, "PATCH", f"/sources/{s}", {"name": "x"}, expect=404)
    assert api(client, "GET", "/sources")["sources"] == []
    api(client, "GET", "/dnsbl/1", expect=404)
    api(client, "GET", "/taxii/999", expect=404)
    assert client.get("/v1/intel/taxii").status_code in (401, 403)


def test_admin_pages(client, server):
    server.put(indicator(1, A))
    lst = make_list(client, "v4")
    assert client.get("/admin/intel/taxii", follow_redirects=False).status_code in (302, 303, 401)
    client.post("/admin/login", data={"password": "pw", "username": "admin",
                                      "csrf_token": CSRF.search(client.get("/admin/login").text)[1]})
    token = CSRF.search(client.get("/admin/intel/taxii/new").text)[1]
    form = {"csrf_token": token, "name": "web", "feed_url": BASE + "/taxii2/", "api_root": ROOT,
            "collection_id": COLLECTION, "pattern_handling": "single", "page_size": "100", "max_objects": "1000",
            "full_resync_hours": "24", "refresh_interval_seconds": "3600", "connect_timeout": "10",
            "read_timeout": "60", "max_response_bytes": "1000000", "auth_type": "none", "verify_tls": "on",
            "list_ids": str(lst)}
    assert client.post("/admin/intel/taxii", data={**form, "csrf_token": "bad"}).status_code == 403
    assert client.post("/admin/intel/taxii", data={**form, "page_size": "x"}).status_code == 422
    page = client.post("/admin/intel/taxii", data=form)
    assert page.status_code == 200 and "saved" in page.text
    s = api(client, "GET", "/taxii")["sources"][0]["id"]
    for action, expected in (("test", "Bad addresses"), ("discover", COLLECTION), ("test-retrieval", A),
                             ("toggle", "updated"), ("sync", "queued"), ("resync", "queued")):
        r = client.post(f"/admin/intel/taxii/{s}/{action}", data={"csrf_token": token})
        assert r.status_code == 200 and expected in r.text, action
    assert "Edit TAXII source" in client.get(f"/admin/intel/taxii/{s}").text
    assert client.get("/admin/intel/history").status_code == 200
    assert client.get("/admin/intel/sources").status_code == 200
    r = client.post(f"/admin/intel/taxii/{s}/delete", data={"csrf_token": token})
    assert "deleted" in r.text and api(client, "GET", "/taxii")["sources"] == []
    with dbmod.SessionLocal() as db:
        assert {"intel.taxii.create", "intel.taxii.discover", "intel.taxii.delete"} <= {a.action for a in db.query(AuditLog)}


@pytest.mark.parametrize("root", ["https://x:abc/", "http://["])
def test_a_hostile_discovery_document_is_an_error_not_a_crash(client, server, feeds, root):
    feeds.routes["/taxii2/"] = server._json({"title": "t\ud800\u0000", "api_roots": [root]})
    s = make_taxii(client)
    assert "invalid API Root" in api(client, "POST", f"/taxii/{s}/discover", expect=502)["detail"]["errors"][0]
    feeds.routes["/taxii2/"] = server._json({"title": "t\ud800\u0000", "api_roots": []})
    assert api(client, "POST", f"/taxii/{s}/discover")["title"] == "t"
