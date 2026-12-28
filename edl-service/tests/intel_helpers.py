"""Mocked HTTP feeds and small API helpers for the threat intelligence tests (no live providers)."""
import httpx
import pytest

from app import db as dbmod
from app.intel import fetch
from app.intel.scheduler import intel_engine
from conftest import KEY

PUBLIC = "93.184.216.34"


class Feeds:
    """url path -> body (str/bytes), httpx.Response, exception, or callable(request)."""

    def __init__(self):
        self.routes, self.requests, self.dns = {}, [], {}

    def handler(self, request):
        self.requests.append(request)
        item = self.routes.get(request.url.path, httpx.Response(404))
        if callable(item):
            item = item(request)
        if isinstance(item, Exception):
            raise item
        if isinstance(item, (str, bytes)):
            return httpx.Response(200, content=item)
        return item

    def resolve(self, host, port):
        return self.dns.get(host, [host] if host.replace(".", "").isdigit() or ":" in host else [PUBLIC])


@pytest.fixture
def feeds(monkeypatch):
    f = Feeds()
    monkeypatch.setattr(fetch, "TRANSPORT", httpx.MockTransport(f.handler))
    monkeypatch.setattr(fetch, "resolve", f.resolve)
    intel_engine._stop.clear()
    return f


def api(c, method, path, body=None, expect=None):
    r = c.request(method, "/v1/intel" + path, json=body, headers=KEY)
    if expect is None:
        assert r.status_code < 300, r.text
    else:
        assert r.status_code == expect, r.text
    return r.json()


def make_list(c, name, family="ipv4", **kw):
    return api(c, "POST", "/lists", {"name": name, "address_family": family, **kw})["id"]


def make_source(c, name, lists=(), **kw):
    body = {"name": name, "feed_url": f"https://feeds.example.net/{name}", "feed_format": "txt",
            "list_ids": list(lists), **kw}
    return api(c, "POST", "/sources", body)["id"]


def refresh(c, *source_ids):
    """Queue a manual fetch for each source and run one worker pass. Returns {source id: status}."""
    for sid in source_ids:
        api(c, "POST", f"/sources/{sid}/fetch", expect=202)
    return intel_engine.run_once()


def publish():
    from app.intel import publication
    publication.publish_dirty(dbmod.SessionLocal)


def ip_feed(c, name, **kw):
    return c.get(f"/edl/ip/{name}", **kw)


def values(c, name):
    r = ip_feed(c, name)
    assert r.status_code == 200, r.text
    return r.text.splitlines()


def last_run(c, sid):
    return api(c, "GET", f"/sources/{sid}/runs")["runs"][0]
