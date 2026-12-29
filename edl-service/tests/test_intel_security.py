"""SSRF protections, limits, credential handling, API and admin access."""
import datetime as dt
import http.server
import logging
import ssl
import threading

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.intel import fetch
from app.intel.models import IntelSource
from conftest import KEY, csrf, login, ui_post
from intel_helpers import api, feeds, last_run, make_list, make_source, refresh, values  # noqa: F401

SECRET = "hunter2-TOPSECRET"


def outcome(client, feeds, **kw):
    sid = make_source(client, "s", **kw)
    refresh(client, sid)
    return last_run(client, sid)


@pytest.mark.parametrize("host", [
    "127.0.0.1", "127.1.2.3", "[::1]", "[::ffff:127.0.0.1]", "169.254.169.254", "[fe80::1]", "0.0.0.0",
    "100.100.100.200", "168.63.129.16", "[fd00:ec2::254]", "224.0.0.1", "[64:ff9b::7f00:1]", "[2002:7f00:1::]",
])
@pytest.mark.parametrize("allow_private", [False, True])
def test_never_allowed_destinations(client, feeds, host, allow_private):
    run = outcome(client, feeds, feed_url=f"https://{host}/s", allow_private=allow_private)
    assert run["status"] == "failed" and "destination refused" in run["error_message"] and feeds.requests == []


@pytest.mark.parametrize("address", ["10.0.0.1", "192.168.1.1", "172.20.0.1", "100.64.0.1", "fd12::1"])
def test_private_needs_explicit_allowance(client, feeds, address):
    feeds.dns["feeds.example.net"] = [address]
    feeds.routes["/s"] = "1.1.1.1\n"
    sid = make_source(client, "s")
    refresh(client, sid)
    assert "private" in last_run(client, sid)["error_message"] and feeds.requests == []
    api(client, "PATCH", f"/sources/{sid}", {"allow_private": True})
    assert refresh(client, sid) == {sid: "success"}


def test_one_prohibited_dns_answer_refuses_the_host(client, feeds):
    feeds.dns["feeds.example.net"] = ["93.184.216.34", "127.0.0.1"]
    assert "loopback" in outcome(client, feeds)["error_message"] and feeds.requests == []


def test_connection_is_pinned_to_the_checked_address(client, feeds):
    feeds.routes["/s"] = "1.1.1.1\n"
    assert outcome(client, feeds)["status"] == "success"
    r = feeds.requests[0]
    assert r.url.host == "93.184.216.34" and r.headers["host"] == "feeds.example.net"
    assert r.extensions["sni_hostname"] == "feeds.example.net"


@pytest.mark.parametrize("location,message", [
    ("https://127.0.0.1/x", "loopback"), ("https://internal.example.net/x", "private"),
    ("http://feeds.example.net/x", "HTTPS to HTTP"), ("file:///etc/passwd", "valid http"),
    ("https://user:pw@feeds.example.net/x", "not in the URL"),
])
def test_redirect_destinations_are_rechecked(client, feeds, location, message):
    feeds.dns["internal.example.net"] = ["10.9.9.9"]
    feeds.routes["/s"] = httpx.Response(302, headers={"Location": location})
    run = outcome(client, feeds)
    assert run["status"] == "failed" and message in run["error_message"] and len(feeds.requests) == 1


def test_redirect_limit_and_credentials_not_forwarded_cross_origin(client, feeds):
    feeds.routes["/s"] = httpx.Response(302, headers={"Location": "https://other.example.org/end"})
    feeds.routes["/end"] = "1.1.1.1\n"
    run = outcome(client, feeds, auth_type="bearer", auth_secret=SECRET, headers={"X-Key": SECRET})
    assert run["status"] == "success"
    first, second = feeds.requests
    assert first.headers["authorization"] == f"Bearer {SECRET}" and first.headers["x-key"] == SECRET
    assert "authorization" not in second.headers and "x-key" not in second.headers
    feeds.routes["/loop"] = httpx.Response(302, headers={"Location": "/loop"})
    sid = make_source(client, "loop")
    refresh(client, sid)
    assert "too many redirects" in last_run(client, sid)["error_message"]


def test_plain_http_is_opt_in(client, feeds):
    api(client, "POST", "/sources", {"name": "h", "feed_url": "http://feeds.example.net/s", "feed_format": "txt"},
        expect=422)
    feeds.routes["/s"] = "1.1.1.1\n"
    sid = make_source(client, "h", feed_url="http://feeds.example.net/s", allow_http=True)
    assert refresh(client, sid) == {sid: "success"}


@pytest.mark.parametrize("response", [
    httpx.Response(200, content=b"1.1.1.1\n" * 400),
    lambda r: httpx.Response(200, content=iter([b"1.1.1.1\n" * 100] * 4)),     # no Content-Length
])
def test_maximum_response_size(client, feeds, response):
    feeds.routes["/s"] = response
    run = outcome(client, feeds, max_response_bytes=1024)
    assert run["status"] == "failed" and "larger than" in run["error_message"]


def test_overall_deadline(client, feeds, monkeypatch):
    feeds.routes["/s"] = "1.1.1.1\n"
    ticks = iter(range(0, 10_000_000, 1000))
    monkeypatch.setattr(fetch.time, "monotonic", lambda: next(ticks))
    with pytest.raises(fetch.FetchError, match="deadline"):
        fetch.fetch(fetch.FetchSpec(url="https://feeds.example.net/s", deadline_seconds=1))


def test_credentials_are_never_returned_logged_or_stored_in_clear(client, feeds, caplog):
    caplog.set_level(logging.DEBUG)
    url = f"https://feeds.example.net/s?apikey={SECRET}"
    feeds.routes["/s"] = "1.1.1.1\n"
    make_list(client, "L")
    sid = make_source(client, "s", [1], feed_url=url, auth_type="basic", auth_username="u", auth_secret=SECRET,
                      headers={"X-Api-Key": SECRET})
    refresh(client, sid)
    feeds.routes["/s"] = httpx.ConnectError(f"cannot reach {url}")
    refresh(client, sid)
    seen = [client.get(f"/v1/intel/{p}", headers=KEY).text for p in
            ("sources", f"sources/{sid}", f"sources/{sid}/runs")]
    login(client)
    seen += [client.get(f"/admin/intel{p}").text for p in ("", "/sources", f"/sources/{sid}", "/history", "/lists")]
    seen += [client.get("/admin/audit").text, caplog.text]
    with client.factory() as db:
        row = db.get(IntelSource, sid)
        seen += [row.feed_url, row.auth_secret, row.headers]
    assert all(SECRET not in text for text in seen)
    assert api(client, "GET", f"/sources/{sid}")["feed_url"] == "https://feeds.example.net/s?apikey=***"
    assert feeds.requests[0].url.params["apikey"] == SECRET
    assert feeds.requests[0].headers["authorization"].startswith("Basic ")


@pytest.mark.parametrize("patch", [
    {"refresh_interval_seconds": 1}, {"headers": {"Host": SECRET}}, {"headers": {"X": f"{SECRET}\r\ny"}},
    {"feed_url": "nonsense-url"}, {"feed_format": "xml"}, {"unknown": SECRET}, {"name": ""},
    {"auth_type": "header", "auth_secret": SECRET}, {"min_indicators": 5, "max_indicators": 1},
])
def test_validation_errors_never_echo_input(client, feeds, patch):
    body = {"name": "s", "feed_url": "https://feeds.example.net/s", "feed_format": "txt", "auth_secret": SECRET,
            **patch}
    r = client.post("/v1/intel/sources", json=body, headers=KEY)
    assert r.status_code == 422 and SECRET not in r.text and "Traceback" not in r.text


def test_moving_a_source_requires_reentering_secrets(client, feeds):
    sid = make_source(client, "s", auth_type="bearer", auth_secret=SECRET, headers={"X-K": "v"})
    api(client, "PATCH", f"/sources/{sid}", {"description": "same server"})
    api(client, "PATCH", f"/sources/{sid}", {"feed_url": "https://evil.example.org/s"}, expect=422)
    api(client, "PATCH", f"/sources/{sid}", {"feed_url": "https://evil.example.org/s", "auth_secret": "new",
                                             "headers": {}})


def test_duplicate_names_and_bad_references(client, feeds):
    make_source(client, "s")
    api(client, "POST", "/sources", {"name": "s", "feed_url": "https://feeds.example.net/s", "feed_format": "txt"},
        expect=409)
    make_list(client, "L")
    api(client, "POST", "/lists", {"name": "l", "address_family": "ipv4"}, expect=409)
    api(client, "POST", "/lists", {"name": "bad name", "address_family": "ipv4"}, expect=422)
    api(client, "PATCH", "/lists/1", {"address_family": "ipv6"}, expect=422)
    api(client, "PATCH", "/sources/1", {"list_ids": [99]}, expect=422)
    api(client, "GET", "/sources/99", expect=404)


@pytest.mark.parametrize("method,path", [("get", "/sources"), ("post", "/sources"), ("get", "/lists"),
                                         ("post", "/sources/1/fetch"), ("delete", "/sources/1"),
                                         ("get", "/indicators")])
def test_management_api_needs_the_admin_key(client, method, path):
    assert getattr(client, method)("/v1/intel" + path).status_code == 401
    host = {"Authorization": f"Bearer {client.token}"}
    assert getattr(client, method)("/v1/intel" + path, headers=host).status_code == 401


def test_admin_pages_workflow(client, feeds):
    assert client.get("/admin/intel", follow_redirects=False).status_code == 303
    login(client)
    page = "/admin/intel/lists"
    r = ui_post(client, "/admin/intel/lists", page, name="TI-C2-v4", category="C2", address_family="ipv4")
    assert r.status_code == 303
    r = ui_post(client, "/admin/intel/sources", page, name="ui", feed_url="https://feeds.example.net/ui",
                feed_format="csv", csv_column="ip", csv_has_header="on", csv_delimiter=",", auth_type="bearer",
                auth_secret=SECRET, headers="X-A: 1\nX-B: 2", refresh_interval_seconds="3600",
                connect_timeout="10", read_timeout="60", max_response_bytes="1000000", list_ids="1",
                enabled="on", verify_tls="on", min_indicators="", change_protection="on", max_change_percent="50")
    assert r.status_code == 303, r.text
    feeds.routes["/ui"] = "ip,x\n1.1.1.1,a\n"
    assert ui_post(client, "/admin/intel/sources/1/fetch", page).status_code == 303
    from app.intel.scheduler import intel_engine
    intel_engine.run_once()
    assert values(client, "TI-C2-v4") == ["1.1.1.1"]
    for path in ("", "/sources", "/sources/new", "/sources/1", "/lists", "/history", "/history?source=1"):
        r = client.get("/admin/intel" + path)
        assert r.status_code == 200 and SECRET not in r.text, path
        assert "script-src" not in r.headers["content-security-policy"]
    # saving the form as shown keeps secrets and URL
    r = ui_post(client, "/admin/intel/sources/1", page, name="ui", feed_url="https://feeds.example.net/ui",
                feed_format="csv", csv_column="ip", csv_has_header="on", csv_delimiter=",", auth_type="bearer",
                refresh_interval_seconds="7200", connect_timeout="10", read_timeout="60",
                max_response_bytes="1000000", list_ids="1", enabled="on", verify_tls="on")
    assert r.status_code == 303, r.text
    src = api(client, "GET", "/sources/1")
    assert src["auth_secret_configured"] and src["header_names"] == ["X-A", "X-B"]
    r = ui_post(client, "/admin/intel/sources", page, name="x", feed_url="bad", feed_format="txt",
                auth_secret=SECRET)
    assert r.status_code == 422 and SECRET not in r.text
    assert ui_post(client, "/admin/intel/sources/1/toggle", page).status_code == 303
    assert ui_post(client, "/admin/intel/lists/1", page, category="c", source_ids="1").status_code == 303
    assert client.post("/admin/intel/sources/1/delete", data={"csrf_token": "wrong"}).status_code == 403
    assert ui_post(client, "/admin/intel/sources/1/delete", page).status_code == 303
    assert "intel.source.delete" in client.get("/admin/audit").text


# ---------------------------------------------------------------- real TLS against a pinned address
def _cert(tmp_path, name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    pem = tmp_path / f"{name}.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return pem


def test_real_tls_verifies_the_host_name_although_connecting_by_address(tmp_path, monkeypatch):
    pem = _cert(tmp_path, "feed.test")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "8")
            self.end_headers()
            self.wfile.write(b"1.1.1.1\n")

        def log_message(self, *a):
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, *a):
            pass
    server = Server(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(fetch, "resolve", lambda h, p: ["127.0.0.1"])
        monkeypatch.setattr(fetch, "address_problem", lambda a, p: None)
        port = server.server_address[1]

        def get(host, **kw):
            return fetch.fetch(fetch.FetchSpec(url=f"https://{host}:{port}/", **kw))
        with pytest.raises(fetch.FetchError, match="TLS failure"):
            get("feed.test")                                  # untrusted certificate
        assert get("feed.test", verify_tls=False).body.read() == b"1.1.1.1\n"
        monkeypatch.setattr(fetch, "SSL_CONTEXT", ssl.create_default_context(cafile=str(pem)))
        assert get("feed.test").body.read() == b"1.1.1.1\n"
        with pytest.raises(fetch.FetchError, match="TLS failure"):
            get("other.test")                                 # trusted CA, wrong name
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("error", [httpx.ConnectTimeout("x"), httpx.ConnectError("x")])
def test_next_checked_address_is_tried_when_one_does_not_connect(client, feeds, error):
    feeds.dns["feeds.example.net"] = ["2606:4700::1", "93.184.216.34"]
    feeds.routes["/s"] = lambda r: error if r.url.host == "2606:4700::1" else httpx.Response(200, content="1.1.1.1\n")
    assert outcome(client, feeds)["status"] == "success" and len(feeds.requests) == 2
