"""SSRF-resistant feed retrieval.

Every hop (including each redirect) is resolved here, EVERY resolved address is checked, and the
connection is made to the checked address itself, so a second DNS answer cannot redirect it (rebinding).
TLS is still verified against the host name. Proxy environment variables are ignored on purpose: a proxy
would resolve the name again, outside these checks.

Error messages are fixed text: they never include the URL, headers or an exception string, any of which
could carry a credential."""
import ipaddress
import socket
import ssl
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import IO
from urllib.parse import urljoin, urlsplit

import httpx

from .. import __version__

TRANSPORT: httpx.BaseTransport | None = None      # test hook (mocked feeds)
SSL_CONTEXT: ssl.SSLContext | None = None         # test hook (private CA)

_METADATA = {ipaddress.ip_address(a) for a in
             ("169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "fd00:ec2::254")}
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class FetchError(Exception):
    def __init__(self, message: str, status: int | None = None, size: int | None = None):
        super().__init__(message)
        self.status, self.size = status, size


@dataclass(repr=False)
class FetchSpec:
    url: str
    headers: dict[str, str] = field(default_factory=dict)     # includes any authentication
    verify_tls: bool = True
    allow_http: bool = False
    allow_private: bool = False
    connect_timeout: float = 10.0
    read_timeout: float = 60.0
    max_bytes: int = 20 * 1024 * 1024
    deadline_seconds: float = 600.0
    max_redirects: int = 3
    etag: str | None = None
    last_modified: str | None = None
    accept: str = "*/*"
    chunk_size: int | None = 65536      # None: check the deadline after every network read


@dataclass
class FetchResult:
    status: int
    size: int = 0
    body: IO[bytes] | None = None          # None for 304
    etag: str | None = None
    last_modified: str | None = None
    headers: dict[str, str] = field(default_factory=dict)    # response headers, lower-case names

    @property
    def not_modified(self) -> bool:
        return self.status == 304


def address_problem(address: str, allow_private: bool) -> str | None:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.version == 6:   # look through IPv6 forms that carry an IPv4 destination
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is None and ip in _NAT64:
            inner = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return address_problem(str(inner), allow_private)
    if ip in _METADATA:
        return "a cloud metadata service"
    if ip.is_loopback:
        return "a loopback address"
    if ip.is_link_local:
        return "a link-local address"
    if ip.is_unspecified or ip.is_multicast or (ip.version == 4 and ip.is_reserved):
        return "an unusable (unspecified, multicast or reserved) address"
    if not ip.is_global and not allow_private:
        return "a private or internal address (not allowed for this source)"
    return None


def resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    return list(dict.fromkeys(i[4][0] for i in infos))


def check_url(url: str, allow_http: bool) -> tuple[str, str, int]:
    """(scheme, host, port) of an acceptable URL."""
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname
        if parts.scheme not in ("http", "https") or not host:
            raise ValueError
        httpx.URL(url)
    except (ValueError, httpx.InvalidURL):
        raise FetchError("the feed URL must be a valid http(s) URL") from None
    if parts.username is not None or parts.password is not None:
        raise FetchError("put credentials in the authentication settings, not in the URL")
    if parts.scheme == "http" and not allow_http:
        raise FetchError("plain HTTP is not enabled for this source")
    return parts.scheme, host, port or (443 if parts.scheme == "https" else 80)


def _checked_addresses(host: str, port: int, allow_private: bool) -> list[str]:
    try:
        addresses = resolve(host, port)
    except (OSError, UnicodeError):
        raise FetchError("the feed host name could not be resolved") from None
    if not addresses:
        raise FetchError("the feed host name could not be resolved")
    for address in addresses:          # one bad answer refuses the whole host
        problem = address_problem(address, allow_private)
        if problem:
            raise FetchError(f"destination refused: the feed host resolves to {problem}")
    return addresses


def _transport_error(exc: Exception) -> str:
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, ssl.SSLError):
            return "TLS failure (certificate or handshake)"
        seen = seen.__cause__ or seen.__context__
    if "CERTIFICATE" in str(exc).upper() or "SSL" in str(exc).upper():
        return "TLS failure (certificate or handshake)"
    if isinstance(exc, httpx.TimeoutException):
        return "timed out"
    if isinstance(exc, httpx.ConnectError):
        return "could not connect"
    return f"HTTP transfer failed ({type(exc).__name__})"


def fetch(spec: FetchSpec, stop: threading.Event | None = None) -> FetchResult:
    deadline = time.monotonic() + spec.deadline_seconds
    url = spec.url
    first_origin = check_url(url, spec.allow_http)
    verify = (SSL_CONTEXT or True) if spec.verify_tls else False
    timeout = httpx.Timeout(spec.read_timeout, connect=spec.connect_timeout, pool=spec.connect_timeout)
    with httpx.Client(transport=TRANSPORT, verify=verify, trust_env=False, timeout=timeout,
                      follow_redirects=False) as client:
        for _ in range(spec.max_redirects + 1):
            scheme, host, port = origin = check_url(url, spec.allow_http)
            addresses = _checked_addresses(host, port, spec.allow_private)
            parsed = httpx.URL(url)
            headers = {"User-Agent": f"EDL-Publisher/{__version__}", "Accept": spec.accept}
            if origin == first_origin:      # never forward credentials to another origin
                headers.update(spec.headers)
                if spec.etag:
                    headers["If-None-Match"] = spec.etag
                if spec.last_modified:
                    headers["If-Modified-Since"] = spec.last_modified
            headers["Host"] = parsed.netloc.decode("ascii")
            sni = parsed.raw_host.decode("ascii")
            for i, address in enumerate(addresses):
                if stop is not None and stop.is_set():
                    raise FetchError("interrupted by shutdown")
                request = client.build_request("GET", parsed.copy_with(host=address), headers=headers,
                                               extensions={"sni_hostname": sni})
                try:
                    response = client.send(request, stream=True)
                    break
                except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                    if i == len(addresses) - 1:
                        raise FetchError(_transport_error(exc)) from None
                except (httpx.HTTPError, ssl.SSLError, OSError, ValueError) as exc:
                    raise FetchError(_transport_error(exc)) from None
            try:
                status = response.status_code
                if status in (301, 302, 303, 307, 308):
                    location = response.headers.get("location")
                    if not location:
                        raise FetchError("redirect without a destination", status)
                    target = urljoin(url, location)
                    if scheme == "https" and target.lower().startswith("http:"):
                        raise FetchError("refused a redirect from HTTPS to HTTP", status)
                    url = target
                    continue
                if status == 304:
                    return FetchResult(status=304, etag=response.headers.get("etag"),
                                       last_modified=response.headers.get("last-modified"))
                if status != 200:
                    raise FetchError(f"the feed server answered HTTP {status}", status)
                return _download(response, spec, deadline, stop)
            finally:
                response.close()
        raise FetchError(f"too many redirects (maximum {spec.max_redirects})")


def _download(response: httpx.Response, spec: FetchSpec, deadline: float,
              stop: threading.Event | None) -> FetchResult:
    declared = response.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > spec.max_bytes:
        raise FetchError(f"response is larger than the {spec.max_bytes} byte limit", 200, int(declared))
    body = tempfile.SpooledTemporaryFile(max_size=4 * 1024 * 1024)
    size = 0
    try:
        for chunk in response.iter_bytes(spec.chunk_size):
            size += len(chunk)          # counted after decompression
            if size > spec.max_bytes:
                raise FetchError(f"response is larger than the {spec.max_bytes} byte limit", 200, size)
            if time.monotonic() > deadline:
                raise FetchError("timed out: the download exceeded the overall deadline", 200, size)
            if stop is not None and stop.is_set():
                raise FetchError("interrupted by shutdown", 200, size)
            body.write(chunk)
    except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
        body.close()
        raise FetchError(_transport_error(exc), 200, size) from None
    except FetchError:
        body.close()
        raise
    body.seek(0)
    etag, modified = response.headers.get("etag"), response.headers.get("last-modified")
    return FetchResult(status=200, size=size, body=body, headers=dict(response.headers),
                       etag=etag if etag and len(etag) <= 512 else None,
                       last_modified=modified if modified and len(modified) <= 128 else None)
