"""The read-only parts of TAXII 2.1: discovery, API Root, collections and object pages.

Every request goes through ``fetch.fetch``, so the SSRF, redirect, TLS, timeout and size protections of HTTP
feeds apply unchanged. URLs named by a server are checked like any other, and credentials are never sent to
an origin the administrator did not configure."""
import json
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from urllib.parse import urlencode, urljoin, urlsplit

from .. import fetch
from .stix import timestamp

MEDIA_TYPE = "application/taxii+json;version=2.1"
MAX_PAGES = 10_000
_TOO_LONG = "the retrieval exceeded INTEL_TAXII_MAX_RETRIEVAL_SECONDS"


class TaxiiError(Exception):
    """Fixed text only: never a URL, header or response body."""


@dataclass
class Page:
    objects: list
    added_last: str | None          # X-TAXII-Date-Added-Last
    size: int


def origin(url: str) -> tuple:
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)


def join(base: str, *parts: str) -> str:
    return base.rstrip("/") + "/" + "".join(p.strip("/") + "/" for p in parts)


@dataclass
class Budget:
    """What one whole retrieval may still use: time, and response bytes across every request."""

    deadline: float
    bytes_left: int | None = None

    def seconds(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TaxiiError(_TOO_LONG)
        return left


class _Stop:
    """Stops a request at shutdown, or when nobody is waiting for it any more."""

    def __init__(self, shutdown):
        self.abandoned, self.shutdown = threading.Event(), shutdown

    def is_set(self) -> bool:
        return self.abandoned.is_set() or (self.shutdown is not None and self.shutdown.is_set())


def _bounded(spec: fetch.FetchSpec, shutdown, seconds: float) -> fetch.FetchResult:
    """``fetch`` with a hard limit on elapsed time. Its own timeouts apply to single reads, and a server
    that trickles bytes (or a slow name lookup) can outlast them."""
    stop, done, lock, box = _Stop(shutdown), threading.Event(), threading.Lock(), {}

    def work() -> None:
        try:
            result = fetch.fetch(spec, stop)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller
            box["error"] = exc
        else:
            with lock:
                if stop.abandoned.is_set() and result.body is not None:
                    result.body.close()
                box["result"] = result
        finally:
            done.set()

    threading.Thread(target=work, name="intel-taxii-request", daemon=True).start()
    if not done.wait(seconds):
        with lock:
            stop.abandoned.set()
            late = box.get("result")
            if late is not None and late.body is not None:
                late.body.close()
        raise TaxiiError(_TOO_LONG)
    if "error" in box:
        raise box["error"]
    return box["result"]


def get(spec: fetch.FetchSpec, url: str, stop: threading.Event | None = None,
        budget: Budget | None = None) -> tuple[dict, fetch.FetchResult]:
    budget = budget or Budget(time.monotonic() + spec.deadline_seconds)
    seconds = budget.seconds()
    cap = spec.max_bytes if budget.bytes_left is None else min(spec.max_bytes, budget.bytes_left)
    attempt = replace(spec, url=url, accept=MEDIA_TYPE, etag=None, last_modified=None, chunk_size=None,
                      deadline_seconds=seconds, connect_timeout=min(spec.connect_timeout, seconds),
                      read_timeout=min(spec.read_timeout, seconds), max_bytes=cap)
    try:
        result = _bounded(attempt, stop, seconds)
    except fetch.FetchError as exc:
        if cap < spec.max_bytes and exc.size is not None and exc.size > cap:
            raise TaxiiError("the retrieval is larger than the limit for all its responses together") from None
        if time.monotonic() >= budget.deadline:
            raise TaxiiError(_TOO_LONG) from None
        raise
    if budget.bytes_left is not None:
        budget.bytes_left -= result.size
    if result.body is None:
        raise TaxiiError("unexpected HTTP 304")
    with result.body:
        if "json" not in result.headers.get("content-type", "").lower():
            raise TaxiiError("the server did not answer with JSON")
        try:
            document = json.load(result.body)
        except (ValueError, RecursionError):
            raise TaxiiError("the response is not valid JSON") from None
    if not isinstance(document, dict):
        raise TaxiiError("the response is not a TAXII resource")
    return document, result


def _strings(value, limit: int = 100) -> list[str]:
    return [x[:2000] for x in value[:limit] if isinstance(x, str)] if isinstance(value, list) else []


def _clean(value, limit: int) -> str:
    """Server text is shown to administrators: printable characters only."""
    return "".join(c if c.isprintable() else " " for c in str(value)[:limit]).strip()


def discover(spec: fetch.FetchSpec, stop=None) -> dict:
    """The discovery resource of the server URL (``/taxii2/`` is assumed if the URL has no path)."""
    url = spec.url if urlsplit(spec.url).path.strip("/") else join(spec.url, "taxii2")
    document, _ = get(spec, url, stop)
    if not isinstance(document.get("title"), str):
        raise TaxiiError("this is not a TAXII discovery resource")
    default = document.get("default")
    try:
        roots = [urljoin(url, _clean(r, 2000)) for r in _strings(document.get("api_roots"))]
        for root in roots:
            origin(root)                 # raises for a port that is not a number
        default = urljoin(url, _clean(default, 2000)) if isinstance(default, str) else None
    except ValueError:
        raise TaxiiError("the server named an invalid API Root URL") from None
    return {"title": _clean(document["title"], 256), "api_roots": roots, "default": default}


def collections(spec: fetch.FetchSpec, api_root: str, stop=None) -> list[dict]:
    document, _ = get(spec, join(api_root, "collections"), stop)
    found = document.get("collections", [])
    if not isinstance(found, list):
        raise TaxiiError("this is not a TAXII collections resource")
    return [{"id": _clean(c.get("id", ""), 128), "title": _clean(c.get("title", ""), 256),
             "can_read": c.get("can_read") is True} for c in found[:500] if isinstance(c, dict)]


def collection(spec: fetch.FetchSpec, api_root: str, collection_id: str, stop=None,
               budget: Budget | None = None) -> dict:
    document, _ = get(spec, join(api_root, "collections", collection_id), stop, budget)
    if document.get("id") != collection_id:
        raise TaxiiError("the server did not return the configured collection")
    if document.get("can_read") is not True:
        raise TaxiiError("these credentials cannot read the collection")
    return {"id": collection_id, "title": _clean(document.get("title", ""), 256), "can_read": True}


def pages(spec: fetch.FetchSpec, api_root: str, collection_id: str, *, added_after: str | None, limit: int,
          max_objects: int, budget: Budget, stop=None) -> Iterator[Page]:
    """Every page of the collection's objects. Raises rather than ever returning an incomplete result: only
    the server's ``next`` can show that nothing was skipped (objects may share a date added, so asking again
    by date could miss some)."""
    base = join(api_root, "collections", collection_id, "objects")
    token, seen, total = None, set(), 0
    for _ in range(MAX_PAGES):
        query = {"limit": limit, **({"added_after": added_after} if added_after else {}),
                 **({"next": token} if token else {})}
        document, result = get(spec, f"{base}?{urlencode(query)}", stop, budget)
        objects, more = document.get("objects", []), document.get("more", False)
        if not isinstance(objects, list) or not isinstance(more, bool):
            raise TaxiiError("the response is not a TAXII envelope")
        total += len(objects)
        if total > max_objects:
            raise TaxiiError(f"the retrieval is larger than the limit of {max_objects} objects")
        last = result.headers.get("x-taxii-date-added-last", "")
        yield Page(objects, last if timestamp(last) else None, result.size)
        if not more:
            return
        token = document.get("next")
        if not (isinstance(token, str) and 0 < len(token) <= 2000 and token.isprintable()):
            raise TaxiiError("the server says there is more but gives no usable 'next', so the retrieval cannot "
                             "be shown to be complete")
        if token in seen:
            raise TaxiiError("pagination does not advance")
        seen.add(token)
    raise TaxiiError(f"more than {MAX_PAGES} pages")
