"""A mocked TAXII 2.1 server (no live providers) on the ``feeds`` transport."""
import uuid
from datetime import datetime, timedelta, timezone

import httpx

from intel_helpers import api

BASE = "https://taxii.example.net"
ROOT = BASE + "/api1/"
COLLECTION = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
TYPE = "application/taxii+json;version=2.1"


def ago(**kw) -> str:
    return stamp(datetime.now(timezone.utc) - timedelta(**kw))


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sid(n: int) -> str:
    return f"indicator--{uuid.UUID(int=n)}"


def indicator(n: int, value: str | None = None, *, pattern: str | None = None, **kw) -> dict:
    if pattern is None:
        pattern = f"[{'ipv6' if ':' in value else 'ipv4'}-addr:value = '{value}']"
    out = {"type": "indicator", "spec_version": "2.1", "id": sid(n), "created": "2026-01-01T00:00:00Z",
           "modified": "2026-01-01T00:00:00Z", "valid_from": "2026-01-01T00:00:00Z", "pattern_type": "stix",
           "pattern": pattern}
    out.update(kw)
    return out


class Taxii:
    """``put`` adds a new version of an object. Objects are served oldest added first, honouring
    added_after, limit and next, like a real server."""

    def __init__(self, feeds, collection=COLLECTION):
        self.feeds, self.collection = feeds, collection
        self.log: list[tuple[datetime, dict]] = []
        self.clock = datetime(2026, 6, 1, tzinfo=timezone.utc)
        self.headers = True                 # send X-TAXII-Date-Added-*
        self.use_next = True
        self.fail_after_pages = None        # answer 500 once this many object pages were served
        self.queries: list[dict] = []
        self.can_read = True
        base = f"/api1/collections/{collection}"
        feeds.routes.update({
            "/taxii2/": self._json({"title": "Mock", "api_roots": [ROOT, "https://other.example.net/root/"],
                                    "default": ROOT}),
            "/api1/collections/": lambda r: self._json({"collections": [self._collection()]}),
            base + "/": lambda r: self._json(self._collection()),
            base + "/objects/": self._objects,
        })

    def _collection(self):
        return {"id": self.collection, "title": "Bad addresses", "can_read": self.can_read, "can_write": False}

    @staticmethod
    def _json(document, headers=None):
        import json
        return httpx.Response(200, content=json.dumps(document), headers={"content-type": TYPE, **(headers or {})})

    def put(self, *objects):
        for obj in objects:
            self.clock += timedelta(hours=1)
            self.log.append((self.clock, obj))

    def drop(self, *numbers):
        gone = {sid(n) for n in numbers}
        self.log = [(t, o) for t, o in self.log if o.get("id") not in gone]

    def _objects(self, request):
        q = dict(request.url.params)
        self.queries.append(q)
        if self.fail_after_pages is not None:
            if self.fail_after_pages <= 0:
                return httpx.Response(500)
            self.fail_after_pages -= 1
        after = datetime.fromisoformat(q["added_after"].replace("Z", "+00:00")) if "added_after" in q else None
        latest = {}                                     # match[version]=last
        for added, obj in self.log:
            latest[obj.get("id", id(obj))] = (added, obj)
        rows = sorted((r for r in latest.values() if after is None or r[0] > after), key=lambda r: r[0])
        start, limit = int(q.get("next", 0)), int(q.get("limit", 100))
        page, more = rows[start:start + limit], start + limit < len(rows)
        document = {"more": more, "objects": [o for _, o in page]}
        if more and self.use_next:
            document["next"] = str(start + limit)
        headers = {}
        if page and self.headers:
            headers = {"X-TAXII-Date-Added-First": stamp(page[0][0]), "X-TAXII-Date-Added-Last": stamp(page[-1][0])}
        return self._json(document, headers)


def make_taxii(c, name="taxii1", lists=(), **kw):
    body = {"name": name, "feed_url": BASE + "/taxii2/", "api_root": ROOT, "collection_id": COLLECTION,
            "enabled": True, "list_ids": list(lists),
            "max_withdrawal_percent": None,      # the protection is tested on its own
            **kw}
    return api(c, "POST", "/taxii", body)["id"]


def sync(c, source_id, full=False):
    """Queue a manual synchronisation and run one worker pass. Returns the run status."""
    from app.intel.scheduler import intel_engine
    api(c, "POST", f"/taxii/{source_id}/{'resync' if full else 'sync'}", expect=202)
    return intel_engine.run_once()[source_id]


def state(c, source_id) -> dict:
    return api(c, "GET", f"/taxii/{source_id}")
